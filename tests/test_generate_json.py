import copy
import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

import requests

os.environ.setdefault("GITHUB_TOKEN", "test-token")

import generate_json

# conftest stubs this network lookup for catalog-loop tests.
warn_package_version_mismatch = generate_json.warn_package_version_mismatch


class GenerateJsonTests(unittest.TestCase):
    def test_build_version_object_requires_exactly_one_zip(self):
        release = {"tag_name": "v1.0.0", "assets": []}

        self.assertIsNone(generate_json.build_version_object(release))

    def test_build_version_object_skips_dual_casing_zips(self):
        dual_zip_release = {
            "tag_name": "v1.2.0",
            "assets": [
                {"name": "plugin.zip", "browser_download_url": "http://ex.com/1.zip"},
                {"name": "Plugin.ZIP", "browser_download_url": "http://ex.com/2.zip"},
            ],
        }
        self.assertIsNone(generate_json.build_version_object(dual_zip_release))

    def test_build_version_object_rehashes_same_version_and_url(self):
        artifact = "https://example.invalid/plugin.zip"
        known_hash = "a" * 64
        current_hash = "b" * 64
        release = {
            "tag_name": "v1.2.3",
            "published_at": "2026-01-02T00:00:00Z",
            "assets": [{"name": "plugin.zip", "browser_download_url": artifact}],
        }
        existing = {
            "versions": [{"name": "1.2.3", "artifact": artifact, "hash": known_hash}]
        }

        with patch.object(generate_json, "calculate_hash", return_value=current_hash):
            version = generate_json.build_version_object(release, existing)

        self.assertEqual(version["hash"], current_hash)
        self.assertEqual(version["artifact"], artifact)

    def test_hash_uses_exact_github_asset_api_when_browser_download_fails(self):
        artifact = "https://github.com/owner/plugin/releases/download/v1.2.3/plugin.zip"
        release = {
            "tag_name": "v1.2.3",
            "assets": [
                {"id": 42, "name": "plugin.zip", "browser_download_url": artifact}
            ],
        }
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("plugin.json", '{"name":"Plugin"}')
        zip_bytes = payload.getvalue()
        response = Mock(headers={"Content-Length": str(len(zip_bytes))})
        response.iter_content.return_value = [zip_bytes]
        asset_session = requests.Session()
        with (
            patch.object(
                generate_json.anon_session,
                "get",
                side_effect=requests.exceptions.RetryError("500"),
            ),
            patch.object(generate_json, "get_session", return_value=asset_session),
            patch.object(asset_session, "get", return_value=response) as asset_get,
        ):
            version = generate_json.build_version_object(release)

        self.assertEqual(version["hash"], hashlib.sha256(zip_bytes).hexdigest())
        self.assertEqual(version["artifact"], artifact)
        self.assertEqual(asset_session.headers["Accept"], "application/octet-stream")
        self.assertEqual(
            asset_get.call_args.args[0],
            "https://api.github.com/repos/owner/plugin/releases/assets/42",
        )

    def test_hash_rejects_non_zip_api_response_after_browser_failure(self):
        artifact = "https://github.com/owner/plugin/releases/download/v1/plugin.zip"
        response = Mock(headers={"Content-Length": "2"})
        response.iter_content.return_value = [b"{}"]
        asset_session = requests.Session()
        with (
            patch.object(
                generate_json.anon_session,
                "get",
                side_effect=requests.exceptions.RetryError("500"),
            ),
            patch.object(generate_json, "get_session", return_value=asset_session),
            patch.object(asset_session, "get", return_value=response),
        ):
            with self.assertRaisesRegex(
                generate_json.ArtifactDownloadError, "did not return a ZIP"
            ):
                generate_json.calculate_hash(artifact, asset_id=42)

    def test_build_version_object_accepts_only_exact_github_digest(self):
        artifact = "https://example.invalid/plugin.zip"
        current_hash = "b" * 64
        valid = {
            "tag_name": "v1.2.3",
            "assets": [
                {
                    "name": "plugin.zip",
                    "browser_download_url": artifact,
                    "digest": "sha256:" + "A" * 64,
                }
            ],
        }

        with patch.object(generate_json, "calculate_hash") as calculate_hash:
            version = generate_json.build_version_object(valid)

        calculate_hash.assert_not_called()
        self.assertEqual(version["hash"], "a" * 64)

        for malformed in (
            "sha256:" + "a" * 63,
            "sha512:" + "a" * 64,
            "prefix-sha256:" + "a" * 64,
            "sha256:" + "g" * 64,
        ):
            with self.subTest(malformed=malformed):
                release = copy.deepcopy(valid)
                release["assets"][0]["digest"] = malformed
                with patch.object(
                    generate_json, "calculate_hash", return_value=current_hash
                ):
                    version = generate_json.build_version_object(release)
                self.assertEqual(version["hash"], current_hash)

    def test_normalize_version_extracts_version_from_prefixed_tags(self):
        cases = {
            "v1.2.3": "1.2.3",
            "1.2.3": "1.2.3",
            "Release-0.7.1": "0.7.1",
            "decky-romm-sync-v0.29.0": "0.29.0",
            "panel-de-control-v0.30.1": "0.30.1",
            "v2.0.0-beta.1": "2.0.0-beta.1",
            "0.1": "0.1",
            "1.04": "1.04",
            # Nothing version-shaped: keep the tag rather than drop the release.
            "latest": "latest",
        }

        for tag, expected in cases.items():
            with self.subTest(tag=tag):
                self.assertEqual(generate_json.normalize_version(tag), expected)

    def test_resolve_plugin_name_prefers_plugin_json(self):
        # Decky matches installed plugins on the plugin.json name, so it wins.
        self.assertEqual(
            generate_json.resolve_plugin_name(
                {"name": "SDH-Ludusavi"}, {"name": "sdh-ludusavi"}
            ),
            "SDH-Ludusavi",
        )
        self.assertEqual(
            generate_json.resolve_plugin_name(None, {"name": "sdh-ludusavi"}),
            "sdh-ludusavi",
        )
        self.assertEqual(
            generate_json.resolve_plugin_name({}, {"name": "sdh-ludusavi"}),
            "sdh-ludusavi",
        )
        self.assertIsNone(generate_json.resolve_plugin_name(None, {}))

    def test_resolve_tags_promotes_the_root_flag(self):
        # The store card shows its root warning off a 'root' tag, not off flags.
        plugin_json = {
            "publish": {"tags": ["vpn", "network"]},
            "flags": ["root", "_root", "debug"],
        }

        self.assertEqual(
            generate_json.resolve_tags(plugin_json, {"keywords": ["ignored"]}),
            ["network", "root", "vpn"],
        )

    def test_merge_root_tag_adds_to_a_merged_entry_without_replacing(self):
        # A merged entry keeps the store's curated tags, so the flag has to be
        # added on top of them rather than overwriting them.
        entry = {"tags": ["utility", "network"]}
        self.assertTrue(generate_json.merge_root_tag(entry, ["root", "vpn"]))
        self.assertEqual(entry["tags"], ["utility", "network", "root"])

        # Idempotent, so a second repository merging the same name cannot
        # duplicate it, and an undeclared flag never adds one.
        self.assertFalse(generate_json.merge_root_tag(entry, ["root"]))
        self.assertEqual(entry["tags"], ["utility", "network", "root"])
        plain = {"tags": ["utility"]}
        self.assertFalse(generate_json.merge_root_tag(plain, ["utility"]))
        self.assertEqual(plain["tags"], ["utility"])
        self.assertFalse(generate_json.merge_root_tag(None, ["root"]))

    def test_resolve_tags_falls_back_to_keywords(self):
        self.assertEqual(
            generate_json.resolve_tags(
                {"publish": {}}, {"keywords": ["deck", "plugin"]}
            ),
            ["deck", "plugin"],
        )
        self.assertEqual(
            generate_json.resolve_tags(None, {"keywords": "utility"}), ["utility"]
        )
        self.assertEqual(generate_json.resolve_tags(None, {}), [])
        # A root plugin with no tags at all still gets the marker.
        self.assertEqual(generate_json.resolve_tags({"flags": ["root"]}, {}), ["root"])

    def test_resolve_description_prefers_publish_description(self):
        plugin_json = {"publish": {"description": "Store copy"}}
        pkg = {"description": "Developer copy"}
        repo_info = {"description": "Repo copy"}

        self.assertEqual(
            generate_json.resolve_description(plugin_json, pkg, repo_info), "Store copy"
        )
        self.assertEqual(
            generate_json.resolve_description({"publish": {}}, pkg, repo_info),
            "Developer copy",
        )
        self.assertEqual(
            generate_json.resolve_description(None, {"description": "  "}, repo_info),
            "Repo copy",
        )
        self.assertEqual(generate_json.resolve_description(None, {}, {}), "")

    def test_resolve_image_url_prefers_publish_image(self):
        plugin_json = {"publish": {"image": "https://example.invalid/store.png"}}

        with patch.object(generate_json, "image_is_usable", return_value=True):
            self.assertEqual(
                generate_json.resolve_image_url(plugin_json, "owner", "repo"),
                "https://example.invalid/store.png",
            )

    def test_resolve_image_url_falls_back_to_repo_card(self):
        fallback = "https://opengraph.githubassets.com/1/owner/repo"
        template = "https://opengraph.githubassets.com/1/SteamDeckHomebrew/PluginLoader"

        with patch.object(
            generate_json, "image_is_usable", return_value=True
        ) as usable:
            # Missing, empty, and the unedited template placeholder.
            self.assertEqual(
                generate_json.resolve_image_url(None, "owner", "repo"), fallback
            )
            self.assertEqual(
                generate_json.resolve_image_url({"publish": {}}, "owner", "repo"),
                fallback,
            )
            self.assertEqual(
                generate_json.resolve_image_url(
                    {"publish": {"image": "  "}}, "owner", "repo"
                ),
                fallback,
            )
            self.assertEqual(
                generate_json.resolve_image_url(
                    {"publish": {"image": template}}, "owner", "repo"
                ),
                fallback,
            )
            usable.assert_not_called()

        # A dead link is replaced too.
        with patch.object(generate_json, "image_is_usable", return_value=False):
            self.assertEqual(
                generate_json.resolve_image_url(
                    {"publish": {"image": "https://example.invalid/gone.png"}},
                    "owner",
                    "repo",
                ),
                fallback,
            )

    def test_rate_limited_image_does_not_delay_catalog_generation(self):
        calls = []

        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(self):
                calls.append(self.command)
                self.send_response(429)
                self.send_header("Retry-After", "3600")
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_HEAD

            def log_message(self, *_args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            url = f"http://127.0.0.1:{server.server_port}/image.png"
            try:
                with patch(
                    "urllib3.util.retry.time.sleep",
                    side_effect=AssertionError("Optional image probe must not retry"),
                ):
                    self.assertEqual(
                        generate_json.resolve_image_url(
                            {"publish": {"image": url}}, "owner", "repo"
                        ),
                        url,
                    )
                self.assertEqual(calls, ["HEAD"])
            finally:
                server.shutdown()
                thread.join()

    def test_github_rejection_reports_rate_limit_evidence(self):
        body = b'{"message": "API rate limit exceeded for installation."}'

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(403)
                self.send_header("X-RateLimit-Remaining", "0")
                self.send_header("X-RateLimit-Limit", "1000")
                self.send_header("X-RateLimit-Resource", "core")
                self.send_header("X-RateLimit-Reset", "1794012000")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            url = (
                f"http://127.0.0.1:{server.server_port}/repos/o/r/contents/.gitmodules"
            )
            try:
                with (
                    patch("urllib3.util.retry.time.sleep"),
                    patch("builtins.print") as printed,
                    generate_json.get_session() as github,
                ):
                    response = github.get(url, timeout=10)
                    with self.assertRaises(requests.HTTPError) as raised:
                        response.raise_for_status()
            finally:
                server.shutdown()
                thread.join()

        self.assertEqual(403, raised.exception.response.status_code)
        evidence = " ".join(str(call.args[0]) for call in printed.call_args_list)
        for expected in (
            "X-RateLimit-Remaining=0",
            "X-RateLimit-Resource=core",
            "X-RateLimit-Reset=2026-11-07T00:40:00+00:00",
            "'API rate limit exceeded for installation.'",
        ):
            self.assertIn(expected, evidence)

    def test_image_is_usable_distinguishes_dead_from_transient(self):
        class Response:
            def __init__(self, status_code, content_type="image/png"):
                self.status_code = status_code
                self.headers = {"content-type": content_type}

            def close(self):
                pass

        cases = [
            (Response(200), True),
            (Response(200, "text/html"), False),  # a 404 page served as 200
            (Response(404, "text/plain"), False),
            (
                Response(429, "text/html"),
                True,
            ),  # rate limited, not proof of a dead link
            (Response(503, "text/html"), True),
        ]
        for response, expected in cases:
            with self.subTest(
                status=response.status_code, ctype=response.headers["content-type"]
            ):
                with (
                    patch.object(
                        generate_json._image_session, "head", return_value=response
                    ),
                    patch.object(
                        generate_json._image_session, "get", return_value=response
                    ),
                ):
                    self.assertIs(
                        generate_json.image_is_usable("https://example.invalid/x.png"),
                        expected,
                    )

    def test_image_is_usable_keeps_url_on_network_error(self):
        with patch.object(
            generate_json._image_session,
            "head",
            side_effect=generate_json.requests.RequestException("boom"),
        ):
            self.assertTrue(
                generate_json.image_is_usable("https://example.invalid/x.png")
            )

    def test_package_version_mismatch_warns_only_on_differing_version(self):
        def response(version):
            resp = Mock()
            resp.json.return_value = {"version": version}
            return resp

        cases = [
            (response("1.2.0"), "1.3.0", True),  # author did not bump package.json
            (response("0.3.alfa"), "0.3", True),  # installed string Decky compares
            (response("v1.3.0"), "1.3.0", False),
            (generate_json.requests.ConnectionError("down"), "1.3.0", False),
        ]
        for outcome, catalog_version, warns in cases:
            with self.subTest(outcome=outcome, catalog_version=catalog_version):
                kwargs = (
                    {"side_effect": outcome}
                    if isinstance(outcome, Exception)
                    else {"return_value": outcome}
                )
                with (
                    patch.object(generate_json._image_session, "get", **kwargs) as get,
                    patch("builtins.print") as printed,
                ):
                    warn_package_version_mismatch(
                        "owner", "repo", "v1.3.0", catalog_version
                    )
                self.assertEqual(
                    "https://raw.githubusercontent.com/owner/repo/v1.3.0/package.json",
                    get.call_args.args[0],
                )
                self.assertEqual(warns, printed.called)

    def test_get_plugin_json_returns_none_when_absent(self):
        class Response:
            status_code = 404

            def raise_for_status(self):
                raise AssertionError("must not raise for an optional missing file")

        with patch.object(generate_json.session, "get", return_value=Response()):
            self.assertIsNone(generate_json.get_plugin_json("owner", "repo", "main"))

    def test_sort_versions_orders_by_semver_not_date(self):
        versions = [
            # Newest by date but an old branch: must not end up first.
            {"name": "1.0.1", "created": "2026-06-01T00:00:00Z"},
            {"name": "2.0.0", "created": "2026-01-01T00:00:00Z"},
            {"name": "2.0.0-beta.2", "created": "2025-12-01T00:00:00Z"},
            {"name": "2.0.0-beta.10", "created": "2025-12-02T00:00:00Z"},
            # A rolling tag with no version in it sorts last, whatever its date.
            {"name": "nightly", "created": "2026-07-01T00:00:00Z"},
        ]

        self.assertEqual(
            [v["name"] for v in generate_json.sort_versions(versions)],
            ["2.0.0", "2.0.0-beta.10", "2.0.0-beta.2", "1.0.1", "nightly"],
        )

    def test_sort_versions_orders_fork_releases_below_final(self):
        versions = [
            {"name": "2.1.4-rust.1-rc.14", "created": "2026-12-17T06:55:43Z"},
            {"name": "2.1.4", "created": "2026-10-12T00:49:30Z"},
            {"name": "2.1.4-rust.1", "created": "2026-12-17T16:01:16Z"},
        ]

        self.assertEqual(
            [v["name"] for v in generate_json.sort_versions(versions)],
            ["2.1.4-rust.1", "2.1.4-rust.1-rc.14", "2.1.4"],
        )

    def test_official_latest_version_uses_semver_order_not_position(self):
        entry = {
            "versions": [
                {"name": "1.0.0", "created": "2026-12-31T00:00:00Z"},
                {"name": "2.0.0", "created": "2025-01-01T00:00:00Z"},
            ]
        }
        original_order = copy.deepcopy(entry["versions"])

        self.assertEqual(generate_json.official_latest_version(entry), "2.0.0")
        self.assertEqual(entry["versions"], original_order)

    def test_official_latest_version_handles_empty_and_missing_entries(self):
        for entry in (None, {}, {"versions": []}):
            with self.subTest(entry=entry):
                self.assertIsNone(generate_json.official_latest_version(entry))

    def test_annotate_official_version_prefixes_description_when_newer_exists(self):
        entry = {
            "description": "Original copy",
            "versions": [{"name": "2.0.0"}],
        }

        self.assertTrue(generate_json.annotate_official_version(entry, "1.0.0"))
        self.assertEqual(
            entry["description"],
            "Official store has 1.0.0; this store has 2.0.0. Original copy",
        )
        self.assertIn("Original copy", entry["description"])

    def test_annotate_official_version_skips_when_official_is_newest(self):
        entry = {
            "description": "Original copy",
            "versions": [{"name": "2.0.0"}],
        }
        original_entry = copy.deepcopy(entry)

        self.assertFalse(generate_json.annotate_official_version(entry, "2.0.0"))
        self.assertEqual(entry, original_entry)

    def test_annotate_official_version_is_idempotent(self):
        entry = {
            "description": "Official store has useful plugins.",
            "versions": [{"name": "2.0.0"}],
        }
        note = "Official store has 1.0.0; this store has 2.0.0."

        self.assertTrue(generate_json.annotate_official_version(entry, "1.0.0"))
        self.assertFalse(generate_json.annotate_official_version(entry, "1.0.0"))
        self.assertEqual(entry["description"].count(note), 1)
        self.assertIn("Official store has useful plugins.", entry["description"])

    def test_annotate_official_version_leaves_version_names_untouched(self):
        entry = {
            "description": "Original copy",
            "versions": [
                {"name": "2.0.0", "hash": "a" * 64},
                {"name": "1.0.0", "hash": "b" * 64},
            ],
        }
        original_versions = copy.deepcopy(entry["versions"])

        self.assertTrue(generate_json.annotate_official_version(entry, "1.0.0"))
        self.assertEqual(entry["versions"], original_versions)

    def test_parse_semver_handles_partial_and_invalid_versions(self):
        self.assertEqual(generate_json.parse_semver("1.2.3")[:3], (1, 2, 3))
        self.assertEqual(generate_json.parse_semver("0.1")[:3], (0, 1, 0))
        self.assertEqual(generate_json.parse_semver("3")[:3], (3, 0, 0))
        # Build metadata is ignored, as compare-versions ignores it.
        self.assertEqual(generate_json.parse_semver("1.2.3+build.5")[:3], (1, 2, 3))
        self.assertIsNone(generate_json.parse_semver("nightly"))
        self.assertIsNone(generate_json.parse_semver("dev-build"))
        self.assertIsNone(generate_json.parse_semver(""))

    def test_merge_plugin_versions_updates_and_sorts_versions(self):
        plugin = {
            "updated": "2024-01-01T00:00:00Z",
            "versions": [
                {
                    "name": "1.0.0",
                    "hash": "a" * 64,
                    "artifact": "https://example.invalid/old.zip",
                    "created": "2025-01-01T00:00:00Z",
                    "downloads": 10,
                    "updates": 4,
                },
                {
                    "name": "3.0.0",
                    "hash": "d" * 64,
                    "artifact": "https://example.invalid/3.zip",
                    "created": "2024-06-01T00:00:00Z",
                    "downloads": 7,
                    "updates": 2,
                },
            ],
        }
        new_versions = [
            {
                "name": "1.0.0",
                "hash": "b" * 64,
                "artifact": "https://example.invalid/new.zip",
                "created": "2025-02-01T00:00:00Z",
                "downloads": 0,
                "updates": 0,
            },
            {
                "name": "2.0.0",
                "hash": "c" * 64,
                "artifact": "https://example.invalid/2.zip",
                "created": "2026-02-01T00:00:00Z",
                "downloads": 0,
                "updates": 0,
            },
        ]

        generate_json.merge_plugin_versions(plugin, new_versions)

        self.assertEqual(
            [version["name"] for version in plugin["versions"]],
            ["3.0.0", "2.0.0", "1.0.0"],
        )
        self.assertEqual(plugin["updated"], "2026-02-01T00:00:00Z")
        self.assertEqual(plugin["versions"][2]["hash"], "b" * 64)
        self.assertEqual(plugin["versions"][2]["downloads"], 10)
        self.assertEqual(plugin["versions"][2]["updates"], 4)

        generate_json.merge_plugin_versions(
            plugin,
            [{"name": "4.0.0", "hash": "e" * 64, "created": "2025-12-01T00:00:00Z"}],
        )
        self.assertEqual(plugin["updated"], "2026-02-01T00:00:00Z")

        no_publication_date_plugin = {
            "updated": "2024-01-01T00:00:00Z",
            "versions": [{"name": "1.0.0", "hash": "e" * 64}],
        }
        generate_json.merge_plugin_versions(
            no_publication_date_plugin,
            [
                {
                    "name": "2.0.0",
                    "hash": "f" * 64,
                    "created": "not-a-timestamp",
                }
            ],
        )
        self.assertEqual(no_publication_date_plugin["updated"], "2024-01-01T00:00:00Z")

    def test_refresh_plugin_updated_uses_utc_order_and_keeps_first_equal_string(self):
        plugin = {
            "updated": "repository activity",
            "versions": [
                {"created": "2026-02-01T01:00:00+02:00"},
                {"created": "2026-01-31T16:00:00-08:00"},
                {"created": "2026-02-01T00:00:00Z"},
                {},
                {"created": None},
                {"created": 123},
                {"created": "not-a-date"},
            ],
        }
        generate_json.refresh_plugin_updated(plugin)
        self.assertEqual(plugin["updated"], "2026-01-31T16:00:00-08:00")

    def test_refresh_plugin_updated_preserves_no_valid_date_state(self):
        for versions in (
            None,
            [],
            [{}, {"created": None}, {"created": 4}, {"created": "bad"}],
        ):
            for original in ({}, {"updated": None}, {"updated": "upstream value"}):
                with self.subTest(versions=versions, original=original):
                    plugin = {**original, "versions": versions}
                    generate_json.refresh_plugin_updated(plugin)
                    self.assertEqual(plugin, {**original, "versions": versions})

    def test_main_new_entry_without_publication_dates_has_null_updated(self):
        for created in (None, "invalid"):
            with (
                self.subTest(created=created),
                tempfile.TemporaryDirectory() as temp_dir,
            ):
                workdir = Path(temp_dir)
                (workdir / "additional_plugins.txt").write_text(
                    "https://github.com/example/undated\n", encoding="utf-8"
                )
                version = {
                    "name": "1.0.0",
                    "hash": "a" * 64,
                    "artifact": "https://example.invalid/undated.zip",
                }
                if created is not None:
                    version["created"] = created
                old_cwd = Path.cwd()
                try:
                    os.chdir(workdir)
                    with (
                        patch.object(generate_json, "fetch_json", return_value=[]),
                        patch.object(
                            generate_json,
                            "get_repo_info",
                            return_value={
                                "default_branch": "main",
                                "updated_at": "2026-09-01T00:00:00Z",
                            },
                        ),
                        patch.object(
                            generate_json,
                            "get_package_json",
                            return_value={"name": "Undated"},
                        ),
                        patch.object(
                            generate_json,
                            "get_plugin_json",
                            return_value={"name": "Undated"},
                        ),
                        patch.object(
                            generate_json,
                            "get_releases",
                            return_value=[{"tag_name": "v1.0.0"}],
                        ),
                        patch.object(
                            generate_json, "build_version_object", return_value=version
                        ),
                        patch.object(
                            generate_json, "resolve_image_url", return_value=""
                        ),
                    ):
                        generate_json.main()
                finally:
                    os.chdir(old_cwd)
                for filename in ("plugins.json", "testing_plugins.json"):
                    catalog = json.loads((workdir / "public" / filename).read_text())
                    self.assertIsNone(catalog[0]["updated"])

    def test_copy_static_files_publishes_storefront_assets(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "static"
            destination = Path(temp_dir) / "public"
            source.mkdir()
            destination.mkdir()
            (source / "index.html").write_text("<h1>hi</h1>", encoding="utf-8")
            (source / "storefront.css").write_text("body {}", encoding="utf-8")
            (source / "storefront.js").write_text("export {};", encoding="utf-8")
            (source / "nested").mkdir()

            copied = generate_json.copy_static_files(str(source), str(destination))

            self.assertEqual(copied, ["index.html", "storefront.css", "storefront.js"])
            self.assertEqual(
                (destination / "index.html").read_text(encoding="utf-8"), "<h1>hi</h1>"
            )
            self.assertTrue((destination / "storefront.css").is_file())
            self.assertTrue((destination / "storefront.js").is_file())

    def test_merge_plugin_versions_defers_to_the_store_file_but_not_to_a_fork(self):
        """Equal hashes resolve differently depending on who holds the version.

        A version the official store publishes carries no artifact of its own
        and the catalog serves the store's file for it, so it is left alone. A
        version this run already built belongs to another tracked repository,
        and read_repo_urls() reads the store-backed list last so its source
        should own the artifact.
        """
        mirrored = {
            "name": "1.0.0",
            "hash": "a" * 64,
            "artifact": "https://github.com/owner/upstream/releases/x.zip",
            "created": "2026-01-01T00:00:00Z",
        }

        store_entry = {
            "versions": [
                {"name": "1.0.0", "hash": "a" * 64, "created": "2026-01-01T00:00:00Z"}
            ]
        }
        generate_json.merge_plugin_versions(store_entry, [dict(mirrored)])
        self.assertNotIn("artifact", store_entry["versions"][0])

        run_entry = {
            "versions": [
                {
                    "name": "1.0.0",
                    "hash": "a" * 64,
                    "artifact": "https://github.com/owner/fork/releases/x.zip",
                    "created": "2026-01-01T00:00:00Z",
                }
            ]
        }
        # The fork wrote 1.0.0 into this entry earlier in the same run.
        generate_json.merge_plugin_versions(run_entry, [dict(mirrored)], {"1.0.0"})
        self.assertEqual(run_entry["versions"][0]["artifact"], mirrored["artifact"])

        # Bytes that actually differ still replace the store's row, unchanged.
        changed = {
            "versions": [
                {"name": "1.0.0", "hash": "a" * 64, "created": "2026-01-01T00:00:00Z"}
            ]
        }
        generate_json.merge_plugin_versions(changed, [dict(mirrored, hash="b" * 64)])
        self.assertEqual(changed["versions"][0]["hash"], "b" * 64)

    def test_build_storefront_metadata_keeps_one_row_per_version_identity(self):
        """A fork mirroring its upstream must not leave the version sourceless.

        The storefront resolves a version to its source on name and hash, so a
        second row differing only in repository makes the match ambiguous and
        the version loses both its source link and its audit record.
        """
        stable = [{"name": "Mirrored Plugin", "visible": True}]

        def contribution(repository, version_hash):
            return {
                "name": "Mirrored Plugin",
                "version": {
                    "name": "3.3.0",
                    "hash": version_hash,
                    "tag": "3.3.0",
                    "repository": repository,
                    "source_url": f"https://github.com/{repository}",
                },
            }

        metadata = generate_json.build_storefront_metadata(
            stable,
            [],
            set(),
            # The hand-maintained list is read first, the store-backed one last.
            [
                contribution("owner/fork", "d" * 64),
                contribution("owner/upstream", "d" * 64),
            ],
            "enforce",
        )
        versions = metadata["plugins"]["mirrored plugin"]["versions"]
        self.assertEqual(len(versions), 1)
        self.assertEqual(versions[0]["repository"], "owner/upstream")
        # Both source links survive even though only one version row does.
        self.assertEqual(
            metadata["plugins"]["mirrored plugin"]["source_urls"],
            ["https://github.com/owner/fork", "https://github.com/owner/upstream"],
        )

        # Different bytes are genuinely different versions: keep both rows so
        # the hash still picks out exactly one.
        differing = generate_json.build_storefront_metadata(
            stable,
            [],
            set(),
            [
                contribution("owner/fork", "e" * 64),
                contribution("owner/upstream", "f" * 64),
            ],
            "enforce",
        )
        self.assertEqual(len(differing["plugins"]["mirrored plugin"]["versions"]), 2)

    def test_read_repo_urls_reads_the_store_backed_list_last(self):
        # merge_plugin_versions lets the later write win, so this order is what
        # makes the store's own source decide a conflicting version's artifact.
        with tempfile.TemporaryDirectory() as temp_dir:
            workdir = Path(temp_dir)
            (workdir / "additional.txt").write_text(
                "https://github.com/owner/fork\n", encoding="utf-8"
            )
            (workdir / "store.txt").write_text(
                "https://github.com/owner/upstream\n", encoding="utf-8"
            )
            self.assertEqual(
                generate_json.read_repo_urls(
                    str(workdir / "additional.txt"), str(workdir / "store.txt")
                ),
                ["https://github.com/owner/fork", "https://github.com/owner/upstream"],
            )

    def test_build_storefront_metadata_keeps_per_version_provenance(self):
        stable = [
            {"name": "Official Plugin", "visible": True},
            {"name": "Extended One", "visible": True},
            {"name": "extended one", "visible": True},
            {"name": "Hidden Stable", "visible": False},
        ]
        testing = [
            {"name": "official plugin", "visible": True},
            {"name": "Extended Two", "visible": True},
            {"name": "Hidden Test", "visible": False},
        ]
        contributions = [
            {
                "name": "Official Plugin",
                "version": {
                    "name": "2.0.0",
                    "hash": "b" * 64,
                    "tag": "2.0.0",
                    "repository": "owner/two",
                    "source_url": "https://github.com/owner/two",
                    "release_url": "https://github.com/owner/two/releases/tag/v2.0.0",
                },
            },
            {
                "name": "official plugin",
                "version": {
                    "name": "1.0.0",
                    "hash": "a" * 64,
                    "tag": "1.0.0",
                    "repository": "owner/one",
                    "source_url": "https://github.com/owner/one",
                },
            },
            {
                "name": "Extended One",
                "version": {
                    "name": "1.0.0",
                    "hash": "c" * 64,
                    "tag": "1.0.0",
                    "repository": "owner/extended",
                    "source_url": "https://github.com/owner/extended",
                },
            },
            {
                "name": "Extended Two",
                "repository": "owner/extended-two",
                "source_url": "https://github.com/owner/extended-two",
            },
        ]

        metadata = generate_json.build_storefront_metadata(
            stable,
            testing,
            {"OFFICIAL PLUGIN".casefold()},
            contributions,
            "enforce",
        )

        self.assertEqual(metadata["schema_version"], 1)
        self.assertEqual(metadata["stable_count"], 3)
        self.assertEqual(metadata["testing_count"], 2)
        self.assertEqual(metadata["stable_extended_count"], 1)
        self.assertEqual(metadata["testing_extended_count"], 1)
        # In the store's catalog and carrying builds from here, so it is both.
        self.assertEqual(metadata["plugins"]["official plugin"]["provenance"], "both")
        # In the store's catalog with nothing contributed here stays official.
        self.assertEqual(metadata["plugins"]["extended two"]["provenance"], "extended")
        self.assertEqual(metadata["plugins"]["extended one"]["provenance"], "extended")
        self.assertEqual(
            metadata["plugins"]["extended two"]["source_urls"],
            ["https://github.com/owner/extended-two"],
        )
        self.assertEqual(metadata["plugins"]["extended two"]["versions"], [])
        self.assertEqual(metadata["plugins"]["hidden stable"]["provenance"], "extended")
        official_versions = metadata["plugins"]["official plugin"]["versions"]
        self.assertEqual(
            next(
                version for version in official_versions if version["hash"] == "b" * 64
            )["release_url"],
            "https://github.com/owner/two/releases/tag/v2.0.0",
        )
        self.assertNotIn(
            "release_url",
            next(
                version for version in official_versions if version["hash"] == "a" * 64
            ),
        )
        self.assertEqual(
            [
                version["hash"]
                for version in metadata["plugins"]["official plugin"]["versions"]
            ],
            ["a" * 64, "b" * 64],
        )

    def test_storefront_metadata_empty_output_and_writer_are_deterministic(self):
        empty = generate_json.build_storefront_metadata([], [], set(), [], "enforce")
        self.assertEqual(
            empty,
            {
                "schema_version": 1,
                "enforcement_mode": "enforce",
                "stable_count": 0,
                "testing_count": 0,
                "stable_extended_count": 0,
                "testing_extended_count": 0,
                "plugins": {},
            },
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            first = Path(temp_dir) / "first.json"
            second = Path(temp_dir) / "second.json"
            generate_json.write_storefront_metadata(first, empty)
            generate_json.write_storefront_metadata(second, empty)
            self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_storefront_metadata_publishes_exact_catalog_lookup_names(self):
        metadata = generate_json.build_storefront_metadata(
            [
                {"name": "Shared Plugin", "visible": True},
                {"name": "Straße", "visible": True},
            ],
            [{"name": "SHARED plugin", "visible": True}],
            {"shared plugin", "strasse"},
            [
                {
                    "name": "shared plugin",
                    "version": {
                        "name": "1.0.0",
                        "hash": "a" * 64,
                        "tag": "v1.0.0",
                        "repository": "owner/shared",
                        "source_url": "https://github.com/owner/shared",
                    },
                },
                {
                    "name": "STRASSE",
                    "version": {
                        "name": "1.2.3-BETA",
                        "hash": "b" * 64,
                        "tag": "v1.2.3-BETA",
                        "repository": "owner/strasse",
                        "source_url": "https://github.com/owner/strasse",
                    },
                },
            ],
            "enforce",
        )

        self.assertEqual(
            metadata["plugins"]["shared plugin"]["catalog_names"],
            ["SHARED plugin", "Shared Plugin"],
        )
        self.assertEqual(metadata["plugins"]["strasse"]["catalog_names"], ["Straße"])
        self.assertEqual(
            metadata["plugins"]["strasse"]["versions"][0]["tag"], "1.2.3-BETA"
        )

    def test_copy_static_files_without_a_static_dir(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            self.assertEqual(
                generate_json.copy_static_files(
                    str(Path(temp_dir) / "missing"), temp_dir
                ),
                [],
            )

    def test_store_version_map_matches_decky_update_check(self):
        catalog = [
            {"name": "No Artifact", "versions": [{"name": "2.0", "hash": "c" * 64}]},
            {
                "name": "Shared",
                "versions": [
                    {"name": "1.1", "hash": "a" * 64, "artifact": "https://x/1.1.zip"},
                    {"name": "1.0", "hash": "b" * 64, "artifact": "https://x/1.0.zip"},
                ],
            },
            {"name": "Shared", "versions": [{"name": "9.0", "hash": "d" * 64}]},
            {"name": "Empty", "versions": []},
        ]

        self.assertEqual(
            generate_json.store_version_map(catalog),
            {
                "No Artifact": ["2.0", "c" * 64],
                "Shared": ["1.1", "a" * 64, "https://x/1.1.zip"],
            },
        )

    def test_validate_plugin_schema_rejects_bad_hash(self):
        plugins = [
            {
                "id": 1,
                "name": "Example",
                "versions": [
                    {
                        "name": "1.0.0",
                        "hash": "too-short",
                        "artifact": "https://example.invalid/plugin.zip",
                    }
                ],
            }
        ]

        with self.assertRaisesRegex(AssertionError, "Invalid hash length"):
            generate_json.validate_plugin_schema(plugins, "stable")

    def test_main_separates_stable_and_testing_releases_and_ids(self):
        base_stable = [
            {
                "id": 7,
                "name": "OfficialStable",
                "versions": [
                    {
                        "name": "1.0.0",
                        "hash": "a" * 64,
                        "artifact": "https://example.invalid/official-stable.zip",
                    }
                ],
            },
            {"id": 3, "name": "Unreleased Stable", "versions": []},
        ]
        base_testing = [
            {
                "id": 11,
                "name": "OfficialTesting",
                "versions": [
                    {
                        "name": "1.0.0",
                        "hash": "b" * 64,
                        "artifact": "https://example.invalid/official-testing.zip",
                    }
                ],
            },
            {"id": 4, "name": "Unreleased Testing", "versions": []},
        ]
        repo_info = {
            "default_branch": "main",
            "description": "Repository description",
            "created_at": "2025-01-01T00:00:00Z",
            "updated_at": "2026-09-01T00:00:00Z",
        }
        # The store entry must be keyed on the plugin.json name, not this one.
        plugin_json = {"name": "Custom Plugin"}
        package = {
            "name": "custom-plugin",
            "author": {"name": "Decky Author"},
            "description": "Plugin description",
            "keywords": "utility",
        }
        releases = [
            {
                "tag_name": "v3.0.0",
                "published_at": "2026-03-01T00:00:00Z",
                "prerelease": False,
                "assets": [
                    {
                        "id": 30,
                        "name": "plugin.zip",
                        "size": 70_000_000,
                        "browser_download_url": "https://example.invalid/v3.zip",
                    }
                ],
            },
            {
                "tag_name": "v2.0.0-beta.1",
                "published_at": "2026-02-01T00:00:00Z",
                "prerelease": True,
                "assets": [
                    {
                        "id": 20,
                        "name": "plugin.zip",
                        "size": 70_000_000,
                        "digest": f"sha256:{'c' * 64}",
                        "browser_download_url": "https://example.invalid/v2.zip",
                    }
                ],
            },
            {
                "tag_name": "v1.0.0",
                "published_at": "2026-01-01T00:00:00Z",
                "prerelease": False,
                "assets": [
                    {
                        "id": 10,
                        "name": "plugin.zip",
                        "size": 1_000,
                        "digest": f"sha256:{'d' * 64}",
                        "browser_download_url": "https://example.invalid/v1.zip",
                    }
                ],
            },
        ]

        def fetch_json(url):
            if url == generate_json.PLUGINS_URL:
                return copy.deepcopy(base_stable)
            return copy.deepcopy(base_testing)

        built_tags = []

        def build_version_object(release, existing_plugin=None, policy=None):
            del existing_plugin, policy
            built_tags.append(release["tag_name"])
            name = release["tag_name"].lstrip("v")
            return {
                "name": name,
                "hash": ("c" if release["prerelease"] else "d") * 64,
                "artifact": f"https://example.invalid/{name}.zip",
                "created": release["published_at"],
                "downloads": 0,
                "updates": 0,
            }

        with tempfile.TemporaryDirectory() as temp_dir:
            workdir = Path(temp_dir)
            (workdir / "additional_plugins.txt").write_text(
                "# ignored\nhttps://github.com/example/custom-plugin\n",
                encoding="utf-8",
            )
            old_cwd = Path.cwd()
            try:
                os.chdir(workdir)
                with (
                    patch.object(generate_json, "fetch_json", side_effect=fetch_json),
                    patch.object(
                        generate_json, "get_repo_info", return_value=repo_info
                    ),
                    patch.object(
                        generate_json, "get_package_json", return_value=package
                    ),
                    patch.object(
                        generate_json, "get_plugin_json", return_value=plugin_json
                    ),
                    patch.object(generate_json, "get_releases", return_value=releases),
                    patch.object(
                        generate_json,
                        "build_version_object",
                        side_effect=build_version_object,
                    ),
                ):
                    generate_json.main()
            finally:
                os.chdir(old_cwd)

            stable = json.loads(
                (workdir / "public/plugins.json").read_text(encoding="utf-8")
            )
            testing = json.loads(
                (workdir / "public/testing_plugins.json").read_text(encoding="utf-8")
            )
            storefront = json.loads(
                (workdir / "public/storefront.json").read_text(encoding="utf-8")
            )

        self.assertEqual(
            {plugin["name"] for plugin in stable},
            {"OfficialStable", "Custom Plugin"},
        )
        self.assertEqual(
            {plugin["name"] for plugin in testing},
            {"OfficialTesting", "Custom Plugin"},
        )

        stable_plugin = next(
            plugin for plugin in stable if plugin["name"] == "Custom Plugin"
        )
        testing_plugin = next(
            plugin for plugin in testing if plugin["name"] == "Custom Plugin"
        )
        self.assertEqual(stable_plugin["id"], 8)
        # Testing IDs are synced to their stable counterpart, so this is 8 and
        # not the 12 that the independent testing ID space would have assigned.
        self.assertEqual(testing_plugin["id"], stable_plugin["id"])
        self.assertEqual(stable_plugin["updated"], "2026-01-01T00:00:00Z")
        self.assertEqual(testing_plugin["updated"], "2026-02-01T00:00:00Z")
        self.assertEqual(
            [version["name"] for version in stable_plugin["versions"]], ["1.0.0"]
        )
        self.assertEqual(
            [version["name"] for version in testing_plugin["versions"]],
            ["2.0.0-beta.1", "1.0.0"],
        )
        self.assertEqual(built_tags, ["v2.0.0-beta.1", "v1.0.0"])
        self.assertEqual(
            storefront["plugins"]["custom plugin"]["warnings"],
            [
                {
                    "kind": "large-plugin",
                    "name": "3.0.0",
                    "tag": "v3.0.0",
                    "repository": "example/custom-plugin",
                    "size_bytes": 70_000_000,
                    "limit_bytes": 67_108_864,
                    "included": False,
                    "prerelease": False,
                },
                {
                    "kind": "large-plugin",
                    "name": "2.0.0-beta.1",
                    "tag": "v2.0.0-beta.1",
                    "repository": "example/custom-plugin",
                    "size_bytes": 70_000_000,
                    "limit_bytes": 67_108_864,
                    "included": True,
                    "prerelease": True,
                },
            ],
        )
        self.assertEqual(testing_plugin["author"], "Decky Author")
        self.assertEqual(testing_plugin["tags"], ["utility"])
        # No publish.image in this plugin.json, so both entries get the repo card.
        self.assertEqual(
            stable_plugin["image_url"],
            "https://opengraph.githubassets.com/1/example/custom-plugin",
        )
        self.assertEqual(testing_plugin["image_url"], stable_plugin["image_url"])

    def test_main_preserves_four_component_release_identity(self):
        repository = "example/friendeck"
        source_url = f"https://github.com/{repository}"
        repo_info = {
            "default_branch": "main",
            "description": "Friend activity",
            "created_at": "2025-01-01T00:00:00Z",
            "updated_at": "2026-09-01T00:00:00Z",
        }
        package = {"name": "friendeck", "author": "Your Name <you@example.com>"}
        plugin_json = {"name": "Friendeck"}
        releases = [
            {
                "tag_name": "0.7.6",
                "html_url": f"{source_url}/releases/tag/0.7.6",
                "published_at": "2026-02-01T00:00:00Z",
                "prerelease": False,
                "assets": [
                    {
                        "id": 76,
                        "name": "Friendeck.zip",
                        "size": 1_000,
                        "digest": f"sha256:{'a' * 64}",
                        "browser_download_url": (
                            f"{source_url}/releases/download/0.7.6/Friendeck.zip"
                        ),
                    }
                ],
            },
            {
                "tag_name": "0.7.6.5",
                "html_url": f"{source_url}/releases/tag/0.7.6.5",
                "published_at": "2026-01-01T00:00:00Z",
                "prerelease": False,
                "assets": [
                    {
                        "id": 765,
                        "name": "Friendeck.zip",
                        "size": 1_000,
                        "digest": f"sha256:{'b' * 64}",
                        "browser_download_url": (
                            f"{source_url}/releases/download/0.7.6.5/Friendeck.zip"
                        ),
                    }
                ],
            },
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            workdir = Path(temp_dir)
            (workdir / "additional_plugins.txt").write_text(
                f"{source_url}\n", encoding="utf-8"
            )
            old_cwd = Path.cwd()
            try:
                os.chdir(workdir)
                with (
                    patch.object(generate_json, "fetch_json", side_effect=[[], []]),
                    patch.object(
                        generate_json, "get_repo_info", return_value=repo_info
                    ),
                    patch.object(
                        generate_json, "get_package_json", return_value=package
                    ),
                    patch.object(
                        generate_json, "get_plugin_json", return_value=plugin_json
                    ),
                    patch.object(generate_json, "get_releases", return_value=releases),
                    patch.object(generate_json, "resolve_image_url", return_value=""),
                    patch.object(
                        generate_json,
                        "calculate_hash",
                        side_effect=AssertionError("Unexpected artifact download"),
                    ),
                ):
                    generate_json.main()
            finally:
                os.chdir(old_cwd)

            catalogs = {
                channel: json.loads(
                    (workdir / f"public/{filename}").read_text(encoding="utf-8")
                )
                for channel, filename in (
                    ("stable", "plugins.json"),
                    ("testing", "testing_plugins.json"),
                )
            }
            version_lists = {
                channel: json.loads(
                    (workdir / f"public/{filename}").read_text(encoding="utf-8")
                )
                for channel, filename in (
                    ("stable", "plugins_versions.json"),
                    ("testing", "testing_plugins_versions.json"),
                )
            }
            storefront = json.loads(
                (workdir / "public/storefront.json").read_text(encoding="utf-8")
            )

        for channel, catalog in catalogs.items():
            with self.subTest(channel=channel):
                self.assertEqual([plugin["name"] for plugin in catalog], ["Friendeck"])
                self.assertEqual(catalog[0]["author"], "Your Name <you@example.com>")
                self.assertEqual(
                    [
                        (version["name"], version["hash"], version["artifact"])
                        for version in catalog[0]["versions"]
                    ],
                    [
                        (
                            "0.7.6.5",
                            "b" * 64,
                            f"{source_url}/releases/download/0.7.6.5/Friendeck.zip",
                        ),
                        (
                            "0.7.6",
                            "a" * 64,
                            f"{source_url}/releases/download/0.7.6/Friendeck.zip",
                        ),
                    ],
                )
                # Decky's update check: the newest version, not the latest published.
                self.assertEqual(
                    version_lists[channel],
                    {
                        "Friendeck": [
                            "0.7.6.5",
                            "b" * 64,
                            f"{source_url}/releases/download/0.7.6.5/Friendeck.zip",
                        ]
                    },
                )

        metadata = storefront["plugins"]["friendeck"]
        self.assertEqual(metadata["catalog_names"], ["Friendeck"])
        self.assertEqual(metadata["provenance"], "extended")
        self.assertEqual(metadata["source_urls"], [source_url])
        self.assertCountEqual(
            metadata["versions"],
            [
                {
                    "name": "0.7.6",
                    "hash": "a" * 64,
                    "tag": "0.7.6",
                    "repository": repository,
                    "source_url": source_url,
                    "release_url": f"{source_url}/releases/tag/0.7.6",
                },
                {
                    "name": "0.7.6.5",
                    "hash": "b" * 64,
                    "tag": "0.7.6.5",
                    "repository": repository,
                    "source_url": source_url,
                    "release_url": f"{source_url}/releases/tag/0.7.6.5",
                },
            ],
        )

    def test_main_publishes_storefront_metadata_for_same_name_repositories(self):
        base_stable = [
            {
                "id": 7,
                "name": "Shared Plugin",
                "versions": [
                    {
                        "name": "0.9.0",
                        "hash": "f" * 64,
                        "artifact": "https://example.invalid/official.zip",
                    }
                ],
            }
        ]
        repository_releases = {
            ("owner", "one"): [
                {
                    "tag_name": "v2.0.0",
                    "html_url": "https://github.com/owner/one/releases/tag/v2.0.0",
                    "prerelease": False,
                    "metadata_hash": "b" * 64,
                }
            ],
            ("owner", "two"): [
                {
                    "tag_name": "v1.0.0",
                    "html_url": "https://github.com/owner/two/releases/tag/v1.0.0",
                    "prerelease": False,
                    "metadata_hash": "a" * 64,
                }
            ],
        }
        repo_info = {
            "default_branch": "main",
            "description": "Repository description",
            "created_at": "2025-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }
        package = {"name": "shared-plugin", "author": "Decky Author"}
        plugin_json = {"name": "Shared Plugin"}

        def fetch_json(url):
            if url == generate_json.PLUGINS_URL:
                return copy.deepcopy(base_stable)
            return []

        def build_version_object(release, existing_plugin=None, policy=None):
            del existing_plugin, policy
            name = release["tag_name"].lstrip("v")
            return {
                "name": name,
                "hash": release["metadata_hash"],
                "artifact": f"https://example.invalid/{name}.zip",
                "created": "2026-01-01T00:00:00Z",
                "downloads": 0,
                "updates": 0,
            }

        with tempfile.TemporaryDirectory() as temp_dir:
            workdir = Path(temp_dir)
            (workdir / "additional_plugins.txt").write_text(
                "\n".join(
                    (
                        "https://github.com/owner/one",
                        "https://github.com/owner/two",
                    )
                )
                + "\n",
                encoding="utf-8",
            )
            (workdir / "store_sources.json").write_text(
                json.dumps(
                    {
                        "Shared Plugin": [
                            "https://github.com/owner/official",
                        ]
                    }
                ),
                encoding="utf-8",
            )
            static = workdir / "static"
            static.mkdir()
            for name in ("index.html", "storefront.css", "storefront.js"):
                (static / name).write_text(name, encoding="utf-8")
            old_cwd = Path.cwd()
            try:
                os.chdir(workdir)
                with (
                    patch.object(generate_json, "fetch_json", side_effect=fetch_json),
                    patch.object(
                        generate_json, "get_repo_info", return_value=repo_info
                    ),
                    patch.object(
                        generate_json, "get_package_json", return_value=package
                    ),
                    patch.object(
                        generate_json, "get_plugin_json", return_value=plugin_json
                    ),
                    patch.object(
                        generate_json,
                        "get_releases",
                        side_effect=lambda owner, repo: repository_releases[
                            (owner, repo)
                        ],
                    ),
                    patch.object(
                        generate_json,
                        "build_version_object",
                        side_effect=build_version_object,
                    ),
                ):
                    generate_json.main()
            finally:
                os.chdir(old_cwd)

            storefront = json.loads(
                (workdir / "public/storefront.json").read_text(encoding="utf-8")
            )
            stable = json.loads(
                (workdir / "public/plugins.json").read_text(encoding="utf-8")
            )
            published = {path.name for path in (workdir / "public").iterdir()}

        self.assertEqual(storefront["schema_version"], 1)
        self.assertEqual(storefront["plugins"]["shared plugin"]["provenance"], "both")
        self.assertEqual(
            storefront["plugins"]["shared plugin"]["source_urls"],
            [
                "https://github.com/owner/official",
                "https://github.com/owner/one",
                "https://github.com/owner/two",
            ],
        )
        self.assertEqual(
            storefront["plugins"]["shared plugin"]["versions"],
            [
                {
                    "name": "1.0.0",
                    "hash": "a" * 64,
                    "tag": "1.0.0",
                    "repository": "owner/two",
                    "source_url": "https://github.com/owner/two",
                    "release_url": "https://github.com/owner/two/releases/tag/v1.0.0",
                },
                {
                    "name": "2.0.0",
                    "hash": "b" * 64,
                    "tag": "2.0.0",
                    "repository": "owner/one",
                    "source_url": "https://github.com/owner/one",
                    "release_url": "https://github.com/owner/one/releases/tag/v2.0.0",
                },
            ],
        )
        self.assertTrue(
            {
                "plugins.json",
                "testing_plugins.json",
                "storefront.json",
                "audit.json",
                "index.html",
                "storefront.css",
                "storefront.js",
            }.issubset(published)
        )
        self.assertFalse(any("storefront" in entry for entry in stable))

    def test_main_annotates_merged_entries_with_the_official_version(self):
        base_stable = [
            {
                "id": 7,
                "name": "Merged Plugin",
                "description": "Official description",
                "updated": "2025-01-01T00:00:00Z",
                "versions": [
                    {
                        "name": "1.0.0",
                        "hash": "a" * 64,
                        "artifact": "https://example.invalid/official.zip",
                        "created": "2025-01-01T00:00:00Z",
                    }
                ],
            },
            {
                "id": 8,
                "name": "Unconfigured Plugin",
                "description": "Unconfigured description",
                "updated": "2024-01-01T00:00:00Z",
                "versions": [
                    {
                        "name": "1.0.0",
                        "hash": "b" * 64,
                        "artifact": "https://example.invalid/unconfigured.zip",
                        "created": "2024-02-01T00:00:00Z",
                    }
                ],
            },
        ]
        repo_info = {
            "default_branch": "main",
            "description": "Repository description",
            "created_at": "2025-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }
        plugin_json = {"name": "Merged Plugin"}
        package = {
            "name": "merged-plugin",
            "author": {"name": "Decky Author"},
            "description": "Plugin description",
            "keywords": "utility",
        }
        releases = [{"tag_name": "v2.0.0", "prerelease": False}]

        def fetch_json(url):
            if url == generate_json.PLUGINS_URL:
                return copy.deepcopy(base_stable)
            return []

        def build_version_object(release, existing_plugin=None, policy=None):
            del existing_plugin, policy
            return {
                "name": release["tag_name"].lstrip("v"),
                "hash": "c" * 64,
                "artifact": "https://example.invalid/2.0.0.zip",
                "created": "2026-01-01T00:00:00Z",
                "downloads": 0,
                "updates": 0,
            }

        with tempfile.TemporaryDirectory() as temp_dir:
            workdir = Path(temp_dir)
            (workdir / "additional_plugins.txt").write_text(
                "https://github.com/example/merged-plugin\n", encoding="utf-8"
            )
            old_cwd = Path.cwd()
            try:
                os.chdir(workdir)
                with (
                    patch.object(generate_json, "fetch_json", side_effect=fetch_json),
                    patch.object(
                        generate_json, "get_repo_info", return_value=repo_info
                    ),
                    patch.object(
                        generate_json, "get_package_json", return_value=package
                    ),
                    patch.object(
                        generate_json, "get_plugin_json", return_value=plugin_json
                    ),
                    patch.object(generate_json, "get_releases", return_value=releases),
                    patch.object(
                        generate_json,
                        "build_version_object",
                        side_effect=build_version_object,
                    ),
                ):
                    generate_json.main()
            finally:
                os.chdir(old_cwd)

            stable = json.loads(
                (workdir / "public/plugins.json").read_text(encoding="utf-8")
            )

        merged = next(plugin for plugin in stable if plugin["name"] == "Merged Plugin")
        unconfigured = next(
            plugin for plugin in stable if plugin["name"] == "Unconfigured Plugin"
        )
        self.assertTrue(
            merged["description"].startswith(
                "Official store has 1.0.0; this store has 2.0.0."
            )
        )
        self.assertEqual(merged["updated"], "2026-01-01T00:00:00Z")
        self.assertEqual(unconfigured["updated"], "2024-02-01T00:00:00Z")
        self.assertEqual(unconfigured["description"], "Unconfigured description")

    def test_main_annotates_once_when_two_repositories_share_a_plugin_name(self):
        """The note reports the store, not this catalog's own earlier merge.

        A fork in additional_plugins.txt and the store's own source repository
        both resolve to one plugin name, so the entry is merged into twice. The
        second merge must not read the first merge back as the official version.
        """
        base_stable = [
            {
                "id": 7,
                "name": "Merged Plugin",
                "description": "Official description",
                "updated": "2025-01-01T00:00:00Z",
                "versions": [
                    {
                        "name": "1.0.0",
                        "hash": "a" * 64,
                        "artifact": "https://example.invalid/official.zip",
                        "created": "2025-01-01T00:00:00Z",
                    }
                ],
            }
        ]
        repo_info = {
            "default_branch": "main",
            "description": "Repository description",
            "created_at": "2025-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }
        plugin_json = {"name": "Merged Plugin"}
        package = {
            "name": "merged-plugin",
            "author": {"name": "Decky Author"},
            "description": "Plugin description",
            "keywords": "utility",
        }

        def get_releases(owner, repo):
            del owner
            tag = "v2.0.0-fork.2" if repo == "fork-plugin" else "v2.0.0"
            return [{"tag_name": tag, "prerelease": False}]

        def build_version_object(release, existing_plugin=None, policy=None):
            del existing_plugin, policy
            name = release["tag_name"].lstrip("v")
            return {
                "name": name,
                "hash": "c" * 64,
                "artifact": f"https://example.invalid/{name}.zip",
                "created": "2026-01-01T00:00:00Z",
                "downloads": 0,
                "updates": 0,
            }

        def fetch_json(url):
            if url == generate_json.PLUGINS_URL:
                return copy.deepcopy(base_stable)
            return []

        with tempfile.TemporaryDirectory() as temp_dir:
            workdir = Path(temp_dir)
            # The fork is read first, so it is the merge the second pass could
            # mistake for the official store.
            (workdir / "additional_plugins.txt").write_text(
                "https://github.com/example/fork-plugin\n", encoding="utf-8"
            )
            (workdir / "store_plugins.txt").write_text(
                "https://github.com/example/upstream-plugin\n", encoding="utf-8"
            )
            old_cwd = Path.cwd()
            try:
                os.chdir(workdir)
                with (
                    patch.object(generate_json, "fetch_json", side_effect=fetch_json),
                    patch.object(
                        generate_json, "get_repo_info", return_value=repo_info
                    ),
                    patch.object(
                        generate_json, "get_package_json", return_value=package
                    ),
                    patch.object(
                        generate_json, "get_plugin_json", return_value=plugin_json
                    ),
                    patch.object(
                        generate_json, "get_releases", side_effect=get_releases
                    ),
                    patch.object(
                        generate_json,
                        "build_version_object",
                        side_effect=build_version_object,
                    ),
                ):
                    generate_json.main()
            finally:
                os.chdir(old_cwd)

            stable = json.loads(
                (workdir / "public/plugins.json").read_text(encoding="utf-8")
            )

        merged = next(plugin for plugin in stable if plugin["name"] == "Merged Plugin")
        self.assertTrue(
            merged["description"].startswith(
                "Official store has 1.0.0; this store has 2.0.0."
            ),
            merged["description"],
        )
        self.assertEqual(
            merged["description"].count(generate_json.OFFICIAL_VERSION_NOTE_PREFIX),
            1,
            merged["description"],
        )


if __name__ == "__main__":
    unittest.main()

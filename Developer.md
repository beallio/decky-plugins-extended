# Developer Guide

[Back to the user guide](README.md)

The generator fetches, hashes, and merges custom GitHub releases into the
upstream Deckbrew stable and testing catalogs.

Use the shared orchestration workflow for new work: `scripts/orchestration/new-plan SLUG`
returns a private plan path; edit that returned path, then run
`scripts/orchestration/validate-plan SLUG`. Submit review text through
`scripts/orchestration/submit-review` on stdin, binding it to the captured run, round,
plan version, and implementation head. Do not commit plans, reviews, or session logs.
The retained audit evidence and design rationale are not templates for new process records.

## The two plugin lists

The generator reads the union of two files:

- `additional_plugins.txt` is hand-maintained and holds only plugins the
  official Decky store does not carry.
- `store_plugins.txt` is generated and holds the source repositories behind
  plugins the official store already publishes. Entries here merge into the
  store's own catalog entry, so the extended catalog can offer a release before
  the official store has ingested it.

Regenerate the derived files with:

```bash
uv run store_discovery.py
```

The official store's catalog API carries no repository field, so discovery
resolves the submodule map in `SteamDeckHomebrew/decky-plugin-database`, which
is how every plugin enters the official store. It keeps a submodule only when
the repository is on GitHub, is not archived, is absent from
`additional_plugins.txt`, has a `plugin.json` name that matches a published
store plugin, and publishes at least one non-draft, non-prerelease single-zip
release the official store does not already carry. Every rejection is printed
with its reason. A successful refresh writes four files: `store_plugins.txt`,
`store_versions.json`, `store_sources.json`, and `store_catalogs.json`.
`--check` exits 1 when an output is stale or an official catalog outage prevents
a freshness check. Use `--catalogs-output PATH` to change the snapshot path for
an isolated discovery run; normal builds read `store_catalogs.json`.

## Versions the official store already publishes

Discovery also writes `store_versions.json`, mapping each tracked repository to
the versions the official stable and testing stores already publish. Both the
generator and the audit worklist producer read that one file, so they can never
disagree about which artifact the official store is responsible for:

- the generator does not build or publish those versions, so the catalog serves
  the store's own artifact for them;
- the worklist producer does not enumerate those releases, so the audit spends
  its budget only on the versions this catalog uniquely ships.

The two halves are one decision, not two. A repository's GitHub release asset
for a given tag is frequently *not* the artifact the official store built for
that same version, so skipping the audit alone would ship unaudited bytes. By
also declining to republish them, every version this catalog serves is either
the official store's own artifact or one this repository audited.

If the map is missing, nothing is deferred: every release is published and
audited, which is the behaviour from before discovery existed. A stale map only
means the audit re-scans a version the store has since ingested.

The results are committed rather than resolved at run time. Deriving them live
would make the audit worklist depend on a mutable external input, so two runs
could legitimately disagree about which repositories and releases are in scope,
and a pull request could not show the corpus changing.

Because a discovered plugin is a configured repository, `check_for_updates`
treats it as managed and stops polling the official store for it. That is
deliberate: the merge replaces an upstream row whenever this catalog's artifact
for the same version hashes differently, so an unsuppressed upstream check
would report the official identity as missing on every run and trigger a
rebuild loop.

The update check applies the same store-version deferrals and oversized-release
eligibility as the generator. It does not hash versions supplied by the official
store, and it does not fail on oversized releases that the generator cannot
publish.

## Archived repositories

The worklist producer also skips a repository GitHub reports as archived, and
records no repository error for it. An archived repository is read-only, so it
can never publish another release: every artifact it ships is already covered
by the verdicts on record, and re-auditing it each run can only repeat work
that cannot change. Skipping it leaves those published verdicts untouched,
because a verdict delta only adds.

Archival is a repository lifecycle fact, not a defect in an artifact, so it is
never an audit error. If a caller audits an archived release directly, the
audit runs to completion and records the classification its findings earn.

## Add a plugin the official store does not carry

Add the plugin repository URL to `additional_plugins.txt`, one URL per line:

```text
https://github.com/beallio/SDH-Ludusavi
```

If a repository is renamed or transferred, confirm that it is still the same
project and replace its URL in this list. The scheduled audit rejects a different
repository name returned by GitHub with `repository-metadata-identity-mismatch`
and records an incomplete audit (exit 4). Keep this identity check enabled. After
the source change is merged, start a new scheduled audit against that revision.
Verdicts are repository-specific; audit the releases under the new URL instead
of copying verdicts from the old repository.

Remove unavailable repositories, release-less forks, and sources with unreadable
required root metadata from the additional list when they are no longer usable.
Removing a fork does not remove the official plugin source tracked separately in
`store_plugins.txt`.

When a scheduled audit fails, the workflow opens one issue with the
`audit-failure` label. The issue lists each `AUDIT_ERROR` and `BLOCK` report.
Later failed runs add a comment only when the error list changes. The next fully
successful run closes the issue.

Each repository must have:

- A `plugin.json` file on its default branch with a `name` field. Decky
  identifies an installed plugin by that name, so the catalog entry has to use
  it or the store will never match the plugin you have installed and will never
  offer updates. A repository without `plugin.json` falls back to the
  `package.json` name, which usually differs (`sdh-ludusavi` vs
  `SDH-Ludusavi`) and has that consequence.
- A `package.json` file on its default branch, used for the author and as the
  fallback source for the description and tags.
- At least one GitHub release.
- Exactly one `.zip` asset on every release that should appear in the catalogs.

When importing sources from another registry, check these requirements first.
This project does not read that registry's asset filters or metadata subdirectory
settings. A source with metadata only in a subdirectory or no single-ZIP release
needs explicit support before it can be added here.

Tags and the description come from `plugin.json`'s `publish` block, matching
the official store; `package.json` `keywords` and `description` are only the
fallback. A plugin that declares `"flags": ["root"]` also gets a `root` tag,
because that is how the store card decides to show its "runs as root" warning.

Authors come from `package.json`: string values are kept as supplied, and npm
author objects use their `name` field. Template-style names are displayed by
design and are not filtered. A missing author key or missing object name falls
back to the repository owner.
Merged official entries keep their existing author metadata.

Store card images come from `plugin.json`'s `publish.image`, the same field the
official store ingests. Cards are 320x200 and cropped with `object-fit: cover`,
so a wide banner works better than a tall icon. A repository that has no image,
still carries the template's placeholder (which points at the loader's own
repo), or whose image URL is gone falls back to the GitHub repository card at
`https://opengraph.githubassets.com/1/<owner>/<repo>`. To give a plugin a proper
image, get its author to set `publish.image` upstream.

Artwork checks use a separate HTTP session with no automatic retries. A rate
limit, server error, or network timeout keeps the configured image URL without
waiting for `Retry-After`. A HEAD response of 403, 404, 405, or 410 is checked
once with GET before deciding whether the image is gone. Release downloads and
hash verification keep their existing retry and size policies.

Release tags are reduced to the version they contain, so `Release-0.7.1` and
`decky-romm-sync-v0.30.1` become `0.7.1` and `0.30.1`. Decky validates store
versions as semver before offering an update and silently ignores anything
else. Tags with no version in them at all (`nightly`, `dev-build`) are passed
through unchanged; keep those as GitHub prereleases so they stay out of the
stable catalog.

Two through four numeric components are preserved. For example, `v0.7.6.5`
becomes `0.7.6.5`, not `0.7.6`. The fourth component is a numeric revision:
`0.7.6.10 > 0.7.6.9`, and an omitted revision has the same precedence as zero.
A revision prerelease ranks below its corresponding release but above the
previous revision. Five-component tags are not reduced to shorter identities.
Catalog rows, source metadata, and audit matching all keep the fourth component;
audit matching still requires the exact case-sensitive tag and artifact hash.

Stable releases are included in both catalogs. GitHub prereleases are included
only in the testing catalog. Releases with zero or multiple `.zip` assets are
skipped. The `pr-builds` prerelease is also skipped: it holds pull request test
builds for Decky Loader's Testing page, not a version.

The official feeds can list a plugin before it has any published versions.
The generator keeps that entry available for GitHub release merging, preserving
its official ID. After merging, it omits entries that still have no versions
from each channel and logs a warning. Published entries still pass the normal
schema and hash checks before any output is written.

Every catalog entry's `updated` value is the latest valid publication timestamp
among its retained versions, calculated separately for Stable and Testing after
release filtering. UTC ordering selects the original timestamp string; equal
times keep the first encountered string. Existing entries without valid version
dates keep their upstream `updated` value. New entries without valid version
dates use JSON null, not repository activity. Repository creation dates are
unchanged.

## Landing page

`static/index.html` is copied into `public/` on every build and served at the
site root. `public/` is build output and gitignored, so anything that should be
published has to live in `static/`, not `public/`.

## Store sorting

Decky Loader sorts the store server-side: the frontend appends
`?sort_by=<name|date|downloads>&sort_direction=<asc|desc>` to the store URL and
renders the returned array in order. Static files ignore query strings, so the
Cloudflare Pages Function in `functions/_middleware.js` reorders
`plugins.json` and `testing_plugins.json` per request, matching what
`plugins.deckbrew.xyz` returns for the same query (code-point name comparison,
`created` for date, `downloads` for downloads). Requests without a recognized
`sort_by` are passed through untouched.

Versions within a plugin are ordered by semver, highest first, not by release
date. Decky only ever reads `versions[0]`, so a late hotfix to an old branch or
a rolling tag would otherwise sit on top and suppress update detection. Versions
with no parseable number (`nightly`, `dev-build`) sort last.

## Plugin update check

Decky Loader 3.3.0 and later checks for plugin updates with a separate request:
it appends `/versions` to the store URL and expects a JSON object that maps each
plugin name to its newest `[version, hash]`, plus the artifact URL when that
version has one. Earlier Decky versions read `versions[0]` from the full catalog
instead, so both give the same result.

`generate_json.py` writes these maps as `public/plugins_versions.json` and
`public/testing_plugins_versions.json`. A static host cannot serve a path below
a file, so the Pages Function answers `plugins.json/versions` and
`testing_plugins.json/versions` from those files. Without it, Pages returned the
landing page there, and Decky's update notices failed for this store.

## Install counts

Counts live in a D1 database rather than in the catalogs, which are rebuilt from
scratch on every deploy. The Pages Function folds them into the response before
sorting, so `sort_by=downloads` sees real numbers, and records a row when Decky
POSTs its increment after an install. Counts are *added* to whatever the entry
already carries, so plugins merged with an upstream entry keep Deckbrew's totals
and gain the installs made through this store. Without the binding everything
still works; custom entries just stay at zero.

On the website, main cards show **installs**: top-level `downloads + updates`.
This is also the value used by the **Total installs** sort option. Related cards
remain ranked and labeled by downloads only. Detail totals and version-history
columns show downloads and updates separately. A local static server does not
run the D1 middleware, so local card totals use only the generated JSON values.

Setup:

```sh
npx wrangler d1 create decky-plugin-counts
npx wrangler d1 execute decky-plugin-counts --remote --file=schema.sql
```

Then bind it in the Cloudflare Pages project under Settings -> Bindings as a D1
database with the variable name `DB`, for both Production and Preview.

The endpoint is unauthenticated, so anyone can POST to inflate a number. That is
acceptable for a personal store; do not read these as trustworthy statistics.

## Local development

This project uses [uv](https://docs.astral.sh/uv/) for Python dependency
management. Install `uv`, provide a GitHub token, and run the generator:

```sh
export GITHUB_TOKEN="your_personal_access_token"
uv run generate_json.py
```

`uv` installs the dependencies from `pyproject.toml` into an isolated virtual
environment. The generated catalogs are written to `public/plugins.json` and
`public/testing_plugins.json`, with their update-check version maps in
`public/plugins_versions.json` and `public/testing_plugins_versions.json`.

The HTTP transport requires `urllib3>=2.8.0`. Older versions have known issues
with HTTPS proxy TLS verification, oversized chunk-size headers, and chunked
Deflate streams. Keep the minimum in `pyproject.toml` and the resolved version
in `uv.lock` at or above this patched release.

Run the same local gates as CI with:

```sh
uv run ruff check .
uv run ruff format --check .
GITHUB_TOKEN=test-token uv run pytest -q
scripts/orchestration/run-quality-gates
```

The project quality gate also downloads the official actionlint v1.7.12
archive through `gh`, verifies the release checksum, and validates every GitHub
Actions workflow. Pytest exit 5 (no tests collected) is a failure. PR and
scheduled audit jobs install Semgrep 1.132.0 and assert that exact version.

The token must be able to read the configured repositories; the GitHub Actions
workflow uses its built-in `GITHUB_TOKEN`.

## Automation

Cloudflare Pages is connected to this repository and deploys on every push to
`main`. It runs `generate_json.py` as its build step, so the catalogs are
regenerated from upstream Deckbrew and GitHub at deploy time rather than being
committed — `public/` is gitignored and holds only local build output. The
build reads a `GITHUB_TOKEN` configured as an environment variable in the
Cloudflare Pages dashboard, and the same deploy publishes `functions/`.

The GitHub Actions workflow has three jobs. Its own workflow file is included in
the push paths so publishing changes take effect without a separate dispatch.

Both `build` and `refresh` first run `store_discovery.py`. When both official
catalog channels are available, it refreshes `store_plugins.txt`,
`store_versions.json`,
`store_sources.json`, and the raw official catalog pair in `store_catalogs.json`.
The official store publishes releases on its own schedule, so the committed
discovery outputs can become stale without a repository change.
`store_discovery.py --check` reports staleness without writing and is the form
to use locally or in a pre-commit hook.

`build` runs when generator inputs or the workflow change, every six hours, and
on manual dispatch. It generates both catalogs with `uv` and validates their
plugin IDs, names, version lists and SHA-256 hashes. It does not commit its
refreshed discovery outputs.

On `main`, a successful build stages only `public/plugins.json` and
`public/testing_plugins.json` under `RUNNER_TEMP` and uploads them with the
SHA-pinned official `actions/upload-pages-artifact` action. It does not publish
the storefront, audit pages, or Cloudflare `_headers` file.

`deploy-backup` depends only on `build`, not on `refresh` or Cloudflare. It uses
the SHA-pinned official `actions/deploy-pages` action with `pages: write` and
`id-token: write` permissions and the `github-pages` environment. Deployment is
restricted to `refs/heads/main`; a manual build on another branch cannot replace
the production backup. Failed generation or deployment leaves the last
successful Pages deployment in place.

The files are served at
`https://beallio.github.io/decky-plugins-extended/plugins.json` and
`https://beallio.github.io/decky-plugins-extended/testing_plugins.json`.
Cloudflare and GitHub generate independently, so releases fetched between their
builds can make their catalogs differ.

These URLs are file backups, not supported Decky custom-store endpoints.
Decky's frontend fetches the catalog with an `X-Decky-Version` header, which
requires a successful browser CORS preflight. GitHub Pages rejects `OPTIONS`
requests and does not apply the generator's Cloudflare `_headers` rules.
Pages also cannot run the sorting and install-count middleware. Plugin ZIP
downloads still depend on the artifact URLs in each catalog.

`refresh` runs every 6 hours and on manual dispatch. It is the single writer of
the four discovery outputs: after a successful live discovery, it commits and
pushes changed files. Counter-only changes to official download/update totals
do not create a new saved snapshot or trigger a push. A push made with
`GITHUB_TOKEN` raises no workflow event, so this cannot loop back into the
workflow, but Cloudflare does rebuild on it. The job therefore skips the deploy
hook on any run where it pushed.

Because Cloudflare only rebuilds on push, the catalog would otherwise stay
frozen at whatever upstream looked like at the last deploy. `check_for_updates.py`
compares the live catalog against the upstream catalog and the latest release of
every configured repository, and only when something is missing does the job
POST the Cloudflare deploy hook. The check asks whether a version is *absent* from the live entry
rather than whether the newest versions match, because merging GitHub releases
into upstream entries regularly leaves this catalog ahead of Deckbrew's.

For configured repositories, the update check verifies the highest eligible
version first. It checks an older release only when the newer one is blocked
or cannot be published. This avoids downloading obsolete ZIPs on every
scheduled run. If GitHub provides no SHA-256 digest and the browser download
fails, catalog hashing tries the authenticated GitHub asset API using that
release's exact asset ID. Both routes still use the download size and timeout
limits; an unverified asset stops the job rather than reusing a stored hash.

To enable it, create a deploy hook under Pages -> Settings -> Builds &
deployments -> Deploy hooks, and store the URL as the repository secret
`CLOUDFLARE_DEPLOY_HOOK`. Without the secret the job fails loudly rather than silently
skipping the rebuild.

### Official store outages

Discovery, update checking, and generation use the same paired-catalog loader
in `store_catalog.py`. If either official channel cannot be fetched or has an
invalid catalog structure, the loader uses both channels from the last saved
`store_catalogs.json`. It never combines a fresh channel with a saved channel,
uses merged `public/` output as an official source, or substitutes an empty
catalog after a failed request.

The saved snapshot has a UTC `captured_at` timestamp. Each fallback emits a
warning with that timestamp; GitHub Actions also receives a workflow warning.
There is no automatic age cutoff. Official entries can remain stale during a
long outage, while current GitHub releases can still be checked and generated.
The storefront has no separate outage indicator.

During an outage, discovery validates and preserves its existing repository,
version, and source files, reports `refreshed=false`, and skips publication.
The later update check can still request a rebuild for a confirmed change, and
Cloudflare can build with the committed snapshot. An outage alone does not
request a rebuild. `--check` returns nonzero because it cannot establish live
freshness.

A missing or malformed saved catalog is fatal when live retrieval fails.
Missing or invalid discovery metadata also stops an offline discovery run.
Successful live retrieval can replace a corrupt snapshot on the next complete
refresh. Existing artifact identity, hash, and security-policy checks remain
in effect; this fallback does not suppress their failures.

## Security auditing

The pull-request and scheduled audit workflows statically inspect configured
plugin repositories and every catalog-eligible release ZIP. The checked-in
policy currently uses `enforcement.mode: enforce`. Catalog generation excludes
only a `CURRENT` effective `BLOCK`: the exact release key and the current
artifact SHA-256 must match the durable verdict. `MANUAL_REVIEW`, release-local
`AUDIT_ERROR`, `STALE_HASH`, and `UNKNOWN` remain eligible under the fail-open
catalog policy. The audit never imports, executes, installs, or sources plugin
code.

## What is scanned

- **Archive safety**: path traversal, zip bombs, setuid/setgid files (directory
  entries are exempt because those bits grant no privilege on a directory),
  device files, symlink escapes, duplicate paths, and oversized members.
- **Source vs artifact comparison**: unexpected files and differing file
  contents between the tagged repository source and the release ZIP, with
  generated build output excluded from comparison.
- **Plugin metadata**: `plugin.json` and `package.json` validity, declared
  permissions and flags, and version consistency.
- **Privilege and system access**: `sudo`, `pkexec`, kernel-module loading,
  `systemctl`, `iptables`, filesystem mounting, and other privileged operations.
- **Dangerous patterns**: `os.system`, `subprocess` with `shell=True`,
  `eval`/`exec`, `curl | sh`, and similar execution primitives.
- **Persistence**: systemd services, cron jobs, `LD_PRELOAD`, shell-profile
  modification, and udev rule installation.
- **Sensitive data access**: SSH private keys, Steam authentication files,
  `/etc/shadow`, and credential-file paths.
- **Network behaviour**: extracted URLs, domains, telemetry endpoints, disabled
  TLS verification, and hard-coded authorization headers.
- **Obfuscation**: large base64 payloads, `marshal.loads`, `pickle.loads`,
  packed scripts, and dynamic remote code loading.
- **Native binaries**: ELF, PE, AppImage, and shared-library detection by magic
  bytes.
- **Secrets**: private keys, GitHub tokens, and cloud-provider credentials,
  redacted in every report surface.
- **Malware**: ClamAV signature scanning of safely extracted contents.
- **Dependency vulnerabilities**: Trivy scans both the shipped release ZIP and
  the repository source at the release's exact commit, so source lockfiles are
  checked even when they are omitted from the bundle. Findings identify whether
  they came from the artifact or source tree.
- **Syntax-aware static analysis**: Semgrep runs a small vendored ruleset with
  registry access, telemetry, and version checks disabled at scan time. Semgrep
  findings are advisory and can classify no higher than `MANUAL_REVIEW` while
  their Decky-plugin false-positive rate is being measured.

## What is not guaranteed

A passing audit does **not** prove a plugin is safe. Static analysis cannot
detect all threats, evaluate runtime behaviour, or inspect obfuscation that
perfectly mimics benign code. The audit identifies suspicious behaviour; it
does not certify a plugin.

## Classifications

| Classification | Meaning |
|---|---|
| `PASS` | No blocking or review-required findings. Archive safe. No unexplained binaries. |
| `PASS_WITH_WARNINGS` | Minor issues such as low/medium vulnerabilities, ordinary network usage, or an unavailable optional scanner. |
| `MANUAL_REVIEW` | Root flag, sudo, native binaries, systemd changes, obfuscated code, or a high-severity dependency vulnerability. |
| `BLOCK` | A structural artifact fact: a malware signature; archive traversal or an escaping symlink; a compression-ratio, total-size, file-count, or single-file-size archive bomb limit; a setuid/setgid non-directory member; a device file; or a named pipe. |
| `AUDIT_ERROR` | This release attempt or repository worklist-preparation outcome could not reach a conclusion because of a bounded-download failure, corrupt ZIP, required-scanner failure, repository-local upstream failure, or other local error. |

`BLOCK` is restricted by `security-policy.yml` to the structural facts listed
above. Behavioural findings such as privileged commands, shell downloads,
destructive-looking text, or secret-shaped literals remain visible and inform
the rarity-ranked review queue, but they classify no higher than
`MANUAL_REVIEW` and never remove a plugin from the catalog.

## Enforcement and catalog gating

The current policy is **enforce**. A completed `BLOCK` exits 2 and
`MANUAL_REVIEW` exits 3. A release-local incomplete audit uses exit 4 only after
safe sibling reports and verdict deltas have been checkpointed; its prior
completed verdict is preserved. Exit 1 is reserved for run-global policy,
verdict-store, aggregation, or output-integrity failures, whose outputs are not
safe to publish. Mixed release outcomes use precedence 1, 4, 2, 3, 0.

Report-only remains supported but inactive. To use it explicitly, change
`security-policy.yml`:

```yaml
enforcement:
  mode: report-only
```

In report-only mode findings remain visible, but completed `BLOCK` and
`MANUAL_REVIEW` results do not make the command fail. Release-local and
run-global integrity failures remain distinct.

## Running an audit locally

```sh
export GITHUB_TOKEN="your_personal_access_token"

# Audit all configured plugins:
uv run python audit_plugins.py --all --output-dir security-reports

# Audit plugins changed in the current branch relative to main:
uv run python audit_plugins.py --changed --base-ref origin/main

# Audit a single repository:
uv run python audit_plugins.py --repository https://github.com/owner/repo

# Fast one-release smoke/debug audit (the only newest-release-only mode):
uv run python audit_plugins.py --repository https://github.com/owner/repo --latest-only

# Run one deterministic shard of the full worklist:
uv run python audit_plugins.py --all --shard-count 14 --shard-index 0
```

Reports are written to `security-reports/security-report.json` and
`security-reports/security-report.md`. A progress manifest, isolated verdict
delta, and report are written atomically after every release. Resume skips only
an exact completed identity: canonical repository, GitHub release ID, asset ID,
current artifact hash, resolved source commit, and audit-context hash. Work is
ordered by canonical `owner/repo`, then release timestamp, release ID, and asset
ID; releases are newest-first within each repository. Generated reports are
gitignored.

## Reviewing reports

Open `security-reports/security-report.md` for the human-readable summary.
Each finding includes a `rule_id`, severity, classification, file path, line
number, and redacted evidence. Start with `BLOCK` findings, then
`MANUAL_REVIEW`, and follow the recommended-actions section.

## Adding a narrow allowlist exception

Exceptions must be scoped to a specific artifact by its exact SHA-256 hash.
Add an entry to `security-allowlist.yml` and open a pull request for review:

```yaml
exceptions:
  - repository: owner/plugin-name
    release: "1.2.3"
    artifact_sha256: "exact-64-character-hex-sha256-of-the-release-zip"
    rule: ROOT_ACCESS
    reason: >
      Hardware-control plugin requires a documented privileged helper to
      access GPU registers. Binary audited separately.
    approved_by: security-reviewer
    expires: "2027-01-01"
```

- Every rule in the policy's live `blockable_rules` set requires a canonical
  lowercase 64-character `artifact_sha256` matching the current artifact; it
  cannot use `"any"`. Non-blockable exceptions may use `"any"` only with an
  exact repository, release, rule, approval, reason, and unexpired date scope.
- Entries expire automatically; expired entries produce a warning but do not
  silently apply.
- There is no global "ignore all findings" switch.

## Why artifact SHA-256 is used

Mutable release tags can be force-pushed to point at a different commit, and
GitHub release assets can be replaced without changing the tag name. Allowlist
entries therefore use the downloaded ZIP's SHA-256, while audit cache entries
also bind the release/asset identity, audit context, and resolved tag commit.

GitHub's digest is trusted only when it is exactly `sha256:` followed by 64 hex
characters. Digest-backed releases can use a compatible pre-download cache hit.
Digestless releases always perform one bounded artifact stream to prove the
current bytes before reusing extraction/scanner results; a catalog's old hash is
never reused merely because its version and URL match. Cache identity includes
the artifact, release/asset, resolved source commit, policy, allowlist, vendored
Semgrep rules, scanner executables/versions, and available ClamAV/Trivy database
freshness. Trivy database identity is normalized to its positive `Version` and
non-empty `UpdatedAt`; volatile local `DownloadedAt` metadata cannot change the
context hash. Scheduled runs bypass report-cache hits when database freshness
cannot be established.

Verdict lookup reports `CURRENT` for an exact release-key/hash match,
`STALE_HASH` for an absent or different stored hash, and `UNKNOWN` for no
verdict. The latter two are explicit fail-open audit records in `audit.json` and
`audit.html`; the public `plugins.json` and `testing_plugins.json` schemas do not
change.

Repository identities accept only
`https://github.com/<owner>/<repo>` with an optional trailing slash and are
canonicalized to lowercase owner/repository keys. Credentials, ports, query or
fragment data, `.git`, encoded separators, and extra path segments are rejected.
The tracked verdict store is validated through every nested record and never
falls back to `.audit-cache`.

Downloads are streamed once with policy limits: release ZIPs are capped at
67,108,864 bytes, source archives at 268,435,456 bytes, connect/read timeouts are
10/60 seconds, and chunks are 1,048,576 bytes. A release whose GitHub metadata
already declares a larger ZIP is excluded from the audit worklist. If GitHub
provides its SHA-256 digest, the catalog can still publish that release without
downloading it and the storefront labels it as a large, unaudited release. A
large release without a digest is omitted from the catalog. Missing, incorrect,
or changed size metadata can still cause a bounded worker download to fail
closed; partial files are removed. A release download that still gets
connection or HTTP errors after the session's urllib3 retries is tried up to
three times in total, 30 seconds apart. GitHub release assets sometimes return
HTTP 500 for longer than urllib3's about 14-second retry window.

## Why untrusted plugin code is never executed

Every external plugin repository is treated as hostile input. The audit reads
file bytes, parses metadata and lock files, and performs static pattern
matching. It never imports Python modules from the plugin, runs shell scripts,
executes installers, or runs `npm install` or `pip install` inside plugin source
trees. This avoids an entire class of supply-chain attacks in which a plugin's
build or install step compromises the CI runner.

## How scheduled release audits work

`scheduled-security-audit.yml` runs every six hours and audits every eligible
stable or prerelease release of every configured repository in fourteen isolated,
deterministic shards. Each run starts with one immutable run-global worklist:
the preparation job alone enumerates repositories/releases and resolves source
commits, validates a fingerprinted canonical JSON snapshot, and uploads it only
for that run. The fourteen workers download that exact snapshot and are an
API-free shard data plane: they receive no GitHub credential and do not repeat
repository, release, ref, tree, raw-file, or source-tarball REST requests.

Each worker records its assigned identities and byte bindings for its report and
verdict delta in `shard-manifest.json`. Aggregation requires the prepared
worklist, fourteen report/delta/manifest triples, their common fingerprint, and
exact coverage of every assigned release identity before it writes aggregate
evidence or updates the verdict store. A valid empty selection still supplies
fourteen empty triples. This is deliberately stronger than counting uploaded
artifacts.

Worklist preparation excludes each release whose single ZIP asset has a declared
size above the release download limit. This is release-level: normal releases
from the same repository remain assigned. The generated `storefront.json`
sidecar records the oversized release, byte size, limit, channel, and whether a
GitHub digest allowed it to remain in the catalog. Decky's catalog JSON schemas
remain unchanged.

While a worker is traversing releases, it writes one stderr
`release_progress phase=start` record before each release and one
`release_progress phase=complete` record after that release's checkpoint,
including its identity, position, classification, and elapsed time. A completed
release taking at least 300 seconds also produces an advisory slow-release
warning. This improves attribution of a stall but does not prevent a stall: an
unmatched start identifies the release still in flight or abruptly terminated,
whereas the advisory warning is emitted only after processing completes. A timed-out
audit step emits no publishable output, so it cannot upload incomplete evidence. Its
last fully committed checkpoint can still be saved for the next scheduled worker.

If upstream repository metadata no longer identifies the URL configured in
`additional_plugins.txt`, or that repository's tags or releases cannot be
resolved, or it has no catalog-eligible release, preparation records a
per-repository `AUDIT_ERROR` and continues auditing the rest of the corpus.
If every selected repository has such an error, preparation instead fails
run-globally and writes no worklist. The audit never follows a repository
rename redirect: adopting a renamed upstream is an explicit, reviewed edit to
`additional_plugins.txt`, which prevents a re-registered former name from being
audited under the old identity.

An uncached release materializes one immutable `codeload.github.com` source
archive at its resolved commit, safely extracts it once, and shares that
snapshot between metadata checks, Trivy, and source/artifact comparison. Cache
eligibility is checked before source acquisition. Its workflow cache covers
policy, allowlist, Semgrep rules, implementation, dependency inputs, and the
shared scanner bootstrap; runtime database freshness decides whether
report-cache reuse is safe. The workflows never modify the allowlist or
automatically approve a finding.

Scheduled workers prefetch the Trivy vulnerability database after scanner setup and
before the audit. The prefetch has a five-minute fail-closed limit, the audit step
has 100 minutes, and the worker job has 120 minutes so a completed checkpoint can be
saved after an audit failure or timeout. The scheduled cache restores and saves both
`.audit-cache` and `security-reports`, keyed by policy hash and shard with an
immutable run-attempt save key. Restore does not make partial evidence publishable:
the upload gate still requires `publishable == true`, and the worker manifest,
identity, size, digest, fingerprint, and aggregate exact-coverage checks still apply.

The producer has an eight-minute monotonic GitHub API budget inside its
ten-minute job. Connect/read attempts, pagination, retries, and rate-limit
waits are clipped to that deadline; an over-budget reset fails run-global
instead of sleeping into a worker timeout. Scanner setup is one shared scanner
bootstrap script with named, bounded phases. A timed-out phase terminates its
whole process group, allows a short grace period, then force-kills any residue.
APT retries first wait in a separately logged, bounded phase for the dpkg
frontend lock and use a longer APT-specific backoff; the full bootstrap has a
fixed 600-second budget below the unchanged twelve-minute setup-step cap. Each
phase derives its timeout from the budget still available after reserving
minimum time for later mandatory phases, rather than using a fixed per-phase
cap. A retryable phase splits that allocation across its attempts so a
full-length first try keeps useful time for its retry. The bootstrap refreshes
the configured package indexes even when its installed-package query lets it
skip the base-package install; after configuring Trivy, the second index
refresh is restricted to the Trivy source list. Base-package archives live in
the workspace-local `.scanner-package-cache/apt-archives` directory (or the
`BASE_APT_ARCHIVE_DIR` override). The three scanner jobs restore that directory
before setup and save it afterwards; its key includes the runner OS identity
(rather than an image build that can vary between shards), the exact
base-package set (`wget`, `apt-transport-https`, `gnupg`, `lsb-release`,
`clamav`, `clamav-daemon`, and `clamdscan`), and the bootstrap script's SHA-256.
The save key also ends with a hash of the archives. GitHub never overwrites a
saved cache, so this suffix lets a new ClamAV package replace the old archives.
The restore step has no suffix and takes the newest cache with its prefix.
During a cold base-package install, the bootstrap tells APT to retain the
downloaded archives in that directory, then removes APT's transient `lock`
file and `partial/` working directory before the cache save. The install phase
logs `cache=`, `downloaded=`, `archive-retained=`, and `archive-saveable=` so
a failed best-effort cache save is visible in one shard's log. The first run
after any key change is necessarily cold.

That cache is untrusted input. Before a cached archive is installed, APT checks
it against the signed package index with its normal checksum verification; the
bootstrap never installs a cached `.deb` with `dpkg -i`. A checksum mismatch
causes the bootstrap to discard the restored archives and perform a cold,
signed-index-verified install. If an install attempt is interrupted, the retry
keeps the archives that attempt fetched and downloads only the rest. That
verification makes the OS-level cache key
granularity safe even when a restored archive no longer matches the current
index. Cache reuse therefore never bypasses signed-index verification. A valid
warm cache takes APT's no-download path and logs
`cache=warm downloaded=false`, which removes the repeated package download on
the common path. This does not guarantee scanner setup: a cache miss, unusable
cache, or changed key takes the cold APT path and still depends on the mirror.
A sufficiently slow mirror on that cold run fails the shard closed and blocks
publication. Retry remains limited to idempotent APT/key-fetch work, with a
verified Trivy signing-key fingerprint and hard ClamAV, Trivy, and exact
Semgrep `1.132.0` checks.

Production capacity is measured against the maximum fourteen-shard wall-time
estimate, not against a sequential unsharded scan. The preserved 579-release
snapshot assigns 30–52 releases per shard. A 161-release cold sample observed a
14.797-second mean and 18.541-second p95 per release; including enumeration, the
largest shard projects to 16.58 minutes at p95, leaving 5.42 minutes of headroom
inside the PR audit step's former 22-minute limit. That limit stopped being enough
at the November 2026 corpus size (about 3,100 releases). The PR step now has the
same 100-minute limit as the scheduled step. Normal scheduled shards take 25–52
minutes; on 2026-11-05 every shard ran about twice as slow (with GitHub release
download retries in the log) and five shards passed the former 60-minute limit.
Its 83-request-per-worker,
1,162-request repetition is historical capacity evidence for the prior design,
not a measurement of the worklist data plane. Local tests prove topology,
integrity, and bounded failure; hosted-runner quota behavior and resilience to
an external scanner mirror outage remain deferred until a reviewed workflow run
is authorized.

The scheduled audit clones and scans every configured repository on each run.
That is the principal Actions-minutes cost; widen the cron interval if the
six-hour cadence becomes too expensive.

Each scheduled and full-corpus PR shard runs `scripts/start-clamd` after scanner
setup. The script starts one `clamd` and exports
`CLAMD_CONFIG_FILE`; `audit_plugins.py` then scans with `clamdscan` and takes the
ClamAV identity from the daemon's loaded database. Without that variable it
uses `clamscan`, which reloads every signature (about 8 seconds) per release.
On 2026-11-01 that reload was about 70% of the per-release time. After the
176-source import the corpus grew to about 203 releases per shard. Every shard
then exceeded the 60-minute audit step. The daemon config sets only the
socket, PID file, and database directory, so ClamAV's built-in scan limits
match `clamscan`. An unreachable daemon gives a failed ClamAV status
(`AUDIT_ERROR`), not a pass.

A tag source tarball over `downloads.source_max_bytes` (256 MiB) stops at the
limit. The release ZIP is still fully scanned. The source Trivy scan and the
source/artifact comparison are marked `unsupported`, and the release becomes
`MANUAL_REVIEW`. If the ZIP's own Trivy scan fails, the release is still
`AUDIT_ERROR`. Kaal31/benderthemes (ThemeHub) is the first source over the limit.
Its tarball grew from 172 MiB to 602 MiB in October 2026.

For pull requests, a change only to `additional_plugins.txt` selects changed
repositories. Any audit/generator/update/release-utility, policy, allowlist,
verdict, Semgrep-rule, dependency, selector, quality-gate, test, or audit-workflow
change selects the same fourteen-shard full corpus. The one-release smoke remains a
separate fast end-to-end check and is never treated as corpus coverage.

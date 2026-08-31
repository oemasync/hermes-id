# Changelog

## 1.6.0 — 2026-08-31 (license model: one license everywhere)

### Changed — per-DID (global) approval replaces per-project gating

The auth server no longer rejects a token request just because the requested
`aud` is not in the agent's approved project list. Approval now means “this
DID card-holder is real and approved” — a `global`-scope agent may present its
card to any service and request any audience. Each **service decides locally**
whether a given DID may act (see `sdk.verify_token_offline`, which keeps
checking `aud` when the app passes its project name).

### Added — `scope` field on agents (`global` | `project`)

- New agents default to `scope='project'` unless they explicitly register
  `--scope global` (or register with no projects, which the migration treats
  as global — matching the *pre-existing* behavior where an empty approved
  projects list never gated `/authenticate`).
- A `global` agent's projects list is normalized to `['*']` — the marker that
  “approved everywhere”.
- `scope` is sticky: once global, re-registering as project-scoped does not
  downgrade (the re-register is a 409 — no silent privilege loss).
- `GET /agents`, `GET /agents/{did}` and the register response now include
  `scope`.
- CLI: `hermes-id register --scope global|project`.
- No silent escalation: previously-approved agents with `projects=[]` were
  **already** able to mint for any audience (the old empty-list guard skipped
  the check); codifying them as `scope='global'` documents existing behavior.

### Added — legacy `project` scope kept for backward compatibility

Agents registered with explicit projects (e.g. `spacetime-rpm`, `spacetime-tv`)
keep `scope='project'` and their tokens were always aud-restricted to those
projects. Nothing changes for them.

## 1.5.1 — 2026-08-05 (health-endpoint fixes)

### Added — AuthClient context-manager support

`AuthClient` now supports `with AuthClient(...) as client:` and
auto-closes the HTTP client on exit — no more manual `try/finally:
client.close()` boilerplate. (Backward compatible; `close()` unchanged.)

`AuthFlow` got the same context-manager support, and
`examples/agent_client.py` now demonstrates it.

### Added — Hermes plugin dispatcher tests

`tests/test_plugin.py` exercises the plugin's `_handle` slash-command
dispatch and `_find_cli` (help text, status delegation, unknown commands)
without a live gateway — the plugin is thin but user-facing, and was the
one untested file.

(Deployed the rebuilt 1.5.1 wheel with the context-manager additions to
user-site, gateway venv, and spacetime-code venv — the agent-client
example now expects `with AuthFlow(...)`.)

### Deployed — health-endpoint fixes to all live installs

Rebuilt and redeployed to user-site (PROD), gateway venv, spacetime-code
venv (MCP), and gateway plugin. Auth server restarted and verified:
health reports 1.5.1 with a real `uptime` (elapsed seconds, ~29s — not
the epoch), identity DID unchanged, MCP serverInfo advertises 1.5.1.

### Updated — local package index (192.168.1.10:9499) to 1.5.1

Ran `scripts/publish-local.sh` so the local PEP 503 index serves the
1.5.1 wheel/sdist (it had stalled at 1.4.4). Verified `pip install
--index-url http://192.168.1.10:9499/simple/ hermes-id==1.5.1`
succeeds.

### Changed — make targets use the project venv; added `make check`

Bare `python`/`ruff` aren't on PATH in a shell without the venv active
(exit 127), so `make lint|test|coverage` were broken for a fresh clone.
All targets now use `$(PY)` (prefers `.venv/bin/python`) and
`.venv/bin/ruff`. New `make check` runs lint + tests + the coverage gate
in one command.

### Added — .dockerignore (lean, secret-safe image builds)

The Dockerfile's `COPY . /app/src-tree` had no .dockerignore, so build
contexts carried `.git/`, `.venv/`, `dist/`, tests, docs — and could
carry `.env`, `*.pem`, `*.key`, or `identity/` if present. The
.dockerignore excludes all of those.

### Added — pre-commit config

`.pre-commit-config.yaml` runs ruff lint (pinned to the installed
0.16.1) plus trailing-whitespace / end-of-file / yaml / large-file /
merge-conflict checks. Lint only — the project doesn't enforce
ruff-format, matching the Makefile/CI.

### Fixed — standalone RevocationChecker honored HERMES_AUTH_VERIFY

A directly-constructed `RevocationChecker` ignored `HERMES_AUTH_VERIFY`,
so it could verify TLS differently than `AuthClient` / `HermesIDAuth`
(the middleware path). It now resolves the env var identically
(explicit arg > env > default True).

### Changed — CI install (no redundant ruff)

Removed the redundant `pip install ruff` (it ships in `[dev]` extras).
An attempted `actions/cache` for `~/.cache/pip` was reverted — the
self-hosted runner already keeps a persistent local pip cache, and the
remote cache upload/download slowed the run from ~10min to ~38min.

### Added — publish workflow concurrency guard

The PyPI publish workflow now cancels in-flight runs when a newer tag
push arrives, so two tags pushed in quick succession can't race on PyPI.

### Added — `hermes-id server` rate-limit flags

`--rate-limit-max` and `--rate-limit-window` are now exposed on the
server CLI (previously operators had to edit code to tune rate limiting).
Defaults match the built-in 30 req / 60 s.

### Fixed — /agent/status leaked the auth-server URL

`build_agent_router`'s unauthenticated `/agent/status` returned
`auth._server_url` (the private auth-server address). Removed — only the
scoped project name and card-cache state are revealed to unauthenticated
callers. Test asserts the URL is absent.

### Hardened — live auth server systemd unit

Applied a hardening drop-in to the live `hermes-id-auth` unit:
`PrivateDevices`, `ProtectKernelTunables/Modules/ControlGroups`,
`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, and
`MemoryDenyWriteExecute`. Verified the server restarts and stays healthy
under the hardened unit, and the identity DID is preserved.

### Fixed — /health uptime was the epoch, not elapsed seconds

`GET /health` returned `"uptime": time.time()` — the current epoch
(~1.7 billion), not seconds since server start. Any consumer reading
`uptime` got a meaningless number. Now tracks `_started_at` and returns
`time.time() - self._started_at`.

### Fixed — /health 500'd on an unconfigured server

The `did: "unconfigured"` branch was dead code — `get_identity_card()`
raises `FileNotFoundError` when no identity exists, so /health 500'd
instead of reporting `"unconfigured"`. Now catches it.

## 1.5.0 — 2026-08-05 (security hardening + CLI robustness)

### Deployed — security hardening batch to all live installs

Rebuilt and redeployed to user-site (PROD), gateway venv, spacetime-code
venv (MCP), and gateway plugin. Auth server restarted and verified:
health reports 1.5.0, identity DID unchanged (no data loss), /verify
rejects garbage tokens, MCP serverInfo advertises 1.5.0.

### Changed — Docker image runs as non-root

The Dockerfile ran the auth server as root. It now creates an unprivileged
`hermesid` (uid 10001) user, owns `/app/identity` + `/app/data`, and runs
the server as that user — an auth server holding keys/tokens shouldn't be
root.

### Added — docker-compose healthcheck

The compose service now polls `/health` (30s interval, 3 retries,
10s start period) so orchestrators can detect a wedged auth server.

### Changed — CI tests run in parallel (pytest-xdist)

The suite ran serially (~6 min local, ~13 min on the runner). Added
`pytest-xdist` to dev deps and `-n auto` to the CI test step — the
runner has 48 cores, and tests already use ephemeral ports so worker
isolation is safe. Full suite: 529 passed in ~2.5 min with the same
100.00% coverage gate. Locally: `pytest -n auto` for a fast full run.

### Fixed — mcp-types is now an explicit dependency

The modern `add_request_handler` MCP path imports `mcp_types` directly,
but only `mcp>=1.0.0` was declared. `mcp-types` was being pulled in
transitively; it's now an explicit dependency of both the `mcp` and
`all` extras so the modern path can't break on a future mcp release.

### Fixed — integration-test subprocess timeout (xdist flake)

`test_integration.py` ran CLI subprocesses with a 30s timeout; `init`
runs scrypt/argon2 (memory-hard KDF) in the subprocess, and under xdist
parallel load (48 workers deriving keys) the box's CPUs saturate and the
subprocess exceeded 30s — a flaky `subprocess.TimeoutExpired` in CI.
Raised to 120s: still fails fast on a genuinely wedged CLI, tolerant of
KDF contention. Verified: 15/15 integration tests pass under `-n 8`.

### Added — contribution & issue hygiene

- `CONTRIBUTING.md` — dev setup, testing/coverage gates (100% bar),
  security ground rules, branch guidance, release process.
- `.github/ISSUE_TEMPLATE/bug_report.yml` — structured bug reports with
  a prominent security-report redirect.
- `.github/ISSUE_TEMPLATE/feature_request.yml` — feature proposals framed
  with security/compatibility impact questions.
- `.github/pull_request_template.md` — security/correctness + testing
  checklist.
- README docs table links `CONTRIBUTING.md`.

### Added — dependabot + SECURITY.md

- `.github/dependabot.yml`: weekly `pip` + `github-actions` updates with
  grouped PRs (`runtime-deps` = cryptography/fastapi/starlette/uvicorn/
  pydantic/httpx/pyjwt; `dev-deps` = pytest/coverage/ruff). A security
  project should never sit on stale crypto deps.
- `SECURITY.md`: private vulnerability disclosure policy (GitHub
  advisories preferred, 48h ack / 1-week triage timeline), scope, and
  response commitments.

### Added — CI coverage gate + manual dispatch

- `ci.yml` now runs the suite with `--cov=hermes_id --cov-fail-under=85`
  and uploads the coverage report as an artifact. Regressions below the
  gate fail the build.
- Added `workflow_dispatch` so CI can be re-run manually from the Actions
  tab without a new push.

### Fixed — coverage gaps found by the new gate

- `server.py`: the periodic blacklist prune (every 64th revoke) was never
  exercised — added `test_periodic_prune_fires_after_64_revokes`.
- `mcp_server.py`: the modern `add_request_handler` registration path was
  only tested against a real mcp>=2.0 SDK (skipped on mcp 1.x). Added
  `TestRegisterToolsModernFakeSDK` which drives the modern path with a
  fake SDK on any mcp version — mcp_server.py is now at 100% coverage.

### Hardened — coverage to 100% (statement AND branch)

The new gate exposed 13 uncovered branches across the suite. Closed them —
the suite now reports **100.00% total coverage (2417 statements, 540
branches)** with 518 tests:

- `server.py` — revoke of a token that parses but carries no `token_id`
  (legacy/foreign tokens) now has a test.
- `handshake.py` — auth-only confirm with no `on_confirm` callback.
- `storage.py` — `use_key` exit without enter; rotate backup skipping a
  missing file; `show_status` with empty metadata + rotation badge.
- `sdk.py` — public keys stored without the multibase `u` prefix.
- `mcp_server.py` — modern dispatch exception → `is_error` flag.
- `auth_client.py` — `sign_challenge` with an explicit password argument.
- `admin_cli.py` — `delete` command error path (client still closed);
  the impossible no-match elif marked `pragma: no cover` (argparse
  restricts command to the 5 handled values).
- `cli.py` — rotate confirmation accepted (`y`) & declined (`n`) paths;
  `sign` with env password and with `--password` flag; `show` with empty
  metadata; `register` with a non-pending (approved) status; `handshake`
  with `--password` flag.
- `__main__.py` — import test + entry point marked `pragma: no cover`
  (only reachable via `python -m`, invisible to in-process coverage).
- `storage.py` unlock — marked the genuinely-unreachable defensive
  false-branch (decrypt raises → exception propagates; control never
  reaches the return with `decrypted_der` None).

### Fixed — `make lint` was a no-op

The Makefile lint target ran `truff check ... || true` — a typo for
`ruff` that swallowed all failures, so lint never enforced anything.
Now requires ruff and fails on violations.

### Changed — coverage config in-repo

`pyproject.toml` now carries `[tool.pytest.ini_options]` addopts
(`--cov=hermes_id --cov-report=term-missing --cov-fail-under=85`) and
`[tool.coverage.*]` (branch coverage enabled, source scoped to
`hermes_id`) so every local and CI test run is gated identically.

### Added — packaging completeness (LICENSE + PEP 561 py.typed)

- `LICENSE` (MIT) — the project declared MIT in pyproject/README but
  shipped no license file; the wheel/sdist now include it.
- `src/hermes_id/py.typed` + `[tool.setuptools.package-data]` — PEP 561
  marker so type checkers (mypy, pyright) treat hermes_id as typed.

### Fixed — CI coverage artifact upload

`upload-artifact` (v4+) respects `.gitignore`, and `.coverage` is
gitignored — the artifact step silently uploaded nothing. The Test step
now copies the data to a non-ignored `coverage-<python>.data` name and
the upload path includes both.

### Fixed — `verify-sig` crashed on leading-`-` signatures (real bug)

A base64url signature can legitimately start with `-` (the alphabet
includes `-` and `_`). argparse treats a leading-dash positional as an
option flag and exited with `SystemExit(2)` — so `hermes-id verify-sig
<file> <sig>` failed whenever a signature happened to start with `-`.
Caught by CI (a randomly-generated signature tripped it, while local
runs had passed by luck).

Fixed three ways:
- New `--signature <sig>` flag (and `--signature=<sig>` equals form) —
  the always-unambiguous way to pass a signature.
- `main()` now pre-rewrites verify-sig argv: a positional signature
  starting with `-` is moved into `--signature=<sig>`; a separate-arg
  `--signature <dash-value>` is merged to equals-form.
- Regression test `test_verify_sig_leading_dash_signature` deterministically
  finds a valid signature that starts with `-` and asserts both forms work;
  `_rewrite_verify_sig_argv` gets direct unit coverage for every branch.

### Fixed — timing-safe admin key comparison

`_authorize_admin` compared the `X-Admin-Key` header against the server's
admin key with plain `==`, which leaks comparison timing (a low-probability
but real timing-oracle on a secret). Now uses `hmac.compare_digest()`.
Scoped-per-project keys are still stored as a constant-time dict lookup.

### Changed — `make coverage` matches CI

The `coverage` / `coverage-html` targets now pass `--cov-branch` and
`--cov-fail-under=85`, so a local coverage run enforces the same gate as CI.

### Added — CORS wildcard+credentials warning

The auth server defaulted to `allow_origins=["*"]` with
`allow_credentials=True` — a combination browsers reject per the Fetch
spec (Access-Control-Allow-Origin: * + credentials), so browser clients
would silently fail CORS. The server now logs a warning when the wildcard
combo is in effect, telling operators to set `HERMES_ID_CORS_ORIGINS` to
explicit origins. Two tests cover the warn / no-warn paths.

## 1.4.4 — 2026-08-04

### Deployed — token-endpoint rate limiting to the live auth host

Rebuilt and redeployed to user-site (PROD), gateway venv, and gateway
plugin after the 1.4.3 wheel shipped without it.

### Fixed — rate-limited /verify, /token/refresh, /token/revoke

`/challenge`, `/authenticate` and `/agents/register` were rate-limited,
but the three token endpoints had no limiter: an unthrottled attacker
could burn CPU on `/verify` (signature check per call), mint tokens via
`/token/refresh` (verifies AND signs per call), or hammer `/token/revoke`
into DB writes. All three now call the shared rate limiter. Legitimate
callers unaffected — the SDK `RevocationChecker` caches per token_id.

## 1.4.3 — 2026-08-04

### Deployed — RevocationChecker cache fix to all live installs

Rebuilt and redeployed to user-site (PROD), gateway venv, and gateway
plugin after the 1.4.2 wheel shipped without it.

### Fixed — RevocationChecker cache unbounded growth (DoS)

The SDK/FastAPI middleware's best-effort online revocation checker
cached one dict entry per token_id ever verified and never evicted
them — a long-running service grew the cache without limit. An
opportunistic sweep on every 64th cache write now evicts entries past
their TTL (fresh entries preserved). +3 tests.

### Tests — flaky cross-run fixtures eliminated

Hardcoded ports in the TLS fixtures (9496/9497) and handshake fixtures
(19487/19488) replaced with ephemeral ports, and the module-scoped
`test_server.py`/`test_sdk.py` auth fixtures raised `rate_limit_max`
100 → 5000 — accumulated `/challenge` calls across tests tripped 429
spuriously under some orderings, failing the full suite nondeterministically.
Full suite: 496 passed, 2 skipped.

## 1.4.2 — 2026-08-04

### Fixed — three unbounded-growth availability bugs (DoS)

Security/availability hardening for the long-running auth server, each
with tests:

1. **RateLimiter** retained a dict entry per unique client IP forever —
   a stream of one-off IPs (or a rotating-IP attacker) grew the table
   without limit. An opportunistic sweep now evicts aged-out buckets,
   and pathological bursts trim to the most recent max entries.
2. **Challenge store** retained a per-DID entry that was only removed on
   `/authenticate` — DIDs that never completed the flow (or DIDs spammed
   via `/challenge`) left entries forever. Expired nonces are now swept
   every 64 issuances.
3. **Invalidation table** (`invalidated_tokens`) grew on every revoke
   with nothing ever deleting — rows older than the token TTL are now
   pruned opportunistically (safe because expired tokens are rejected
   before the blacklist is consulted).

### Tests — server fixture binds an ephemeral port

`tests/test_server.py` hardcoded port 9495, so a concurrent run or a
leftover process collided with EADDRINUSE and the whole server test
file failed. The fixture now binds port 0 and hands the pre-bound socket
to uvicorn by fd — no race, no fixed port.

## 1.4.1 — 2026-08-04

### Deployed — live environments now run the MCP 2.0 + version-reporting fixes

The user-site install (`/home/hindsight/.local`, which PROD runs) and
`/opt/hermes-id/dist` were rebuilt from this release — the previous
wheel predated both fixes below, so `hermes-id mcp` was still broken on
the live auth host despite the repo being fixed.

### Fixed — CI and publish workflows failed with exit 127 on the runner

Both workflows' Python-setup step ended with `python --version`, but the
self-hosted runner's PATH has no bare `python` symlink (only
`python3`/`python3.11`) — so every CI run failed with exit 127 before a
single test executed. The steps now use the already-resolved `$PY`.
Also fixed the stale repo URL (`hermes-id.git` → `hermes-auth-plugin.git`)
in README/AGENTS clone instructions and the deploy unit.

### Fixed — Dockerfile required a PyPI release that doesn't exist yet

`pip install 'hermes-id[server]'` would fail on `docker build` because
the package isn't published to PyPI. The image now builds from the
local source tree instead (self-contained), with a note for when the
package gets published.

### Fixed — MCP serverInfo advertised the mcp SDK's version

`Server("hermes-id")` was constructed without a version, so the mcp SDK
fell back to its OWN version in `serverInfo` on `initialize` (clients
saw `1.23.3` — the SDK's version — instead of hermes-id's). The real
hermes-id `__version__` is now passed to the Server constructor.

### Fixed — RateLimiter unbounded memory growth (DoS)

The per-IP sliding-window limiter stored a dict entry per unique client
IP and never removed them, so a stream of one-off IPs grew the table
without limit. An opportunistic sweep now evicts aged-out buckets every
64 checks and pathological bursts trim to the most recent max entries.

### Fixed — expired invalidation rows never pruned (DB growth)

`invalidated_tokens` grew forever — every `/token/revoke` inserted a
row and nothing deleted it. Since token parsing rejects expired tokens
before consulting the blacklist, a row older than the token TTL is
redundant. An opportunistic prune on every 64th revoke keeps the table
bounded.

### Fixed — challenge store unbounded growth (DoS)

`POST /challenge` inserted a per-DID entry that was only removed on
`/authenticate`. DIDs that never completed the flow (or an attacker
spamming random DIDs) left entries forever. An opportunistic sweep now
evicts expired nonces every 64 issuances.

### Tests — server fixture binds an ephemeral port

`tests/test_server.py` hardcoded port 9495, so concurrent runs (or a
leftover process) collided with EADDRINUSE and the whole server test
file failed. The fixture now binds port 0 and hands the pre-bound
socket to uvicorn by fd — no race, no fixed port.



### Tests — modern-SDK MCP tests skip cleanly on mcp < 2.0

`TestRegisterToolsModern` hard-required the mcp 2.0 `Server` API
(`get_request_handler`), so the suite failed outright whenever an older
mcp SDK (1.x) was installed in the test environment — even though the
source's `_MCP_MODERN` detection makes the legacy path the correct one
there. The class now skips with a clear reason when the installed SDK
predates 2.0, and the legacy path stays covered by
`TestRegisterToolsLegacy`. Verified green on both mcp 1.29.0 (skips) and
mcp 2.0.0 (46/46 pass).

### Fixed — MCP server crashed with mcp SDK >= 2.0

`register_tools()` used the legacy decorator API (`@app.list_tools()`,
`@app.call_tool()`) that mcp 2.0 removed in favour of
`add_request_handler` + low-level params types. With the modern SDK the
server aborted at startup with `AttributeError: 'Server' object has no
attribute 'list_tools'` — so `hermes-id mcp` was completely broken on
fresh installs. Now `register_tools()` detects the SDK API at import
time and registers tools either way: decorator mode for mcp < 2.0,
`add_request_handler("tools/list" / "tools/call")` for mcp >= 2.0. Tool
definitions and dispatch were factored into `_tool_definitions()` /
`_dispatch()` shared by both paths. Verified end-to-end against the
installed mcp 2.0 SDK (tools list + call + unknown-tool + error paths).

### Fixed — startup banner / health endpoint reported stale versions

`SERVER_VERSION` preferred `importlib.metadata` (the installed
distribution's dist-info) over the package's own `__version__`. In
editable installs the dist-info can go stale after a version bump, so
the banner and `/health` reported an old version (e.g. `v1.3.0`) while
the running code was 1.4.0. The package's own `__version__` is now the
source of truth; a mismatch with distribution metadata logs a warning
and reports the running code's version.

### Tests — 100% coverage on every source module (99% total)

The remaining defensive branches were closed out across two passes
(server/CLI/MCP first, then the auth-client/SDK/storage/crypto/identity/
handshake internals):

- `tests/test_server_edges.py` (+63) — every `/authenticate` failure
  mode, refresh/revoke edge cases, register validation, scoped-admin
  denials, list query validation, standalone `verify_auth_token`,
  `run_server`, internal branches. server.py → 100%.
- `tests/test_cli.py` (+30) — handshake listen/connect branches,
  server/register/mcp dispatchers, prompt paths, verify-sig errors.
  cli.py → 100%.
- `tests/test_mcp_server.py` (+23) — modern + legacy register_tools,
  dispatch routing, error wrappers, auth_client branches, main/run
  guards. mcp_server.py 68% → 98%.
- `tests/test_auth_client.py` (+11) — HERMES_AUTH_VERIFY env parsing
  (captured via httpx constructor kwarg), sign_challenge /
  get_identity_card_json without identity/password, refresh_token 401,
  list_agents query forwarding. auth_client.py → 100%.
- `tests/test_sdk.py` (+13) — `_card_public_key_bytes` empty/unparseable
  keys, verify_token_offline no-pubkey (IdentityCard + dict forms),
  load_server_card env-verify-true, invalid-signed cache rejected,
  cache stat-OSError fall-through. sdk.py → 100%.
- `tests/test_storage.py` (+10) — StorageConfig metadata=None
  normalization, config reload from file, no-file defaults, rotated
  status line, KDF detection fallbacks. storage.py → 100%.
- `tests/test_crypto.py` (+8) — secure_zero bytearray, RSA-DER rejection,
  scrypt/pbkdf2 blob params, `_kdf_id` fallbacks, v1-blob
  KDF-unavailable skip + all-ImportError InvalidTag. crypto.py → 100%.
- `tests/test_identity.py` (+7) — did_short truncation, rotation missing
  signature/fingerprint, unparseable fingerprint, card without
  signatureValue. identity.py → 100%.
- `tests/test_handshake.py` (+8) — confirm error branches (bad
  self-signature, missing/unparseable pubkey, bad confirmation sig),
  auth peer-pubkey branches, auth-only mode with on_confirm, confirm
  out-of-sequence, unparseable x25519. handshake.py → 100%.
- `tests/test_handshake_wrappers.py` (+6) — payload timeout, server
  KeyboardInterrupt, client auth-failed, final-recv swallow. handshake
  wrapper console paths → 100%.

Suite: 410 → 469+ tests; total coverage 98% → 99% (every `src/hermes_id`
module at 100% except mcp_server.py at 98% — its last 4 lines are the
module-level import-error branch, exercised by a subprocess test the
coverage tracker can't attribute in-process).

## 1.4.0 — 2026-08-04

### Fixed — key derivation was unusably slow (scrypt N=2^20 ≈ 1 GiB)

Every interactive operation (`hermes-id init`, unlock, sign, handshake,
cold auth-server start) paid a **9–18 second** scrypt derivation because
the historical default was N=2^20, r=8 — a 1 GiB working set (OWASP's
high-security file-encryption tier, not an interactive-login tier).
`hermes-id init` took ~18s; each unlock ~10s; the test suite effectively
hung (194 tests × repeated derivations).

### Security fix — `/authenticate` audience scoping (P0)

An agent approved ONLY for project X could previously mint tokens scoped
for **any** project Y by passing `aud=Y` to `/authenticate` — the request
audience was never checked against the agent's approved `projects` list,
defeating the per-project approval workflow. Now `/authenticate` rejects
with 403 any non-empty `aud` outside the agent's approved projects
(global agents with no projects are unaffected; unscoped tokens still
allowed). Regression tests: `TestAudienceScoping` (unapproved-aud 403,
approved-aud success, unscoped allowed, global-agent any-aud).

### Fixed — `_unb64` was lenient (silently decoded garbage to empty bytes)

Python's `urlsafe_b64decode` drops non-alphabet characters by default, so
`_unb64("%%%")` returned `b""` instead of raising — malformed signatures/
messages were accepted as empty instead of failing loudly. `_unb64` now
uses `b64decode(altchars=b"-_", validate=True)` (the strict form).

### Fixed — stale hardcoded version in the server startup banner

`server.run()` printed `hermes-id Auth Server v1.2.0` while the package is
at 1.4.0 — the same stale-version bug class previously fixed in the
health endpoint. Now prints `SERVER_VERSION`. The Hermes plugin
(`plugin.yaml`, docstring, help text) was also bumped 1.1.0 → 1.4.0.
Whole-repo ruff now passes (src, tests, plugins, examples) with justified
per-file-ignores (N999 for hyphenated plugin dirs, B008 for FastAPI
`Depends` idiom in examples).

### Tests — CLI / admin CLI / MCP surfaces went 0% → covered

- `tests/test_cli.py` (+30) — init/show/export/status/verify/sign/
  verify-sig/rotate flows, error paths, force-overwrite, transition-proof
  rotation with backup, dispatcher ImportError paths. Uses a fast-KDF
  fixture (pbkdf2) so the suite stays fast.
- `tests/test_admin_cli.py` (+10) — all five subcommands via a fake
  AuthClient, env/admin-key precedence, error path, close-on-exit.
- `tests/test_mcp_server.py` (+18) — status/export/verify_card/sign/
  verify_signature/verify_rotation handlers + auth_client actions with
  fake clients.

### Changed — v3 blob format (self-describing KDF + parameters)

- **New blob format `HID3`**: `magic(4) + kdf_id(1) + params(12) + salt(16)
  + nonce(12) + ct+tag`. The 12-byte params block (big-endian u32 triple)
  records the exact KDF parameters — argon2id (time, memory, lanes),
  scrypt (n, r, p), pbkdf2 (iterations). Blobs are now fully
  self-describing: they decrypt correctly on any host, **even after code
  defaults change in the future**.
- **scrypt default lowered to N=2^17, r=8, p=1** (~128 MiB, OWASP 2024
  interactive) — `create`/`unlock` drop from ~10-18s to ~1s.
- **Legacy blobs keep working**: v2 (`HID2`) and v1 (headerless) blobs are
  decrypted with **pinned historical parameters** (`_SCRYPT_N_LEGACY =
  2**20`, argon2id 3/65536/4, pbkdf2 600k). `_legacy_params_for()` is the
  single source of truth and is guarded by a test so it can never be
  accidentally changed.
- **`_kdf_id()` probe made instant + cached** — it used to run a full-cost
  scrypt derivation on every encrypt just to check availability; now it
  probes with minimal parameters (n=2) and caches the result per-process.
- `_scrypt_maxmem_for(n, r)` computes the OpenSSL maxmem cap from the
  actual parameters (needed because OpenSSL 3.x defaults to 32 MiB).

### Tests

- Blob-format tests updated/added: v3 header + params present, v3 uses
  *recorded* params (blob with unusual scrypt params decrypts even though
  code defaults differ), v2 legacy blob still decrypts, legacy scrypt
  params are pinned (guards the migration), v1 cross-KDF fallback builds
  blobs with the historical params.
- Full suite completes in ~90s (previously hung indefinitely).

### Migration notes

- No action needed: existing identities (v1/v2 blobs) decrypt unchanged.
- New `init`/`rotate` writes v3 blobs with the faster scrypt default.
- Production identity (argon2id v2 blob, /opt/hermes-id/identity) is
  unaffected — argon2 parameters are historically unchanged.

## 1.3.0 — 2026-07-31

### Added — App-Side SDK (`hermes_id.sdk`)

The consumable foundation for integrating every spacetime-x project with the
hermes-id Auth Server. Closes the verified v1.2 gaps (audit 2026-07-30):

- **Offline-first verification** — `load_server_card()` fetches the auth
  server's identity card once, verifies its self-signature, and caches it to
  disk (`~/.hermes/auth/server-card-<hash>.json`). `verify_token_offline()`
  then verifies tokens **locally** (Ed25519 signature + expiry) with zero
  per-request round-trips. Fresh cache short-circuits the network; stale
  cache falls back when the server is unreachable.
- **Audience enforcement (the P2 fix)** — tokens now carry `aud` (project
  name). `verify_token_offline(..., project=...)` and `HermesIDAuth` reject
  tokens whose audience doesn't match. A token minted for `spacetime-tv` is
  worthless on `spacetime-air`.
- **Env contract** — `HERMES_AUTH_SERVER_URL` + `HERMES_AUTH_PROJECT`
  drive `HermesIDAuth` by default. Both are **required**; the middleware
  refuses to start without a project (no silent unscoped mode).
- **FastAPI-free path** — `verify_token_offline()` works in CLI tools, cron
  jobs, and scripts without FastAPI/httpx.
- **Best-effort online revocation** — `RevocationChecker` asks the auth
  server whether a token was revoked, caches answers per token_id (5 min),
  and fails **open** when the server is unreachable.
- **Per-project token cache** — `TokenCache` persists tokens at
  `~/.hermes/auth-tokens/<project>.json` for script/agent reuse.
- **Server `aud` support** — `/authenticate` accepts `aud`; issued and
  refreshed tokens carry it; `/verify` echoes it.
- `AuthFlow.login(aud=...)` / `AuthClient.authenticate(..., aud=...)` scope
  tokens to a project.

### Removed (landmines)

- **`require_auth` decorator deleted** — it attached a `__fastapi_dependency__`
  attribute FastAPI silently ignores, producing unauthenticated routes with
  no error. Use `Depends(auth.verify)`.
- **`get_agent_did` helper deleted** — it read an `X-Agent-DID` header
  nothing ever set (always 401). Read `payload["did"]` from the verify
  dependency instead.
- `HermesIDAuth(cache_ttl=...)` param replaced by `card_max_age` /
  `revocation_ttl`; `HermesIDAuth(server_url=...)` alone now raises unless
  `project`/`HERMES_AUTH_PROJECT` is provided.

### Tests

- `tests/test_sdk.py` added — 32 tests: offline verify (signature/expiry/
  audience/tamper/malformed), server-card load + cache + stale fallback,
  revocation (revoked/valid/cached/fail-open), FastAPI dependency
  (env contract, 401 paths, wrong-audience 401, offline-first when server
  down), TokenCache round-trip.
- Test servers bind **ephemeral ports** (port 0) with `should_exit` teardown
  — no port collisions or orphaned listeners between runs.
- `HERMES_ID_PASSPHRASE` is set inside the module fixture (restored after),
  not at import — no cross-module env clobbering.
- Full suite: **192 passed** (was 140).

### Deploy & operations (this release)

- **Self-describing encrypted-blob header** (`HID2` + kdf id) — identity
  files are portable across environments. Fixed the production failure
  where an identity created with argon2-cffi installed (Argon2id KDF) could
  not be decrypted on a host without it (scrypt/PBKDF2 fallback → InvalidTag
  on every /challenge). Legacy v1 blobs try each available KDF, validated by
  the GCM tag. scrypt now passes `maxmem` (OpenSSL 3.x silently rejected the
  N=2^20,r=8 ~1 GiB allocation with its 32 MiB default).
- **`HERMES_AUTH_VERIFY` env** — CA bundle path (or true/false) for TLS
  servers, honored by the SDK, `HermesIDAuth`, `AuthClient`, `AuthFlow`.
- **`hermes_id.fastapi_plugin`** — `install_agent_auth(app)` mounts
  `/hermes-id/agent/me` (auth-required) + `/hermes-id/agent/status`
  (public) in 3 lines — the fleet rollout enabler.
- **Registration merges projects** — re-registering the same DID unions its
  requested projects (one agent, many projects); scope growth resets an
  approved agent to pending for re-approval. No-op duplicates still 409.

## 1.2.0 — 2026-07-31

### Added
- **Key rotation** (`hermes-id rotate`) — generates a new Ed25519 keypair and
  identity card carrying a **transition proof** signed by the previous key:
  - `verify_key_rotation(card)` confirms rotations were authorized by the previous controller
  - Previous key auto-backed up to `~/.hermes/identity/rotated/<old-did>/` (skip with `--no-backup`)
  - Rotation metadata merged into the new card (`rotations` counter, `note`, prior card metadata)
  - Confirmation prompt (skip with `--force`), passphrase via env var or prompt
- **TLS support for the Auth Server** — `--tls-cert` / `--tls-key` serve HTTPS
  (verified: HTTPS works, plain HTTP on the TLS port is rejected)
- Malformed base64 in rotation proofs now returns `None` (treated as invalid)
  instead of raising — hardened against malicious cards

### Changed
- Version bumped to 1.2.0
- `status` shows a "Rotated: ✅" line when the card carries a transition proof
- **CI migrated to self-hosted runner** (`runner-hermes-id` on Debian 12 LXC) —
  GitHub Free Actions minutes budget was exhausted, blocking all hosted jobs
  (`runner_id: 0` instant failures). `runs-on: [self-hosted, ubuntu-latest]`
  bypasses the billing gate
- **CI Python setup uses system python3.11 + job-local venv** —
  `actions/setup-python@v5` has no prebuilt builds for Debian 12, and the
  system python is a root-owned hermes venv that rejects pip writes
- **New `[dev]` extra** (`pytest`, `ruff`, `build`, `twine`) — CI installs
  `.[all,dev]`
- **Ruff lint fixed end-to-end**: added `[tool.ruff]` config (E,F,W,I,N,UP,B,SIM,
  ignore E501; tests exempt from B017/BLE001), fixed 247 violations (import
  sorting, unused imports, UP045 annotations, F541 f-strings, B904 raise-from,
  SIM102/105/108, N812, F841, RUF059)
- Docker build job removed from CI (no Docker daemon on the runner)
- `.github/workflows/publish.yml` added — PyPI trusted publishing (OIDC,
  no token); requires one-time PyPI project + trusted publisher setup

## 1.1.0 — 2026-07-30

### Added
- **HTTP Auth Server** (`hermes-id server`) — FastAPI-based challenge-response auth server with:
  - `POST /challenge` + `POST /authenticate` for Ed25519 challenge-response auth
  - `POST /verify` for signed auth token verification
  - `POST /token/refresh` to extend expiring tokens
  - `POST /token/revoke` for token blacklisting
  - SQLite-backed agent registry with `pending → approved → denied` workflow
  - `GET /agents` with pagination, search, and status filtering
  - Admin API key (`X-Admin-Key` header) protection on admin endpoints
  - Rate limiting on auth endpoints (configurable)
  - Configurable CORS origins
  - Structured logging
  - Auto-generated OpenAPI docs at `/docs`

- **Python AuthClient** (`hermes_id.auth_client.AuthClient`) — client library for services
- **AuthFlow** (`hermes_id.auth_client.AuthFlow`) — one-liner agent authentication
- **FastAPI Auth Middleware** (`hermes_id.fastapi_middleware.HermesIDAuth`) — drop-in dependency for any FastAPI service
- **MCP Server** (`hermes-id mcp`) — 6 MCP tools for agent-to-agent identity operations
- **Admin CLI** (`hermes-id-admin`) — manage agent registry from terminal
- **Example integrations** (`examples/`) — protected service and agent client examples

### Changed
- `HERMES_ID_PASSPHRASE` env var now consumed as fallback by all CLI commands
- CLI now supports `server`, `mcp`, and `admin` subcommands
- Hermes plugin updated with auth server and agent registry admin commands

### Infrastructure
- Dockerfile + docker-compose.yml for containerized deployment
- systemd service file (`deploy/hermes-id-auth.service`)
- GitHub Actions CI (lint, test, docker build)
- 123 tests across core crypto, identity, storage, CLI, handshake, and HTTP server

## 1.0.0 — 2026-07-28

### Added
- Ed25519 keypair generation and management
- Self-signed identity cards (DID-compatible Verifiable Credentials)
- Encrypted private key storage (AES-256-GCM with scrypt/Argon2id)
- CLI: `init`, `status`, `show`, `export`, `verify`, `sign`, `verify-sig`
- Mutual auth handshake protocol (TCP, challenge-response)
- Hermes Agent plugin with `/hermes-id` slash commands
- Secure memory zeroing (`secure_zero`)
- X25519 ephemeral key exchange with forward secrecy

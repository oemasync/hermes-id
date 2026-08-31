# hermes-id "One License Everywhere" — refactor + spacetime-llm integration

> **For Hermes:** implement task-by-task; validate each phase against live services.

**Goal:** Refactor hermes-id from per-project approval to a **per-DID ("driver's license") approval model** where any approved agent can obtain a token for any audience, and each service decides locally whether a given DID may act. Then wire **spacetime-llm** as the first consumer so agents authenticate with their hermes-id.

**Architecture:**
- **hermes-id auth server** stops gating `/authenticate` on `aud ∈ approved_projects`. Approval becomes global (per-DID). `aud` remains a *claim* in the token (services enforce their own policy), and a *local* allowlist on the service (not the registry) decides access.
- **spacetime-llm proxy** gains a second, opt-in auth path: `Authorization: Bearer <hermes-id token>` verified natively in Rust (Ed25519) against a cached copy of the auth server's identity card, audience + expiry checked locally. Existing API-key bearer auth stays untouched (dual-mode, both testable).
- No runtime Python dependency in the proxy; verification is offline-first with best-effort revocation.

**Tech Stack:** Python (FastAPI/hermes-id) · Rust (Axum proxy, `ed25519-dalek`, `base64`, `reqwest`) · SpacetimeDB (authoritative data) · PVE LXC (CT113 proxy, CT112 hub)

---

## Phase 0 — Safety & Baseline (no behavior change)

### Task 0.1: Snapshot current behavior with tests
- **Files:** `tests/test_server.py`, `tests/test_integration.py`
- **Step 1:** Add passing regression tests that assert the *current* behavior: approve-for-project-X denies aud=Y.
- **Step 2:** Run `make test` — confirm green. These tests lock in the contract we're about to change.

### Task 0.2: Back up the live registry
- Run: `sqlite3 /opt/hermes-id/data/agent_registry.db ".backup '/root/.hermes/backups/agent_registry-2026-08-31.db'"`
- Verify file exists + readable. This is the fleet's identity registry — backup before any migration.

## Phase 1 — hermes-id server: per-DID approval (the refactor)

### Task 1.1: Remove the `aud ∈ approved_projects` gate in `/authenticate`
- **File:** `src/hermes_id/server.py` — delete the "6.5 Audience scoping" block.
- Keep `aud` as an optional claim (still recorded in the token payload).
- **Test (TDD):** `test_server_edges.py` — add: approved agent can mint token for any aud; wrong-aud token is still issued.

### Task 1.2: Make approval global (per-DID), keep `projects` as metadata only
- **File:** `src/hermes_id/server.py` — `approve_agent`: stop requiring `?project=X`; approve the agent globally. `projects` column becomes informational (`metadata`), no longer gates tokens.
- Update `RegisterRequest` docs — `projects` is now a hint, not a permission.
- **Test:** approval without `?project` succeeds and agent can authenticate for any aud.

### Task 1.3: Migration for existing agents
- ✅ **IMPLEMENTED (2026-08-31):** all 8 existing agents (aina, aila, ciel, aison, ailon, aica, ainon, aida) currently `approved` with `projects=[]`.
- **Key finding:** under the OLD code, `projects=[]` already meant "global" — the `/authenticate` gate (`if req.aud and approved_projects and ...`) skips the check when the list is empty, and the baseline test `test_global_agent_can_request_any_aud` PASSED on unmodified master. So the 8 existing agents were **already able to mint for any audience**.
- **Implemented migration:** new `scope` column (`'global' | 'project'`). Any approved agent with `projects=[]` or `['*']` → `scope='global'` (codifies existing capability — **not an escalation**). Explicitly project-scoped agents (e.g. spacetime-rpm) stay `scope='project'` and keep their narrow aud gate for backward compat.
- **Test:** `test_global_agent_can_request_any_aud` (baseline) + NEW `test_license_global_agent_mints_any_aud`, `test_global_scope_is_sticky_on_reregister`, `test_project_agent_still_restricted_legacy`.

### Task 1.4: Update docs & version
- `docs/INTEGRATION.md`, `docs/ARCHITECTURE.md`, `CHANGELOG.md` — describe the license model, the `scope` field, per-DID approval.
- Bump version (semver minor: 1.5.1 → 1.6.0).

### Task 1.5: Re-run full suite, ship
- `make test` + `make coverage` (100% bar) green.
- Commit + push to `omiinaya/hermes-auth-plugin`.

## Phase 2 — Deploy the refactored auth server

### Task 2.1: Redeploy hermes-id-auth.service
- Repo deploy dir exists (`deploy/`, `Dockerfile`). Reinstall/restart the systemd unit on the PVE host so `:9488` runs the new code.
- Verify: `GET /identity` still returns server DID; `/health` OK.

### Task 2.2: Re-approve the 8 agents global
- Use the vaulted `HERMES_ID_ADMIN_KEY` via `hermes-id-admin approve <did>` (global, no project) for: aina, aila, ciel, aison, ailon, aica, ainon, aida.
- Verify: each agent can now mint a token for `aud=spacetime-llm`.

## Phase 3 — spacetime-llm: Rust hermes-id verifier (opt-in)

### Task 3.1: Verify offline in Rust — add deps + verifier module
- **Files:** `server/proxy/Cargo.toml` (+ `ed25519-dalek`, `base64`, `reqwest`, `tokio` cache), new `server/proxy/src/hermes_auth.rs`.
- Implement: fetch + disk-cache server identity card (`~/.hers/…` disk cache), verify token Ed25519 signature + `aud == HERMES_AUTH_PROJECT` + expiry.
- **Test (TDD):** Rust unit tests with a known server card + freshly signed token.

### Task 3.2: Wire into the auth seam — dual-mode
- **File:** `server/proxy/src/auth.rs` (where `verify_key` runs today).
- If `HERMES_AUTH_SERVER_URL` + `HERMES_AUTH_PROJECT` are set AND the Bearer token verifies as a hermes-id token → allow + tag request `agent_did`.
- Else fall through to existing API-key verification. **Both paths always available.**
- **Test:** positive (valid token), negative (wrong aud, expired, forged sig, revoked).

### Task 3.3: Rebuild + redeploy proxy
- `cargo build --release` on CT113, restart `spacetime-llm-proxy.service`, verify `/health` green.

## Phase 4 — End-to-end validation on live stack

### Task 4.1: Agent gets a token the real way
- `hermes-id handshake` / `register` for project `spacetime-llm`, then `/authenticate` → Bearer token.

### Task 4.2: Prove both auth paths live
- API-key path: existing team key still works.
- hermes-id path: `curl /v1/chat/completions -H "Authorization: Bearer <hermes token>"` → `"hello from spacetime-llm"`.
- Negative: revoked agent → 401; token for wrong aud → 401.

---

## Tests / Validation summary
- `hermes-auth-plugin`: `make test` + `make coverage` (100% bar, CI-enforced) green after refactor.
- `spacetime-llm`: `cargo test` green; live `/health` healthy; both auth paths proven with positive + negative cases.

## Risks / Tradeoffs / Open Questions
1. **Privilege escalation (critical):** let's NOT silently escalate the 8 already-approved agents — the `scope` field avoids this. Must confirm this is the chosen design (vs. simpler "approved == global").
2. **Scope field decision:** `scope:'global'|'project'` on agents (recommended) vs. boolean flag. Confirmed direction needed.
3. **Audience semantics:** with `aud` no longer gating at the server, the *service* decides. spacetime-llm uses a local allowlist (`HERMES_AUTH_PROJECT`). Is that the desired long-term posture for other services too?
4. **Offline-first:** revocations are best-effort when server is unreachable (existing fail-open behavior). Confirm acceptable.
5. **hermes-id is shared fleet infra** — the 8 elfs + any future service depend on it. The refactor is backwards-compatible (legacy scoped agents unaffected) but is a coordinated rollout.
6. **Nodingeterm PR:** out of scope here, untouched (already merged state irrelevant to this plan).

## Files likely to change
- `src/hermes_id/server.py` (authenticate, approve, register, scope)
- `src/hermes_id/sdk.py` (docs; verify_token_offline unchanged — open question: should services still pass `project`?)
- `server/proxy/Cargo.toml`, `server/proxy/src/auth.rs` (new `hermes_auth.rs`)
- `server/proxy/src/main.rs` (env wiring, router)
- `docs/INTEGRATION.md`, `docs/ARCHITECTURE.md`, `CHANGELOG.md`
- `tests/test_server_edges.py`, `tests/test_integration.py`, new proxy tests

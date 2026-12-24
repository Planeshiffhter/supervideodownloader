# Engineering Incident & Audit Root-Cause Catalog

This catalog records concrete defects identified during the Phase 0 full repository and open-PR audit of `Planeshiffhter/supervideodownloader` (default branch `main` at `0da773f147fb8a284a4e9dce195bb0b88106f594`, Issues `#1` and `#2`, Open PRs `#3`–`#42`) alongside permanent automated prevention controls.

## INC-001: Missing `pull_request` Trigger & Unpinned Actions in Upstream CI

- **Location:** `.github/workflows/test.yml` (lines 3–7, 25, 30, 54, 59)
- **Root Cause:** `.github/workflows/test.yml` only triggered on `push: branches: [main]`, `workflow_dispatch`, and `workflow_call`—omitting `pull_request`. Open PRs `#3`–`#42` therefore received no automated test/lint verification on open or synchronize. Additionally, workflow actions used mutable tags (`@v7`, `@v10.3.0`, `@v6`) instead of pinned 40-character commit SHAs.
- **Permanent Control:** Added `.github/workflows/supervideodownloader-verification-gate.yml` triggered on `pull_request` (`opened`, `edited`, `synchronize`, `reopened`, `ready_for_review`), `push` to `main`, and `workflow_dispatch`, with pinned commit SHAs, `step-security/harden-runner`, and a single required `SuperVideoDownloader Verification Gate` status check.

## INC-002: Spoofable Identity/Role Headers & Hardcoded Default Secrets in Earlier PRs

- **Location:** Earlier feature adapters in Open PRs `#3`–`#42` (e.g., `x-tenant-id`, `x-actor-id`, `x-actor-roles` header parsing and fallback default signing secrets inside standalone adapter constructors).
- **Root Cause:** Adapters accepted raw identity/role headers directly from HTTP requests and fell back to hardcoded signing secrets when environment variables were unset, creating an authentication and privilege-escalation risk if mounted directly behind a reverse proxy.
- **Permanent Control:**
  1. Centralized fail-closed `app/services/prod_auth_guard.py` requiring real SQLite-backed SHA-256 API keys or HMAC-signed session tokens and validated `SVD_SIGNING_SECRET` / `SVD_ENCRYPTION_KEY` environment variables.
  2. `scripts/ci/verify-pr-evidence.mjs` fails closed if added API route code reads `x-actor-roles`, `x-actor-permissions`, or unverified `x-tenant-id`/`x-actor-id` headers.

## INC-003: Volatile In-Memory Runtime State & Unmounted UI Surfaces

- **Location:** Earlier standalone adapters in Open PRs `#3`–`#42`.
- **Root Cause:** Several adapters stored queues, circuit-breaker states, or spools in volatile in-memory Python dicts/lists and did not mount interactive CRUD pages into a real web/desktop router.
- **Permanent Control:** All `prod/batch-*` implementations (starting with Batch 1 `R13-F41`–`R13-F45` and continuing through Batch 16 `R13-F01`–`R13-F40` upgrades) must ship normalized `db/migrations/*.sql` DDL files, live SQLite repository classes, dedicated schema-validated REST routes plus roadmap slug aliases, and mounted interactive CRUD UI pages verified end-to-end.

## INC-004: Non-Atomic State Mutation & Container Truthiness Bugs

- **Location:** Observed during Batch 4 QA (`LocalSyncSpool.__len__` returning `0` evaluated falsy in `spool or LocalSyncSpool()`; `set_region_health` mutating `node.health_status` before validating `weight` and `extra_latency_ms`).
- **Root Cause:** Python truthiness checks on empty container objects (`__len__ == 0`) silently discarded injected dependencies; partial state mutations before input validation left corrupted state on `ValidationError`.
- **Permanent Control:** Enforced explicit `is not None` checks for injected dependencies and validate-before-mutate atomic updates across all production repositories and domain services, verified by negative regression tests.

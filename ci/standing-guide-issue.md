# Standing Engineering & Verification Guide (Pinned)

All pull requests targeting `main` in `Planeshiffhter/supervideodownloader` MUST satisfy:

1. **Required Status Check:** `SuperVideoDownloader Verification Gate` (green, zero skipped tests, zero warnings).
2. **4-Layer Production Completion:** Real SQL migration + live SQL repository, real standard cryptography, real server-side auth via `app/services/prod_auth_guard.py`, dedicated schema-validated REST routes + roadmap slug aliases, and mounted interactive CRUD UI with positive/negative tests.
3. **Master Tracker Safety:** Use `Part of #1 (R13-FXX)` or `Part of #2 (R13-FXX)`—never `Closes #1` or `Closes #2`.
4. **Standards Reference:** See `AGENTS.md`, `docs/engineering/verification.md`, and `docs/engineering/incidents.md`.

# Engineering Controls Inventory

## In-Repo Automated Controls

| Control | File | Enforcement |
| :--- | :--- | :--- |
| Two-job GitHub Actions verification gate | `.github/workflows/supervideodownloader-verification-gate.yml` | Runs `SuperVideoDownloader Policy` + `SuperVideoDownloader Verification Gate` on every PR and push to `main` |
| Fail-closed PR evidence & diff validator | `scripts/ci/verify-pr-evidence.mjs` | Blocks missing PR evidence, auto-close keywords on `#1`/`#2`, skipped tests, spoofable headers, toy hashes, and failing/empty JSON reports |
| Deterministic pytest JSON runner | `scripts/ci/run_pytest_json.py` | Emits strict JSON report (`total`, `passed`, `failed`, `skipped`, `errors`, `warnings`) with zero-warning enforcement |
| Fail-closed server-side auth/tenant/RBAC guard | `app/services/prod_auth_guard.py` | Enforces DB SHA-256 API key / HMAC session verification, `401`/`403` fail-closed responses, `Cache-Control: no-store`, and validated env secrets |
| PR template & reviewer ownership | `.github/pull_request_template.md`, `CODEOWNERS` | Requires structured acceptance evidence and protects CI, auth, and governance paths |

## Host-Side Activation Commands (Run Locally with Repo Admin Access)

```bash
# 1. Apply branch protection ruleset to main
GITHUB_TOKEN="<admin-pat>" bash ci/protect-main.sh Planeshiffhter/supervideodownloader

# 2. Install or update pinned standing engineering guide issue
GITHUB_TOKEN="<admin-pat>" bash ci/install-standing-guide.sh Planeshiffhter/supervideodownloader
```

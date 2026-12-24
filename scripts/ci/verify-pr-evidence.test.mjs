import assert from "node:assert/strict";
import test from "node:test";
import { validateDiff, validatePrBody, validateTestReport } from "./verify-pr-evidence.mjs";

const VALID_PR_BODY = `
## Summary
Implements Batch 1 features cleanly.
Part of #2 (R13-F41, R13-F42, R13-F43, R13-F44, R13-F45)

## Acceptance Evidence
| Layer | Path | Proof |
| :--- | :--- | :--- |
| L1-L4 | core/prod_batch1/ | Passing |

## Before-Fix / Negative-Case Proof
Verified 401 on spoofed x-tenant-id/x-actor-roles headers, 403 on cross-tenant IDOR, 409 on stale version, and 429 on rate limit.

## Exact Commands & Results
ruff format --check . -> PASS
pytest -> PASS

## Checklist
- [x] No auto-close keywords
- [x] All 4 layers verified
`;

test("validatePrBody accepts a complete, compliant PR body", () => {
  assert.deepEqual(validatePrBody(VALID_PR_BODY), []);
});

test("validatePrBody rejects Closes #1 / Fixes #2 on master trackers", () => {
  const errs = validatePrBody(VALID_PR_BODY.replace("Part of #2", "Closes #2"));
  assert.ok(errs.some((e) => e.includes("Forbidden auto-close keyword")));
});

test("validatePrBody rejects unchecked checklist items and missing negative proof", () => {
  const bad = VALID_PR_BODY
    .replace("- [x] All 4 layers verified", "- [ ] All 4 layers verified")
    .replace(/Verified 401[^\n]+/, "short");
  const errs = validatePrBody(bad);
  assert.ok(errs.some((e) => e.includes("unchecked checklist")));
  assert.ok(errs.some((e) => e.includes("Before-Fix / Negative-Case Proof")));
});

test("validateDiff rejects skipped tests, spoofable headers, weak hashes, and continue-on-error", () => {
  const badDiff = [
    "+++ b/core/prod_batch1/route.py",
    '+role = request.headers.get("x-actor-roles")',
    "+digest = hashlib.md5(b'secret').hexdigest()",
    "+# TODO: finish auth later",
    "+++ b/.github/workflows/ci.yml",
    "+    continue-on-error: true",
    "+++ b/tests/test_sample.py",
    "+@pytest.mark.skip(reason='flaky')",
  ].join("\n");
  const errs = validateDiff(badDiff);
  assert.ok(errs.some((e) => e.includes("Spoofable raw identity/role header")));
  assert.ok(errs.some((e) => e.includes("Non-cryptographic/weak hash")));
  assert.ok(errs.some((e) => e.includes("unresolved TODO/FIXME")));
  assert.ok(errs.some((e) => e.includes("continue-on-error: true")));
  assert.ok(errs.some((e) => e.includes("pytest.mark.skip")));
});

test("validateDiff accepts clean production code", () => {
  const goodDiff = [
    "+++ b/core/prod_batch1/service.py",
    "+import hashlib, hmac",
    "+digest = hashlib.sha256(payload).hexdigest()",
  ].join("\n");
  assert.deepEqual(validateDiff(goodDiff), []);
});

test("validateTestReport passes on 100% green report and fails on zero/failed/skipped/warned", () => {
  assert.deepEqual(
    validateTestReport({ total: 25, passed: 25, failed: 0, skipped: 0, errors: 0, warnings: 0 }),
    [],
  );
  assert.ok(validateTestReport({ total: 0, passed: 0, failed: 0, skipped: 0 }).length > 0);
  assert.ok(validateTestReport({ total: 10, passed: 9, failed: 1, skipped: 0 }).length > 0);
  assert.ok(validateTestReport({ total: 10, passed: 9, failed: 0, skipped: 1 }).length > 0);
  assert.ok(validateTestReport({ total: 10, passed: 10, failed: 0, skipped: 0, warnings: 1 }).length > 0);
});

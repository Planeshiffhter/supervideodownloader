# Contributing to Super Video Downloader (`supervideodownloader`)

Thank you for contributing. All contributions must follow `AGENTS.md` and `docs/engineering/verification.md`.

## Pull Request Workflow

1. Cut a clean branch from `main` (or the foundation branch `chore/engineering-standards-ci-and-verification-gate`).
2. Keep every PR strictly scoped—do not edit unrelated lockfiles, CI workflows, or shared configs unless the PR is dedicated to them.
3. Complete all sections of `.github/pull_request_template.md`, including **Before-Fix / Negative-Case Proof** and **Exact Commands & Results**. Keep incomplete PRs in **Draft** state.
4. Use `Part of #1 (R13-FXX)` or `Part of #2 (R13-FXX)`—never `Closes #1` or `Closes #2`.
5. Ensure all checks in `docs/engineering/verification.md` pass locally before marking a PR ready for review.

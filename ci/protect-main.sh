#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-Planeshiffhter/supervideodownloader}"
if [[ -z "${GITHUB_TOKEN:-}" ]]; then
  echo "ERROR: Export GITHUB_TOKEN with repo admin permissions before running." >&2
  exit 1
fi

curl -fsSL \
  -X POST \
  -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "https://api.github.com/repos/${REPO}/rulesets" \
  --data-binary "@$(dirname "$0")/main-rules.json"

echo ""
echo "Branch protection ruleset applied to ${REPO} (main)."

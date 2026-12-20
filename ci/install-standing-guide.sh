#!/usr/bin/env bash
set -euo pipefail

REPO="${1:-Planeshiffhter/supervideodownloader}"
if [[ -z "${GITHUB_TOKEN:-}" ]]; then
  echo "ERROR: Export GITHUB_TOKEN with issues:write permissions before running." >&2
  exit 1
fi

BODY_JSON=$(python3 -c 'import json, sys; print(json.dumps({"title": "Standing Engineering & Verification Guide", "body": open(sys.argv[1], encoding="utf-8").read()}))' "$(dirname "$0")/standing-guide-issue.md")

curl -fsSL \
  -X POST \
  -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "https://api.github.com/repos/${REPO}/issues" \
  -d "${BODY_JSON}"

echo ""
echo "Standing engineering guide issue created on ${REPO}."

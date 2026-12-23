#!/usr/bin/env node
import fs from "node:fs";
import process from "node:process";

const REQUIRED_SECTIONS = [
  "## Summary",
  "## Acceptance Evidence",
  "## Before-Fix / Negative-Case Proof",
  "## Exact Commands & Results",
  "## Checklist",
];

const MASTER_TRACKER_CLOSE_RE =
  /\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#(?:1|2)\b/i;

const FORBIDDEN_SKIP_PATTERNS = [
  { name: "pytest.mark.skip", re: /\bpytest\.mark\.skip(?:if)?\b/ },
  { name: "it.skip/test.skip/describe.skip", re: /\b(?:it|test|describe)\.(?:skip|only)\b/ },
  { name: "unittest.skip", re: /\bunittest\.skip(?:If|Unless)?\b/ },
  { name: "continue-on-error: true", re: /continue-on-error\s*:\s*true/i },
  { name: "unresolved TODO/FIXME", re: /\b(?:TODO|FIXME)\b/ },
];

const SPOOFABLE_HEADER_RE =
  /headers(?:\.get)?\s*[\[(]\s*["']x-(?:actor-roles|actor-permissions|actor-id|tenant-id)["']/i;

const WEAK_HASH_RE =
  /\b(?:hashlib\.md5|fnv1a|2166136261|16777619|createHash\(\s*["']md5["']\s*\))/i;

function parseArgs(argv) {
  const args = { prBody: null, diff: null, testReport: null };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === "--pr-body" && argv[i + 1]) {
      args.prBody = argv[++i];
    } else if (flag === "--diff" && argv[i + 1]) {
      args.diff = argv[++i];
    } else if (flag === "--test-report" && argv[i + 1]) {
      args.testReport = argv[++i];
    } else {
      throw new Error(`Unknown or incomplete argument: ${flag}`);
    }
  }
  if (!args.prBody && !args.diff && !args.testReport) {
    throw new Error("At least one of --pr-body, --diff, or --test-report is required.");
  }
  return args;
}

export function validatePrBody(body) {
  const errors = [];
  if (!body || !body.trim()) {
    return ["PR body is empty."];
  }
  for (const section of REQUIRED_SECTIONS) {
    if (!body.includes(section)) {
      errors.push(`Missing required PR template section: ${section}`);
    }
  }
  if (MASTER_TRACKER_CLOSE_RE.test(body)) {
    errors.push("Forbidden auto-close keyword (Closes/Fixes/Resolves) targeting master tracker #1 or #2.");
  }
  const unchecked = body.match(/^\s*-\s+\[\s\]\s+.+$/gm);
  if (unchecked && unchecked.length > 0) {
    errors.push(`Found ${unchecked.length} unchecked checklist item(s) in PR body.`);
  }
  const negIdx = body.indexOf("## Before-Fix / Negative-Case Proof");
  if (negIdx !== -1) {
    const rest = body.slice(negIdx + "## Before-Fix / Negative-Case Proof".length);
    const nextHeader = rest.search(/\n##\s+/);
    const negSection = (nextHeader === -1 ? rest : rest.slice(0, nextHeader))
      .replace(/<!--[\s\S]*?-->/g, "")
      .trim();
    if (negSection.length < 20) {
      errors.push("Missing concrete Before-Fix / Negative-Case Proof content.");
    }
  }
  return errors;
}

export function validateDiff(diffText) {
  const errors = [];
  if (typeof diffText !== "string") {
    return ["Diff input is not a string."];
  }
  let currentFile = "";
  for (const line of diffText.split(/\r?\n/)) {
    if (line.startsWith("+++ b/")) {
      currentFile = line.slice(6).trim();
      continue;
    }
    if (!line.startsWith("+") || line.startsWith("+++")) {
      continue;
    }
    const added = line.slice(1);
    const isTestOrValidator =
      currentFile.startsWith("tests/") ||
      currentFile.endsWith(".test.mjs") ||
      currentFile.endsWith(".test.ts") ||
      currentFile === "scripts/ci/verify-pr-evidence.mjs" ||
      currentFile.startsWith("docs/") ||
      currentFile === "AGENTS.md" ||
      currentFile === ".github/pull_request_template.md";

    for (const rule of FORBIDDEN_SKIP_PATTERNS) {
      if (isTestOrValidator && (rule.name === "unresolved TODO/FIXME" || currentFile === "scripts/ci/verify-pr-evidence.mjs" || currentFile.endsWith(".test.mjs") || currentFile.startsWith("docs/") || currentFile === "AGENTS.md")) {
        continue;
      }
      if (rule.re.test(added)) {
        errors.push(`Forbidden pattern (${rule.name}) added in ${currentFile || "<unknown>"}: ${added.trim().slice(0, 120)}`);
      }
    }

    const isApiOrProdCode =
      !isTestOrValidator &&
      (currentFile.endsWith(".py") || currentFile.endsWith(".ts") || currentFile.endsWith(".js") || currentFile.endsWith(".mjs")) &&
      currentFile !== "app/services/prod_auth_guard.py";

    if (isApiOrProdCode && SPOOFABLE_HEADER_RE.test(added)) {
      errors.push(`Spoofable raw identity/role header read in ${currentFile}: ${added.trim().slice(0, 120)}`);
    }
    if (isApiOrProdCode && WEAK_HASH_RE.test(added)) {
      errors.push(`Non-cryptographic/weak hash (MD5/FNV-1a) used in ${currentFile}: ${added.trim().slice(0, 120)}`);
    }
  }
  return errors;
}

export function validateTestReport(report) {
  const errors = [];
  if (!report || typeof report !== "object") {
    return ["Test report JSON is missing or invalid."];
  }
  const total = Number(report.total ?? report.numTotalTests ?? 0);
  const passed = Number(report.passed ?? report.numPassedTests ?? 0);
  const failed = Number(report.failed ?? report.numFailedTests ?? 0);
  const skipped = Number(report.skipped ?? report.numPendingTests ?? 0);
  const errCount = Number(report.errors ?? 0);
  const warnings = Number(report.warnings ?? 0);

  if (!Number.isFinite(total) || total <= 0) {
    errors.push(`Test report has zero executed tests (total=${total}).`);
  }
  if (failed > 0 || errCount > 0) {
    errors.push(`Test report contains failures/errors (failed=${failed}, errors=${errCount}).`);
  }
  if (skipped > 0) {
    errors.push(`Test report contains skipped tests (skipped=${skipped}).`);
  }
  if (warnings > 0) {
    errors.push(`Test report contains warnings (warnings=${warnings}).`);
  }
  if (passed !== total) {
    errors.push(`Passed test count (${passed}) does not equal total (${total}).`);
  }
  return errors;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const allErrors = [];
  if (args.prBody) {
    const content = fs.readFileSync(args.prBody, "utf8");
    allErrors.push(...validatePrBody(content));
  }
  if (args.diff) {
    const content = fs.readFileSync(args.diff, "utf8");
    allErrors.push(...validateDiff(content));
  }
  if (args.testReport) {
    const raw = fs.readFileSync(args.testReport, "utf8");
    allErrors.push(...validateTestReport(JSON.parse(raw)));
  }

  if (allErrors.length > 0) {
    console.error("VERIFICATION GATE FAILED:");
    for (const err of allErrors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }
  console.log("VERIFICATION GATE PASSED");
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main();
}

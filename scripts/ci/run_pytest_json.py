#!/usr/bin/env python3
"""Deterministic pytest runner that emits a strict JSON verification report."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest


class _JsonReportPlugin:
    def __init__(self) -> None:
        self.tests: list[dict[str, Any]] = []
        self.passed = 0
        self.failed = 0
        self.skipped = 0
        self.errors = 0
        self.warnings = 0

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when == "call":
            outcome = report.outcome
            if outcome == "passed":
                self.passed += 1
            elif outcome == "failed":
                self.failed += 1
            elif outcome == "skipped":
                self.skipped += 1
            self.tests.append(
                {
                    "nodeid": report.nodeid,
                    "outcome": outcome,
                    "duration_ms": round(report.duration * 1000.0, 3),
                }
            )
        elif report.when in ("setup", "teardown") and report.failed:
            self.errors += 1
            self.tests.append(
                {
                    "nodeid": f"{report.nodeid}[{report.when}]",
                    "outcome": "error",
                    "duration_ms": round(report.duration * 1000.0, 3),
                }
            )
        elif report.when == "setup" and report.skipped:
            self.skipped += 1
            self.tests.append(
                {
                    "nodeid": report.nodeid,
                    "outcome": "skipped",
                    "duration_ms": round(report.duration * 1000.0, 3),
                }
            )

    def pytest_warning_recorded(self, *_args: Any, **_kwargs: Any) -> None:
        self.warnings += 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run pytest and emit a strict JSON report."
    )
    parser.add_argument("--report", required=True, help="Output JSON report path")
    parser.add_argument("pytest_args", nargs=argparse.REMAINDER)
    ns = parser.parse_args(argv)

    plugin = _JsonReportPlugin()
    started = time.perf_counter()
    exit_code = int(pytest.main(["-q", *ns.pytest_args], plugins=[plugin]))
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

    total = plugin.passed + plugin.failed + plugin.skipped + plugin.errors
    payload = {
        "total": total,
        "passed": plugin.passed,
        "failed": plugin.failed,
        "skipped": plugin.skipped,
        "errors": plugin.errors,
        "warnings": plugin.warnings,
        "exit_code": exit_code,
        "duration_ms": elapsed_ms,
        "tests": plugin.tests,
    }
    report_path = Path(ns.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(
        f"PYTEST_JSON_REPORT: total={total} passed={plugin.passed} "
        f"failed={plugin.failed} skipped={plugin.skipped} errors={plugin.errors} "
        f"warnings={plugin.warnings} report={report_path}"
    )
    if (
        exit_code != 0
        or plugin.failed > 0
        or plugin.skipped > 0
        or plugin.errors > 0
        or plugin.warnings > 0
    ):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

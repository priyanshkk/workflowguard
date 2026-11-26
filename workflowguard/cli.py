"""Command-line interface for WorkflowGuard."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .auditor import audit_paths, audit_text
from .demo import DEMO_NAME, DEMO_WORKFLOW

LABELS = {"error": "ERROR", "warning": "WARN ", "info": "INFO "}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="workflowguard",
        description="Offline GitHub Actions linter for supply-chain pins, permissions, injection and CI cost risks.",
        epilog="Example: workflowguard .github/workflows --fail-on warning",
    )
    parser.add_argument("path", nargs="?", default=".github/workflows", help="Workflow file or folder (default: .github/workflows)")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text)")
    parser.add_argument("--fail-on", choices=("error", "warning", "never"), default=None, help="Severity that exits 1 (default: error)")
    parser.add_argument("--demo", action="store_true", help="Audit a bundled vulnerable workflow; exits 0 unless --fail-on is given")
    parser.add_argument("--quiet", action="store_true", help="Keep the exit code, suppress output")
    parser.add_argument("--version", action="version", version=f"workflowguard {__version__}")
    return parser


def render_text(report: dict) -> str:
    counts = report["counts"]
    lines = [f"{report['workflows']} workflow(s) · {report['jobs']} job(s)"]
    if not report["findings"]:
        lines.append("  OK - no issues found.")
    for finding in report["findings"]:
        location = f"{finding['file']}:{finding['line']}"
        job = f" [{finding['job']}]" if finding["job"] not in {"-", ""} else ""
        lines.append(
            f"  {LABELS[finding['severity']]} {finding['rule']}  {location:<34}{job} {finding['message']}"
        )
    lines.append(
        f"  Score {report['score']}/100  |  {counts['error']} errors, {counts['warning']} warnings, {counts['info']} info"
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.demo:
        report = audit_text(DEMO_WORKFLOW, DEMO_NAME)
        report["files"] = [DEMO_NAME]
        report["workflows"] = 1
        fail_on = args.fail_on or "never"
    else:
        report = audit_paths([args.path])
        fail_on = args.fail_on or "error"

    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif not args.quiet:
        print(render_text(report))

    if fail_on == "never":
        return 0
    if fail_on == "error":
        return 1 if report["counts"]["error"] else 0
    return 1 if report["counts"]["error"] or report["counts"]["warning"] else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

"""Command-line interface for mcp-config-audit."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .audit import RANK, RULES, SEVERITIES, AuditResult, audit_text

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def format_text(path: str, result: AuditResult) -> str:
    """Render one file's findings as a plain-text report. Secret values are never printed."""
    counts = result.counts()
    total = len(result.findings)
    noun = "finding" if total == 1 else "findings"
    lines = [
        f"{path}: {len(result.servers)} server(s), {total} {noun} "
        f"({counts['high']} high, {counts['medium']} medium, {counts['low']} low)"
    ]
    for name, reason in result.skipped:
        lines.append(f"  skipped {name}: {reason}")
    by_server = {}
    for item in result.findings:
        by_server.setdefault(item.server, []).append(item)
    for server, items in by_server.items():
        lines.append("")
        lines.append(server)
        for item in items:
            lines.append(f"  {item.severity.upper():<6}  {item.rule}  {item.name:<20}  {item.where}")
            lines.append(f"          {item.message}")
            lines.append(f"          fix: {item.fix}")
    return "\n".join(lines)


def format_json(reports: list) -> str:
    """Render all files as one JSON document."""
    files = []
    overall = {name: 0 for name in SEVERITIES}
    for path, result in reports:
        counts = result.counts()
        for name in SEVERITIES:
            overall[name] += counts[name]
        files.append(
            {
                "path": path,
                "servers": result.servers,
                "skipped": [{"server": n, "reason": r} for n, r in result.skipped],
                "findings": [item.to_dict() for item in result.findings],
                "counts": counts,
            }
        )
    return json.dumps({"version": __version__, "files": files, "counts": overall}, indent=2)


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _build_parser() -> argparse.ArgumentParser:
    rules = "\n".join(f"  {rule}  {name}" for rule, (name, _) in RULES.items())
    parser = argparse.ArgumentParser(
        prog="mcp-config-audit",
        description="Audit MCP server config files for risky setups. Reads files only; starts nothing.",
        epilog=f"rules:\n{rules}\n\nexit codes: 0 clean, 1 findings at or above --fail-on, 2 could not read a file",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="+", help="config files to audit, or - for standard input")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "never"),
        default="medium",
        help="exit 1 when a finding is at least this severe (default: medium)",
    )
    parser.add_argument("--version", action="version", version=f"mcp-config-audit {__version__}")
    return parser


def main(argv=None, stdin=None, stdout=None, stderr=None) -> int:
    """Run the CLI and return the exit code."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    args = _build_parser().parse_args(argv)

    reports = []
    failed = False
    for path in args.paths:
        try:
            text = stdin.read() if path == "-" else _read(path)
        except (OSError, UnicodeDecodeError) as error:
            reason = getattr(error, "strerror", None) or "not a UTF-8 text file"
            print(f"mcp-config-audit: cannot read {path}: {reason}", file=stderr)
            failed = True
            continue
        try:
            result = audit_text(text)
        except ValueError as error:
            print(f"mcp-config-audit: {path}: {error}", file=stderr)
            failed = True
            continue
        if not result.servers:
            print(
                f"mcp-config-audit: {path}: no MCP servers found "
                "(looked for mcpServers, servers and mcp.servers)",
                file=stderr,
            )
            failed = True
            continue
        reports.append((path, result))

    if args.format == "json":
        print(format_json(reports), file=stdout)
    else:
        print("\n\n".join(format_text(path, result) for path, result in reports), file=stdout)

    if failed:
        return EXIT_ERROR
    if args.fail_on != "never":
        limit = RANK[args.fail_on]
        if any(RANK[item.severity] >= limit for _, result in reports for item in result.findings):
            return EXIT_FINDINGS
    return EXIT_OK

"""Command-line interface for remmap-netconfig-audit."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from . import __version__
from .engine import VendorError, audit_paths
from .parser import VENDOR_CHOICES
from .rules import meets_threshold, rules_list

FORMATS = ["text", "json", "sarif"]


class Parser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        self.print_usage(sys.stderr)
        sys.stderr.write(self.prog + ": error: " + message + "\n")
        raise SystemExit(1)


def build_parser() -> argparse.ArgumentParser:
    parser = Parser(
        prog="remmap-netconfig-audit",
        description="Offline security audit of router, switch, and firewall configurations (Cisco IOS/IOS XE, "
                    "Cisco NX-OS, Cisco ASA, Arista EOS, Juniper JunOS, Palo Alto PAN-OS, and FRRouting). "
                    "No network calls are made.",
    )
    parser.add_argument("--version", action="version", version="remmap-netconfig-audit " + __version__)
    sub = parser.add_subparsers(dest="command", parser_class=Parser)

    a = sub.add_parser("audit", help="Audit configuration files, directories or stdin.")
    a.add_argument("paths", nargs="+", metavar="path",
                   help="Configuration files (.cfg, .conf, .txt, ...) or directories; '-' reads stdin.")
    a.add_argument("--vendor", choices=VENDOR_CHOICES, default="auto",
                   help="Configuration syntax (default: auto-detect per file).")
    a.add_argument("--format", choices=FORMATS, default="text", help="Output format (default: text).")
    a.add_argument("--output", metavar="FILE", help="Write the report to FILE instead of stdout.")
    a.add_argument("--fail-on", choices=["error", "warning", "none"], default="none",
                   help="Exit with code 2 if any finding is at or above this severity (default: none).")
    a.add_argument("--fix", action="store_true",
                   help="Include vendor-specific remediation CLI diffs in text/JSON output.")
    a.add_argument("--baseline", metavar="FILE",
                   help="Suppress findings whose fingerprints are recorded in baseline FILE.")
    a.add_argument("--write-baseline", metavar="FILE", dest="write_baseline",
                   help="Write current findings as a JSON baseline to FILE.")
    a.add_argument("--ignore-file", metavar="FILE", dest="ignore_file",
                   help="Suppress findings matching rules, path globs, or fingerprints in FILE.")
    a.add_argument("--changed-since", metavar="REF", dest="changed_since",
                   help="Audit only configuration files changed since git ref REF.")

    sub.add_parser("list-rules", help="List the rule catalog.")
    sub.add_parser("mcp-server", help="Run the stdio JSON-RPC 2.0 MCP server.")
    return parser


def _write(text: str, path: str | None) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)


def main(argv: Sequence[str] | None = None) -> int:
    from .report import render
    from .rules import Finding

    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 1
    try:
        if args.command == "list-rules":
            for r in rules_list():
                sys.stdout.write(r["id"] + "  " + r["severity"].ljust(8) + " " + r["title"] + "\n")
            return 0
        if args.command == "mcp-server":
            from .mcp_server import serve_stdio
            return serve_stdio()
        if args.command == "audit":
            try:
                rep = audit_paths(
                    args.paths,
                    args.vendor,
                    baseline=args.baseline,
                    write_baseline_path=args.write_baseline,
                    ignore_file=args.ignore_file,
                    changed_since=args.changed_since,
                    fix=args.fix,
                )
            except (VendorError, ValueError) as exc:
                sys.stderr.write("remmap-netconfig-audit: error: " + str(exc) + "\n")
                return 1
            _write(render(rep, args.format), args.output)
            findings = [Finding(f["rule_id"], f.get("path", ""), f["message"], f["severity"]) for f in rep["findings"]]
            if any(f.rule_id == "NET000" for f in findings):
                return 1
            if meets_threshold(findings, args.fail_on):
                return 2
            return 0
        return 1
    except BrokenPipeError:
        return 0
    except OSError as exc:
        sys.stderr.write("remmap-netconfig-audit: error: " + str(exc.strerror or exc) + "\n")
        return 1

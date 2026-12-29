"""Command line entry point for cronvet."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from .parser import parse_crontab
from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse, sort_findings

CRON_SUFFIXES = (".cron", ".crontab")
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__"}


def looks_like_cron(name: str, parent: str) -> bool:
    if name == "crontab" or name.endswith(CRON_SUFFIXES):
        return True
    return "cron" in name.lower() and "." not in name


def is_system_format(path: str) -> bool:
    base = os.path.basename(path)
    parent = os.path.basename(os.path.dirname(os.path.abspath(path)))
    if parent == "cron.d":
        return True
    if base == "crontab":
        return parent not in ("crontabs", "spool", "user")
    return False


def expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    for target in targets:
        if os.path.isdir(target):
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for name in sorted(files):
                    if looks_like_cron(name, os.path.basename(root)):
                        paths.append(os.path.join(root, name))
            continue
        paths.append(target)
    unique: List[str] = []
    for path in paths:
        if path not in unique:
            unique.append(path)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cronvet",
        description=(
            "Static review of crontab files: pipe-to-shell commands, credentials in "
            "commands, loose permissions and PATH settings, and invalid schedules."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="crontab files or a directory (default: current directory)",
    )
    parser.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument("--list-rules", action="store_true", help="print every rule id and its severity, then exit")
    parser.add_argument(
        "--system",
        action="store_true",
        help="treat every file as a system crontab (5 time fields, user, command)",
    )
    parser.add_argument(
        "--user",
        action="store_true",
        help="treat every file as a user crontab (5 time fields, command)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<28} {RULE_SEVERITY[rule]}")
        return 0

    targets = expand_targets(args.targets)
    if not targets:
        print("cronvet: no crontab files found", file=sys.stderr)
        return 2

    findings = []
    files_scanned = 0
    entries_scanned = 0
    for path in targets:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                text = handle.read()
        except (OSError, UnicodeDecodeError) as exc:
            print(f"cronvet: cannot read {path}: {exc}", file=sys.stderr)
            continue
        system = args.system or (not args.user and is_system_format(path))
        entries, envs, issues = parse_crontab(text, system=system)
        files_scanned += 1
        entries_scanned += len(entries)
        for finding in analyse(entries, envs, issues, system=system):
            finding.source = os.path.basename(path)
            findings.append(finding)

    if files_scanned == 0:
        print("cronvet: no crontab files could be read", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, files_scanned, entries_scanned))
    else:
        print(render_text(findings, files_scanned, entries_scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

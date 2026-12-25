"""Command line entry point for pamvet."""

from __future__ import annotations

import argparse
import os
import sys
from typing import Dict, List, Tuple

from .parser import PamError, parse_service
from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse_text, sort_findings

SKIP_NAMES = {"README", "README.md"}


def collect(targets: List[str]) -> Tuple[List[Tuple[str, str]], Dict[str, str]]:
    """Return (service name, path) pairs and the raw text of every service file."""
    pairs: List[Tuple[str, str]] = []
    for target in targets:
        if os.path.isdir(target):
            for name in sorted(os.listdir(target)):
                full = os.path.join(target, name)
                if not os.path.isfile(full) or name in SKIP_NAMES or name.startswith("."):
                    continue
                if name.endswith((".md", ".txt", ".bak", "~")):
                    continue
                pairs.append((name, full))
            continue
        pairs.append((os.path.basename(target), target))
    unique: List[Tuple[str, str]] = []
    for pair in pairs:
        if pair not in unique:
            unique.append(pair)
    return unique, {}


def load_services(pairs: List[Tuple[str, str]]) -> Dict[str, str]:
    services: Dict[str, str] = {}
    for name, path in pairs:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                services[name] = handle.read()
        except OSError:
            continue
    return services


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pamvet",
        description=(
            "Static review of /etc/pam.d service stacks: pam_permit in auth, "
            "nullok passwords, weak hashes, pam_exec, missing faillock and password quality."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="PAM service files or a directory such as /etc/pam.d (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<28} {RULE_SEVERITY[rule]}")
        return 0

    pairs, _ = collect(args.targets)
    if not pairs:
        print("pamvet: no PAM service files found", file=sys.stderr)
        return 2

    services = load_services(pairs)

    findings = []
    scanned = 0
    for name, path in pairs:
        text = services.get(name)
        if text is None:
            print(f"pamvet: cannot read {path}", file=sys.stderr)
            continue
        try:
            file_findings = analyse_text(text, name, services)
        except PamError as exc:
            print(f"pamvet: {path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        findings.extend(file_findings)

    if scanned == 0:
        print("pamvet: no readable files", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, scanned))
    else:
        print(render_text(findings, scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

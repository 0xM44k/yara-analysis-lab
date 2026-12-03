"""YARA lab command."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from yara_lab.config import load_config
from yara_lab.engine import compile_rules
from yara_lab.errors import DefenseLabError
from yara_lab.lab import run_lab


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="yara-lab")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check")
    check.add_argument("--rules", required=True)
    check.add_argument("--out")
    scan = sub.add_parser("scan")
    scan.add_argument("--sample", required=True)
    scan.add_argument("--rules", required=True)
    scan.add_argument("--out", required=True)
    scan.add_argument("--config")
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            rules = compile_rules(Path(args.rules).read_text(encoding="utf-8"))
            report = {"schema_version": 1, "tool": "yara-check", "rules": [rule.name for rule in rules], "alert_count": 0}
            text = json.dumps(report, indent=2, sort_keys=True) + "\n"
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
            sys.stdout.write(text)
            return 0
        report = run_lab(args.sample, args.rules, args.out, load_config(args.config))
    except DefenseLabError as exc:
        sys.stderr.write(str(exc) + "\n")
        return 2
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

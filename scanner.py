#!/usr/bin/env python3
"""CLI for the Cloud Security Misconfiguration Scanner.

Scans a synthetic cloud configuration file (JSON or YAML) for common
misconfigurations and prints a console report. Optionally writes a JSON
and/or Markdown report.

Usage:
    python scanner.py data/misconfigured_environment.json
    python scanner.py data/mixed_environment.yaml --json reports/mixed.json --md reports/mixed.md
    python scanner.py data/clean_environment.json --quiet

Exit code: 0 when there are no Critical or High findings, 1 otherwise
(2 for a usage / config error). No cloud account is ever contacted.
"""

import argparse
import sys
from pathlib import Path

# Allow running as `python scanner.py ...` from the project root.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.report import render_console, write_report
from src.scanner import ConfigError, scan_file


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Scan a synthetic cloud config file for misconfigurations."
    )
    parser.add_argument("config", help="Path to a JSON or YAML config file")
    parser.add_argument("--json", dest="json_out", default=None,
                        help="Write a JSON report to this path")
    parser.add_argument("--md", dest="md_out", default=None,
                        help="Write a Markdown report to this path")
    parser.add_argument("--quiet", action="store_true",
                        help="Only print the one-line summary, not the full report")
    args = parser.parse_args(argv)

    try:
        result = scan_file(args.config)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.quiet:
        s = result.summary
        print(
            f"{result.environment}: {s['total']} findings "
            f"(Critical {s['Critical']}, High {s['High']}, "
            f"Medium {s['Medium']}, Low {s['Low']})"
        )
    else:
        print(render_console(result))

    if args.json_out:
        write_report(result, args.json_out, "json")
        print(f"JSON report written to {args.json_out}")
    if args.md_out:
        write_report(result, args.md_out, "md")
        print(f"Markdown report written to {args.md_out}")

    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())

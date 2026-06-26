#!/usr/bin/env python3
"""
main.py
-------
CLI entry point for the SQL Injection Traffic Analysis tool.

Usage:
    python main.py <traffic_file> [--out report.md] [--json]

Supports input files: Apache/Nginx combined access logs, .csv, .json, .jsonl
"""

import argparse
import json
import os
import sys

from analyzer import analyze_file, summarize
from report import generate_markdown_report


def main():
    parser = argparse.ArgumentParser(
        description="Analyze HTTP traffic for SQL Injection attack patterns "
                    "(defensive/detection use only)."
    )
    parser.add_argument("traffic_file", help="Path to HTTP traffic log/capture export")
    parser.add_argument("--out", default="reports/security_report.md",
                        help="Path to write the Markdown report (default: reports/security_report.md)")
    parser.add_argument("--json", action="store_true",
                        help="Also write raw analysis results as JSON next to the report")
    parser.add_argument("--quiet", action="store_true",
                        help="Suppress console summary output")
    args = parser.parse_args()

    try:
        analysis = analyze_file(args.traffic_file)
    except FileNotFoundError:
        print(f"Error: file not found: {args.traffic_file}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error analyzing file: {e}", file=sys.stderr)
        sys.exit(1)

    if not args.quiet:
        print(summarize(analysis))
        print()

    report_md = generate_markdown_report(analysis)
    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w") as f:
        f.write(report_md)
    print(f"Report written to: {args.out}")

    if args.json:
        json_path = args.out.rsplit(".", 1)[0] + ".json"
        # technique_counter / src_ip_counter are Counters -> convert for JSON
        serializable = dict(analysis)
        serializable["technique_counter"] = dict(analysis["technique_counter"])
        serializable["src_ip_counter"] = dict(analysis["src_ip_counter"])
        with open(json_path, "w") as f:
            json.dump(serializable, f, indent=2, default=str)
        print(f"Raw results written to: {json_path}")


if __name__ == "__main__":
    main()

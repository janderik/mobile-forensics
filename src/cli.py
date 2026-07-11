"""Mobile Forensics CLI - Command-line interface for mobile device analysis."""

import argparse
import json
import sys
from pathlib import Path

from src.forensics.engine import MobileForensicEngine
from src.parsers.android.backup_parser import AndroidBackupParser
from src.parsers.ios.backup_parser import IOSBackupParser


def cmd_analyze(args):
    """Analyze a mobile device backup."""
    engine = MobileForensicEngine(output_dir=args.output)
    engine.register_parser("android", AndroidBackupParser())
    engine.register_parser("ios", IOSBackupParser())

    print(f"[*] Analyzing backup: {args.input}")
    result = engine.analyze_backup(args.input, args.type)

    output_path = Path(args.output) / "results.json"
    result.generate_report(str(output_path), format="json")

    html_path = Path(args.output) / "report.html"
    result.generate_report(str(html_path), format="html")

    print(f"[+] Analysis complete: {len(result.artifacts)} artifacts found")
    print(f"[+] JSON report: {output_path}")
    print(f"[+] HTML report: {html_path}")


def cmd_search(args):
    """Search artifacts for keywords."""
    keywords = args.query.split(",")
    print(f"[*] Searching for: {keywords}")

    results_file = Path(args.input) / "results.json"
    if not results_file.exists():
        print("[!] No results file found. Run 'analyze' first.")
        sys.exit(1)

    with open(results_file) as f:
        data = json.load(f)

    found = []
    for artifact in data.get("artifacts", []):
        content = json.dumps(artifact, default=str).lower()
        for keyword in keywords:
            if keyword.strip().lower() in content:
                found.append({"keyword": keyword.strip(), "artifact": artifact})

    print(f"[+] Found {len(found)} matches")
    for match in found:
        print(f"  - [{match['keyword']}] {match['artifact'].get('type', 'N/A')}")


def cmd_report(args):
    """Generate a formatted report."""
    print(f"[*] Generating {args.format} report from {args.input}")


def main():
    parser = argparse.ArgumentParser(
        description="Mobile Forensics Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  mobile-forensics analyze --type android --input backup.ab --output ./results
  mobile-forensics analyze --type ios --input ~/Library/.../Backup/ --output ./results
  mobile-forensics search --input ./results --query "password,secret"
  mobile-forensics report --input ./results --format html --output report.html
        """,
    )
    subparsers = parser.add_subparsers(dest="command")

    analyze = subparsers.add_parser("analyze", help="Analyze a mobile backup")
    analyze.add_argument("--type", choices=["android", "ios"], default="android")
    analyze.add_argument("--input", required=True, help="Backup file or directory")
    analyze.add_argument("--output", default="./results", help="Output directory")
    analyze.set_defaults(func=cmd_analyze)

    search = subparsers.add_parser("search", help="Search artifacts for keywords")
    search.add_argument("--input", required=True, help="Results directory")
    search.add_argument("--query", required=True, help="Comma-separated keywords")
    search.set_defaults(func=cmd_search)

    report = subparsers.add_parser("report", help="Generate report")
    report.add_argument("--input", required=True, help="Results directory")
    report.add_argument("--format", choices=["json", "html", "pdf"], default="html")
    report.add_argument("--output", default="report.html")
    report.set_defaults(func=cmd_report)

    args = parser.parse_args()
    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

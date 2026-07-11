"""Mobile Forensics Core Engine - Orchestrates mobile device forensic analysis."""

import hashlib
import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class DeviceBackup:
    """Represents a mobile device backup to be analyzed."""

    def __init__(self, backup_path: str, device_type: str):
        self.path = Path(backup_path)
        self.device_type = device_type.lower()
        self.manifest = {}
        self.artifacts: List[Dict] = []
        self.created_at = datetime.now(timezone.utc).isoformat()

        if not self.path.exists():
            raise FileNotFoundError(f"Backup path not found: {backup_path}")

    def get_info(self) -> Dict:
        info = {
            "path": str(self.path),
            "device_type": self.device_type,
            "created_at": self.created_at,
        }
        if self.path.is_dir():
            contents = list(self.path.iterdir())
            info["file_count"] = len(contents)
            info["total_size"] = sum(f.stat().st_size for f in self.path.rglob("*") if f.is_file())
        elif self.path.is_file():
            info["file_size"] = self.path.stat().st_size
        return info


class ForensicResult:
    """Stores results from forensic analysis."""

    def __init__(self, backup: DeviceBackup):
        self.backup = backup
        self.artifacts: List[Dict] = []
        self.timeline: List[Dict] = []
        self.keywords_found: List[Dict] = []
        self.analysis_complete = False
        self.completed_at = None

    def add_artifact(self, artifact: Dict):
        self.artifacts.append(artifact)

    def add_timeline_event(self, timestamp: str, event: str, category: str):
        self.timeline.append({
            "timestamp": timestamp,
            "event": event,
            "category": category,
        })
        self.timeline.sort(key=lambda x: x["timestamp"])

    def search_keywords(self, keywords: List[str]) -> List[Dict]:
        results = []
        for artifact in self.artifacts:
            content = json.dumps(artifact, default=str).lower()
            for keyword in keywords:
                if keyword.lower() in content:
                    results.append({
                        "keyword": keyword,
                        "artifact": artifact,
                        "match_context": content[:200],
                    })
        self.keywords_found.extend(results)
        return results

    def generate_report(self, output_path: str, format: str = "json"):
        if format == "json":
            self._generate_json_report(output_path)
        elif format == "html":
            self._generate_html_report(output_path)

    def _generate_json_report(self, output_path: str):
        report = {
            "metadata": {
                "backup_info": self.backup.get_info(),
                "analyzed_at": self.completed_at,
                "tool": "mobile-forensics v1.0.0",
            },
            "summary": {
                "total_artifacts": len(self.artifacts),
                "timeline_events": len(self.timeline),
                "keywords_searched": len(self.keywords_found),
            },
            "artifacts": self.artifacts,
            "timeline": self.timeline,
            "keyword_results": self.keywords_found,
        }
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)

    def _generate_html_report(self, output_path: str):
        artifact_rows = ""
        for art in self.artifacts:
            artifact_rows += f"""
            <tr>
                <td>{art.get('type', 'N/A')}</td>
                <td>{art.get('source', 'N/A')}</td>
                <td>{str(art.get('content', ''))[:100]}</td>
            </tr>"""

        html = f"""<!DOCTYPE html>
<html><head><title>Mobile Forensics Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 20px; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
th {{ background: #2c3e50; color: white; }}
h1 {{ color: #2c3e50; }}
</style></head>
<body>
<h1>Mobile Forensics Report</h1>
<p>Device: {self.backup.device_type} | Files: {len(self.artifacts)}</p>
<h2>Artifacts</h2>
<table><thead><tr><th>Type</th><th>Source</th><th>Content</th></tr></thead>
<tbody>{artifact_rows}</tbody></table>
</body></html>"""

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)


class MobileForensicEngine:
    """Core engine for mobile device forensic analysis."""

    def __init__(self, output_dir: str = "./results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.parsers = {}

    def register_parser(self, device_type: str, parser: Any):
        self.parsers[device_type] = parser
        print(f"[+] Registered parser for {device_type}")

    def analyze_backup(self, backup_path: str, device_type: str = None) -> ForensicResult:
        backup = DeviceBackup(backup_path, device_type or self._detect_type(backup_path))
        result = ForensicResult(backup)

        parser = self.parsers.get(backup.device_type)
        if parser:
            print(f"[*] Analyzing {backup.device_type} backup: {backup_path}")
            artifacts = parser.parse(backup)
            for artifact in artifacts:
                result.add_artifact(artifact)
        else:
            print(f"[!] No parser registered for device type: {backup.device_type}")
            result.add_artifact({
                "type": "warning",
                "content": f"No parser available for {backup.device_type}",
            })

        result.analysis_complete = True
        result.completed_at = datetime.now(timezone.utc).isoformat()
        return result

    def _detect_type(self, backup_path: str) -> str:
        path = Path(backup_path)
        if path.is_file() and backup_path.endswith(".ab"):
            return "android"
        if path.is_dir():
            manifest = path / "Manifest.db"
            if manifest.exists():
                return "ios"
            if any(path.glob("*.tar")):
                return "android"
        return "android"


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Mobile Forensics Toolkit")
    subparsers = parser.add_subparsers(dest="command")

    analyze_parser = subparsers.add_parser("analyze", help="Analyze a mobile backup")
    analyze_parser.add_argument("--type", choices=["android", "ios"], help="Device type")
    analyze_parser.add_argument("--input", required=True, help="Backup path")
    analyze_parser.add_argument("--output", default="./results", help="Output directory")

    search_parser = subparsers.add_parser("search", help="Search artifacts")
    search_parser.add_argument("--input", required=True, help="Results directory")
    search_parser.add_argument("--query", required=True, help="Search keywords (comma-separated)")

    report_parser = subparsers.add_parser("report", help="Generate report")
    report_parser.add_argument("--input", required=True, help="Results directory")
    report_parser.add_argument("--format", choices=["json", "html"], default="html")
    report_parser.add_argument("--output", default="report.html", help="Output file")

    args = parser.parse_args()
    engine = MobileForensicEngine()

    if args.command == "analyze":
        result = engine.analyze_backup(args.input, args.type)
        output_file = Path(args.output) / "results.json"
        result.generate_report(str(output_file))
        print(f"[+] Analysis complete: {output_file}")
    elif args.command == "search":
        keywords = args.query.split(",")
        print(f"[*] Searching for: {keywords}")
    elif args.command == "report":
        print(f"[*] Generating {args.format} report")
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

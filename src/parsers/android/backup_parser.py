"""Android Backup and Database Parser."""

import hashlib
import json
import os
import sqlite3
import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class AndroidBackupParser:
    """Parses Android backup files (.ab) and extracted file systems."""

    def parse(self, backup) -> List[Dict]:
        artifacts = []
        if backup.path.is_file():
            artifacts.extend(self._parse_ab_file(backup.path))
        elif backup.path.is_dir():
            artifacts.extend(self._parse_extracted_fs(backup.path))
        return artifacts

    def _parse_ab_file(self, filepath: Path) -> List[Dict]:
        """Parse an Android .ab backup file."""
        artifacts = []
        try:
            with open(filepath, "rb") as f:
                magic = f.read(8)
                if magic != b"ANDROID BACKUP":
                    return [{"type": "error", "content": "Not a valid Android backup file"}]

                version_line = f.readline().decode("utf-8", errors="replace").strip()
                compress_flag = f.readline().decode("utf-8", errors="replace").strip()
                encryption = f.readline().decode("utf-8", errors="replace").strip()

                artifacts.append({
                    "type": "backup_header",
                    "source": str(filepath),
                    "content": {
                        "version": version_line,
                        "compressed": compress_flag == "1",
                        "encrypted": encryption != "0",
                    },
                })

                header_size = int(f.readline().decode("utf-8", errors="replace").strip())
                if header_size > 0:
                    header_data = f.read(min(header_size, 1024 * 100))
                    artifacts.append({
                        "type": "backup_metadata",
                        "source": str(filepath),
                        "content": {"header_size": header_size},
                    })

                backup_data = f.read()
                if compress_flag == "1":
                    try:
                        decompressed = zlib.decompress(backup_data)
                        backup_size = len(decompressed)
                    except zlib.error:
                        backup_size = len(backup_data)
                else:
                    backup_size = len(backup_data)

                artifacts.append({
                    "type": "backup_stats",
                    "source": str(filepath),
                    "content": {
                        "file_size": filepath.stat().st_size,
                        "data_size": backup_size,
                        "hash": hashlib.sha256(open(filepath, "rb").read()).hexdigest(),
                    },
                })

        except Exception as e:
            artifacts.append({"type": "error", "content": str(e)})

        return artifacts

    def _parse_extracted_fs(self, dirpath: Path) -> List[Dict]:
        """Parse an extracted Android filesystem."""
        artifacts = []

        for db_file in dirpath.rglob("*.db"):
            db_artifacts = self._parse_sqlite_db(db_file)
            artifacts.extend(db_artifacts)

        for xml_file in dirpath.rglob("*.xml"):
            artifacts.append({
                "type": "xml_config",
                "source": str(xml_file),
                "content": {"file": xml_file.name, "size": xml_file.stat().st_size},
            })

        for log_file in dirpath.rglob("*.log"):
            try:
                with open(log_file, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()[:100]
                artifacts.append({
                    "type": "log_file",
                    "source": str(log_file),
                    "content": {
                        "file": log_file.name,
                        "total_lines": len(lines),
                        "sample": lines[:10],
                    },
                })
            except Exception:
                pass

        sms_db = dirpath.rglob("**/mmssms.db")
        for db_path in sms_db:
            artifacts.extend(self._parse_sms_database(db_path))

        contacts_db = dirpath.rglob("**/contacts2.db")
        for db_path in contacts_db:
            artifacts.extend(self._parse_contacts_database(db_path))

        return artifacts

    def _parse_sqlite_db(self, db_path: Path) -> List[Dict]:
        """Parse a generic SQLite database."""
        artifacts = []
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]

            for table in tables:
                try:
                    cursor.execute(f"SELECT COUNT(*) FROM [{table}]")
                    row_count = cursor.fetchone()[0]

                    cursor.execute(f"PRAGMA table_info([{table}])")
                    columns = [col[1] for col in cursor.fetchall()]

                    artifacts.append({
                        "type": "database_table",
                        "source": str(db_path),
                        "content": {
                            "database": db_path.name,
                            "table": table,
                            "columns": columns,
                            "row_count": row_count,
                        },
                    })
                except sqlite3.Error:
                    continue

            conn.close()
        except sqlite3.Error:
            pass

        return artifacts

    def _parse_sms_database(self, db_path: Path) -> List[Dict]:
        """Parse Android SMS database."""
        artifacts = []
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            cursor.execute("""
                SELECT _id, address, body, date, type, read, seen
                FROM sms
                ORDER BY date DESC
                LIMIT 1000
            """)

            messages = []
            for row in cursor.fetchall():
                msg = {
                    "id": row[0],
                    "address": row[1],
                    "body": row[2],
                    "date": datetime.fromtimestamp(
                        row[3] / 1000, tz=timezone.utc
                    ).isoformat() if row[3] else None,
                    "type": "received" if row[4] == 1 else "sent",
                    "read": bool(row[5]),
                }
                messages.append(msg)

            artifacts.append({
                "type": "sms_messages",
                "source": str(db_path),
                "content": messages,
            })
            conn.close()
        except sqlite3.Error as e:
            artifacts.append({"type": "error", "content": f"SMS parse error: {e}"})

        return artifacts

    def _parse_contacts_database(self, db_path: Path) -> List[Dict]:
        """Parse Android contacts database."""
        artifacts = []
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]

            artifacts.append({
                "type": "contacts_database",
                "source": str(db_path),
                "content": {"tables": tables},
            })
            conn.close()
        except sqlite3.Error as e:
            artifacts.append({"type": "error", "content": f"Contacts parse error: {e}"})

        return artifacts

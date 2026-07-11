"""iOS Backup and Data Parser."""

import hashlib
import json
import os
import plistlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class IOSBackupParser:
    """Parses iOS iTunes/Finder backups."""

    def parse(self, backup) -> List[Dict]:
        artifacts = []
        if backup.path.is_dir():
            artifacts.extend(self._parse_itunes_backup(backup.path))
        return artifacts

    def _parse_itunes_backup(self, backup_dir: Path) -> List[Dict]:
        """Parse an iTunes/Finder backup directory."""
        artifacts = []

        manifest_db = backup_dir / "Manifest.db"
        if manifest_db.exists():
            artifacts.extend(self._parse_manifest_db(manifest_db))

        info_plist = backup_dir / "Info.plist"
        if info_plist.exists():
            artifacts.extend(self._parse_info_plist(info_plist))

        status_plist = backup_dir / "Status.plist"
        if status_plist.exists():
            artifacts.append(self._parse_plist(status_plist, "backup_status"))

        domain_files = {}
        for item in backup_dir.iterdir():
            if item.is_file() and "-" in item.name:
                parts = item.name.split("-", 1)
                if len(parts) == 2:
                    domain = parts[0]
                    if domain not in domain_files:
                        domain_files[domain] = []
                    domain_files[domain].append(item)

        for domain, files in domain_files.items():
            artifacts.append({
                "type": "domain_files",
                "source": f"{backup_dir}/{domain}",
                "content": {
                    "domain": domain,
                    "file_count": len(files),
                    "files": [f.name for f in files[:50]],
                },
            })

        sms_db = self._find_file_in_backup(backup_dir, "HomeDomain", "Library/SMS/sms.db")
        if sms_db:
            artifacts.extend(self._parse_ios_sms(sms_db))

        contacts_db = self._find_file_in_backup(backup_dir, "HomeDomain", "Library/AddressBook/AddressBook.sqlitedb")
        if contacts_db:
            artifacts.extend(self._parse_ios_contacts(contacts_db))

        return artifacts

    def _parse_manifest_db(self, db_path: Path) -> List[Dict]:
        """Parse the Manifest.db file that indexes backup contents."""
        artifacts = []
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            cursor.execute("""
                SELECT fileID, domain, relativePath, file, flags
                FROM Files
                WHERE relativePath IS NOT NULL
                ORDER BY domain, relativePath
                LIMIT 5000
            """)

            files_by_domain = {}
            for row in cursor.fetchall():
                domain = row[1] or "unknown"
                if domain not in files_by_domain:
                    files_by_domain[domain] = []
                files_by_domain[domain].append({
                    "file_id": row[0],
                    "path": row[2],
                    "flags": row[4],
                })

            for domain, files in files_by_domain.items():
                artifacts.append({
                    "type": "manifest_domain",
                    "source": str(db_path),
                    "content": {
                        "domain": domain,
                        "file_count": len(files),
                        "files": files[:100],
                    },
                })

            conn.close()
        except sqlite3.Error as e:
            artifacts.append({"type": "error", "content": f"Manifest.db error: {e}"})

        return artifacts

    def _parse_info_plist(self, plist_path: Path) -> List[Dict]:
        """Parse Info.plist for device information."""
        artifacts = []
        try:
            with open(plist_path, "rb") as f:
                plist_data = plistlib.load(f)

            device_info = {
                "device_name": plist_data.get("Device Name", "Unknown"),
                "product_type": plist_data.get("Product Type", "Unknown"),
                "product_version": plist_data.get("Product Version", "Unknown"),
                "build_version": plist_data.get("Build Version", "Unknown"),
                "serial_number": plist_data.get("Serial Number", "Unknown"),
                "backup_date": str(plist_data.get("Date", "Unknown")),
                "target_type": plist_data.get("Target Type", "Unknown"),
                "is_encrypted": plist_data.get("IsEncrypted", False),
            }

            artifacts.append({
                "type": "device_info",
                "source": str(plist_path),
                "content": device_info,
            })
        except Exception as e:
            artifacts.append({"type": "error", "content": f"Info.plist error: {e}"})

        return artifacts

    def _parse_plist(self, plist_path: Path, plist_type: str) -> Dict:
        """Parse a generic plist file."""
        try:
            with open(plist_path, "rb") as f:
                data = plistlib.load(f)
            return {
                "type": plist_type,
                "source": str(plist_path),
                "content": {k: str(v) for k, v in data.items()},
            }
        except Exception as e:
            return {"type": "error", "content": f"Plist error: {e}"}

    def _find_file_in_backup(self, backup_dir: Path, domain: str, relative_path: str) -> Optional[Path]:
        """Find a specific file in the backup using the Manifest.db."""
        manifest_db = backup_dir / "Manifest.db"
        if not manifest_db.exists():
            return None

        try:
            conn = sqlite3.connect(str(manifest_db))
            cursor = conn.cursor()
            cursor.execute(
                "SELECT fileID FROM Files WHERE domain=? AND relativePath=?",
                (domain, relative_path),
            )
            row = cursor.fetchone()
            conn.close()

            if row:
                file_id = row[0]
                candidate = backup_dir / file_id
                if candidate.exists():
                    return candidate
        except sqlite3.Error:
            pass

        return None

    def _parse_ios_sms(self, sms_db_path: Path) -> List[Dict]:
        """Parse iOS SMS/iMessage database."""
        artifacts = []
        try:
            conn = sqlite3.connect(str(sms_db_path))
            cursor = conn.cursor()

            cursor.execute("""
                SELECT ROWID, handle_id, text, date, date_read, date_delivered, is_from_me, cache_has_attachments
                FROM message
                ORDER BY date DESC
                LIMIT 1000
            """)

            messages = []
            for row in cursor.fetchall():
                messages.append({
                    "id": row[0],
                    "handle": row[1],
                    "text": row[2],
                    "date": datetime.fromtimestamp(
                        row[3] + 978307200, tz=timezone.utc
                    ).isoformat() if row[3] else None,
                    "is_from_me": bool(row[6]),
                    "has_attachments": bool(row[7]),
                })

            artifacts.append({
                "type": "ios_messages",
                "source": str(sms_db_path),
                "content": messages,
            })
            conn.close()
        except sqlite3.Error as e:
            artifacts.append({"type": "error", "content": f"iOS SMS error: {e}"})

        return artifacts

    def _parse_ios_contacts(self, contacts_db_path: Path) -> List[Dict]:
        """Parse iOS contacts database."""
        artifacts = []
        try:
            conn = sqlite3.connect(str(contacts_db_path))
            cursor = conn.cursor()

            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]

            artifacts.append({
                "type": "ios_contacts_database",
                "source": str(contacts_db_path),
                "content": {"tables": tables},
            })
            conn.close()
        except sqlite3.Error as e:
            artifacts.append({"type": "error", "content": f"iOS contacts error: {e}"})

        return artifacts

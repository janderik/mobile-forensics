"""Mobile Artifact Extractors - Extract forensic artifacts from mobile device data."""

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class ContactExtractor:
    """Extracts contacts from mobile device databases."""

    def extract_from_db(self, db_path: Path) -> List[Dict]:
        contacts = []
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]

            for table in tables:
                try:
                    cursor.execute(f"PRAGMA table_info([{table}])")
                    columns = [col[1] for col in cursor.fetchall()]
                    col_lower = [c.lower() for c in columns]

                    name_cols = [c for c in col_lower if any(n in c for n in ["name", "display", "given", "family"])]
                    phone_cols = [c for c in col_lower if any(n in c for n in ["phone", "number", "mobile"])]
                    email_cols = [c for c in col_lower if any(n in c for n in ["email", "mail"])]

                    if name_cols or phone_cols or email_cols:
                        select_cols = name_cols + phone_cols + email_cols
                        if not select_cols:
                            select_cols = ["*"]
                        cursor.execute(f"SELECT {', '.join(select_cols)} FROM [{table}] LIMIT 500")
                        rows = cursor.fetchall()

                        for row in rows:
                            contact = {"table": table}
                            for i, col in enumerate(select_cols if select_cols != ["*"] else columns):
                                if i < len(row):
                                    contact[col] = str(row[i]) if row[i] else None
                            if any(v for v in contact.values() if v and v != table):
                                contacts.append(contact)
                except sqlite3.Error:
                    continue

            conn.close()
        except sqlite3.Error:
            pass

        return contacts


class MessageExtractor:
    """Extracts messages from mobile device databases."""

    def extract_sms(self, db_path: Path) -> List[Dict]:
        messages = []
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]

            sms_table = None
            for table in tables:
                cursor.execute(f"PRAGMA table_info([{table}])")
                columns = [col[1].lower() for col in cursor.fetchall()]
                if "body" in columns and ("address" in columns or "contact" in columns):
                    sms_table = table
                    break

            if sms_table:
                cursor.execute(f"SELECT * FROM [{sms_table}] ORDER BY rowid DESC LIMIT 1000")
                columns = [desc[0] for desc in cursor.description]
                for row in cursor.fetchall():
                    msg = dict(zip(columns, [str(c) if c else None for c in row]))
                    messages.append(msg)

            conn.close()
        except sqlite3.Error:
            pass

        return messages


class CallLogExtractor:
    """Extracts call logs from mobile device databases."""

    def extract(self, db_path: Path) -> List[Dict]:
        calls = []
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]

            for table in tables:
                cursor.execute(f"PRAGMA table_info([{table}])")
                columns = [col[1].lower() for col in cursor.fetchall()]
                if any(c in columns for c in ["number", "phone", "duration"]):
                    cursor.execute(f"SELECT * FROM [{table}] LIMIT 500")
                    col_names = [desc[0] for desc in cursor.description]
                    for row in cursor.fetchall():
                        calls.append(dict(zip(col_names, [str(c) if c else None for c in row])))

            conn.close()
        except sqlite3.Error:
            pass

        return calls


class PhotoExtractor:
    """Extracts photo metadata from mobile device."""

    def extract_from_directory(self, dirpath: Path) -> List[Dict]:
        photos = []
        image_extensions = {".jpg", ".jpeg", ".png", ".gif", ".heic", ".heif", ".bmp", ".tiff"}

        for ext in image_extensions:
            for photo_path in dirpath.rglob(f"*{ext}"):
                try:
                    stat = photo_path.stat()
                    photos.append({
                        "filename": photo_path.name,
                        "path": str(photo_path),
                        "size": stat.st_size,
                        "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                        "hash": self._hash_file(photo_path),
                    })
                except (OSError, PermissionError):
                    continue

        return photos

    def _hash_file(self, filepath: Path) -> str:
        sha256 = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except (OSError, PermissionError):
            return ""


class BrowsingHistoryExtractor:
    """Extracts browsing history from mobile device."""

    def extract_from_db(self, db_path: Path) -> List[Dict]:
        history = []
        try:
            conn = sqlite3.connect(str(db_path))
            cursor = conn.cursor()

            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = [row[0] for row in cursor.fetchall()]

            for table in tables:
                cursor.execute(f"PRAGMA table_info([{table}])")
                columns = [col[1].lower() for col in cursor.fetchall()]
                if any(c in columns for c in ["url", "title", "visit"]):
                    cursor.execute(f"SELECT * FROM [{table}] LIMIT 500")
                    col_names = [desc[0] for desc in cursor.description]
                    for row in cursor.fetchall():
                        history.append(dict(zip(col_names, [str(c) if c else None for c in row])))

            conn.close()
        except sqlite3.Error:
            pass

        return history

# Mobile Forensics

[![Python 3.9+](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen)]()
[![Code Style](https://img.shields.io/badge/code%20style-black-000000)](https://github.com/psf/black)
[![Platform](https://img.shields.io/badge/platform-Android%20%7C%20iOS-lightgrey)]()

A comprehensive mobile device forensics toolkit for extracting, analyzing, and reporting on evidence from Android and iOS devices.

## Architecture

```
mobile-forensics/
├── src/
│   ├── forensics/       # Core forensic engine
│   ├── parsers/
│   │   ├── android/     # Android data parsers
│   │   └── ios/         # iOS data parsers
│   ├── artifacts/       # Artifact extractors
│   └── cli.py           # Command-line interface
├── tests/
├── README.md
├── requirements.txt
├── Dockerfile
└── setup.py
```

## Features

- **Android Forensics**: Extract data from Android backup files, SQLite databases, APK analysis
- **iOS Forensics**: Parse iTunes backups, Keychain data, plist files
- **Artifact Extraction**: Contacts, messages, call logs, photos, app data
- **Database Parsing**: SQLite database analysis and recovery
- **Timeline Generation**: Build unified timelines from device data
- **Keyword Search**: Search across all extracted artifacts
- **Report Generation**: Generate HTML, JSON, and PDF reports
- **Chain of Custody**: Maintained throughout the forensic process

## Mobile Forensics Concepts

### What is Mobile Forensics?

Mobile forensics is the recovery of digital evidence or data from a mobile device using scientifically validated methods. Mobile devices contain vast amounts of personal and business data including messages, call logs, photos, location data, browsing history, and app-specific data.

### Forensic Acquisition Methods

| Method | Description | Root Required |
|--------|-------------|---------------|
| **Logical** | USB debugging, backup extraction | No |
| **File System** | Full file system access via ADB | Yes |
| **Physical** | Chip-off, JTAG, direct memory | Yes |
| **Cloud** | Cloud backup extraction | No |

### Key Data Locations

#### Android
- `/data/data/<package>/databases/` - App SQLite databases
- `/data/system/users/0/` - System settings, contacts
- `/data/media/0/DCIM/` - Photos and videos
- `/data/misc/wifi/` - WiFi connection history

#### iOS
- `/var/mobile/Library/SMS/` - iMessage and SMS
- `/var/mobile/Library/Contacts/` - Contacts database
- `/var/mobile/Library/Calendar/` - Calendar data
- `Keychain.db` - Secure credential storage

### Supported Artifacts

| Artifact Type | Android | iOS |
|---------------|---------|-----|
| SMS/Messages | ✓ | ✓ |
| Call Logs | ✓ | ✓ |
| Contacts | ✓ | ✓ |
| Photos | ✓ | ✓ |
| Browsing History | ✓ | ✓ |
| WiFi History | ✓ | ✓ |
| App Data | ✓ | ✓ |
| Location Data | ✓ | ✓ |
| Calendar | ✓ | ✓ |
| Notes | ✓ | ✓ |

## Installation

```bash
git clone https://github.com/janderik/mobile-forensics.git
cd mobile-forensics
pip install -r requirements.txt
pip install -e .
```

## Usage

### Command Line

```bash
# Analyze an Android backup
mobile-forensics analyze --type android --input backup.ab --output ./results

# Analyze an iOS backup
mobile-forensics analyze --type ios --input ~/Library/Application\ Support/MobileSync/Backup/ --output ./results

# Search for keywords
mobile-forensics search --input ./results --query "keyword"

# Generate report
mobile-forensics report --input ./results --format html --output report.html
```

### Python API

```python
from src.forensics.engine import MobileForensicEngine

engine = MobileForensicEngine()
results = engine.analyze_backup("path/to/backup", device_type="android")
results.generate_report("report.html")
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Open a Pull Request

## License

MIT License - see [LICENSE](LICENSE) for details.

## Disclaimer

This tool is for authorized forensic investigators only. Always ensure proper legal authorization before performing mobile device forensics.

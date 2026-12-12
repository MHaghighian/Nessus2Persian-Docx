# Nessus2Persian-Docx Web Interface

> 🌐 **Language:** **English** | [فارسی (Persian)](WEB_README.fa.md)

A bilingual (`EN | فارسی`) Flask web interface for generating Persian Word (`.docx`) and Excel (`.xlsx`) reports from `.nessus` scan files.

## Features

- **Bilingual UI (`EN | فارسی`)**: Switch cleanly between full English (LTR) and full Persian (RTL) interface views.
- **Flexible Input**: Drag & drop `.nessus`, `.html`, or `.zip` archives, or specify a local folder path.
- **Report Options**:
  - Word Vulnerability Report (`.docx`)
  - Word IP-based Report (`.docx`)
  - Excel Vulnerability Report (`.xlsx`)
  - Excel IP-based Report (`.xlsx`)
  - Toggleable Auto-Translation for unseen plugins (`translations_cache.json`)
- **Non-blocking Processing & Downloads**: Live progress bar, individual report downloads, full ZIP bundle (reports + original files + summary), and one-click session cleanup.

## Quick Start

```bash
pip install -r requirements.txt
python web_app.py
```

Open your browser and navigate to: `http://localhost:8085`

## Output Bundle Structure

```text
nessus_reports_[ID].zip
├── original_files/
│   └── scan1.nessus
├── reports/
│   ├── scan1_vuln_based_report.docx
│   ├── scan1_ip_based_report.docx
│   ├── scan1_vuln_based_report.xlsx
│   └── scan1_ip_based_report.xlsx
└── processing_summary.txt
```

# Nessus2Persian-Docx

> 🌐 **Language:** **English** | [فارسی (Persian)](README.fa.md)

A Python utility and web application that parses `.nessus` scan files, translates vulnerabilities to Persian using a built-in knowledge base plus fast parallel auto-translation with local caching, and generates RTL-formatted Word (`.docx`) and Excel (`.xlsx`) security reports.

---

## Features

- **Comprehensive Nessus Parsing**: Extracts `pluginName`, `severity`, `CVE`, `description`, `solution`, `see_also`, and `plugin_output` from `.nessus` XML files.
- **Built-in Persian Database + Parallel Auto-Translation**:
  - Includes **794** pre-translated Persian vulnerability entries (`vuln_list.py`).
  - Automatically translates unseen plugins in parallel via **Gemini API** (when `GEMINI_API_KEY` is set) or Google Translate fallback, caching results locally in `translations_cache.json`.
- **Smart Service-Based Deduplication**: Groups vulnerabilities per IP and service/OS using word-boundary matching, keeping the highest severity finding per service while preserving exact target lists.
- **Multiple Report Formats & Modes**:
  - **Word Reports (`.docx`)**: RTL Persian layout, `B Nazanin` / `Tahoma` complex-script font formatting, severity color coding, placeholder replacement (`placeholders.cfg`), and auto-updated embedded Excel severity charts.
  - **Excel Reports (`.xlsx`)**: Translated vulnerability-based and IP-based spreadsheets (`openpyxl`, no `pandas` required).
  - `--vuln`: Vulnerability-based tables (default).
  - `--ip`: IP-based tables listing all findings per host.
  - `--advancedip --html-file`: Integrates computer names from an IP Scanner HTML export.
- **Bilingual Web Interface (`EN | فارسی`)**: Drag-and-drop upload (`.nessus`, `.html`, `.zip`), folder batch mode, individual or ZIP downloads, and session cleanup.

---

## Installation

```bash
git clone https://github.com/MHaghighian/Nessus2Persian-Docx.git
cd Nessus2Persian-Docx
pip install -r requirements.txt
```

Optional environment variable for AI-powered cybersecurity translation:
```bash
# Optional: use Gemini API for unseen plugins
set GEMINI_API_KEY=your_api_key_here
```

---

## Usage

### 1. Web Interface
```bash
python web_app.py
```
Open `http://localhost:8085` in your browser. See [WEB_README.md](WEB_README.md) for full details.

### 2. CLI — Word Reports (`.docx`)
```bash
# Process all .nessus files in the default 'report list' directory
python batch_merge_reports.py

# Vulnerability-based Word report for a specific folder
python batch_merge_reports.py -d "path/to/scans" --vuln

# IP-based Word report with computer names from HTML
python batch_merge_reports.py -d "path/to/scans" --ip --advancedip --html-file "path/to/hosts.html"

# Use a custom Word template
python batch_merge_reports.py -d "path/to/scans" -t "MyTemplate.docx"

# Offline mode (built-in DB + cache only, no online translation)
python batch_merge_reports.py -d "path/to/scans" --no-translate

# Disable smart deduplication
python batch_merge_reports.py -d "path/to/scans" --no-dedup
```

### 3. CLI — Single File Mode
```bash
python main.py -i scan.nessus -o output.docx -t Template.docx
```

### 4. CLI — Excel Reports (`.xlsx`)
```bash
python simple_excel_exporter.py -d "path/to/scans"
python simple_excel_exporter.py -d "path/to/scans" -o "custom_output_folder"
```

---

## Project Structure

- `web_app.py` — Flask web interface (EN/FA UI, background processing, ZIP & single-file downloads)
- `batch_merge_reports.py` — Batch `.nessus` processor for `.docx` reports
- `main.py` — Single-file `.nessus` to `.docx` CLI entrypoint
- `translator.py` — Parallel auto-translator (Gemini / Google Translate) with `translations_cache.json`
- `vuln_list.py` — Built-in 794-plugin Persian vulnerability knowledge base (`vulnlistRTL.py` re-exports it)
- `nessus_parser.py` — XML parser for `.nessus` files
- `smart_deduplicator.py` — Word-boundary service/OS deduplication engine
- `doc_Creator.py` — RTL Word report builder (`python-docx`)
- `charteditor.py` — Embedded Excel chart updater inside `.docx` files
- `html_parser.py` — Computer name extractor from HTML scan exports
- `simple_excel_exporter.py` — Translated Excel report generator
- `Template.docx` & `placeholders.cfg` — Word report template and placeholder values

---

## Notes

- All generated Word reports use proper XML RTL (`w:bidi`, `w:bidiVisual`) and complex-script fonts (`w:cs`).
- `Plugin Output` sections remain left-aligned in English (`Consolas`) for readability.
- Report titles and table labels use Persian severity levels: Critical (`بحرانی`), High (`بالا` / `زیاد`), Medium (`معمولی` / `متوسط`), Low (`کم`).

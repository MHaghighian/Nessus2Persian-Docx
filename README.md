


# Nessus2Persian-Docx

A Python-based utility that parses `.nessus` scan files and generates professionally formatted, Persian-language Word reports (`.docx`) with enhanced features including vulnerability deduplication, plugin output extraction, and multiple report modes.

## 🧰 Features

- **Comprehensive Nessus Parsing**: Extracts all vulnerability data including `pluginName`, `severity`, `CVE`, `description`, `solution`, `see_also`, and **plugin output**
- **Plugin Output Integration**: Directly extracts and displays plugin output from `.nessus` files without translation
- **Vulnerability Deduplication**: Prevents redundant reporting by keeping only the highest severity vulnerability per IP/OS combination
- **Multiple Report Modes**:
  - `--vuln`: Vulnerability-based reports (default) - each vulnerability gets its own table
  - `--ip`: IP-based reports - each IP gets a single table with all its vulnerabilities
- **Batch Processing**: Processes all `.nessus` files in a directory and subdirectories
- **Enhanced Visual Formatting**:
  - Header rows with light gray background
  - Plugin ID cells with dark gray background and center alignment
  - Severity-based color coding (Critical: dark red, High: bright red, Medium: orange, Low: yellow, Info: blue)
  - CVE center alignment
  - Plugin output with reduced spacing for smaller file sizes
- **Computer Name Integration**: Extracts computer names from HTML files for IP-based reports
- **RTL Support**: Full right-to-left text support for Persian content
- **Statistical Charts**: Auto-updated charts based on affected IP counts per severity level

## 🚀 Usage

### Basic Usage
```bash
# Process all .nessus files in the current directory
python batch_merge_reports.py

# Process specific directory
python batch_merge_reports.py -d "path/to/nessus/files"

# Use custom template
python batch_merge_reports.py -t "MyTemplate.docx"
```

### Report Modes
```bash
# Vulnerability-based report (default)
python batch_merge_reports.py --vuln

# IP-based report
python batch_merge_reports.py --ip

# IP-based report with computer names from HTML file
python batch_merge_reports.py --ip --advancedip --html-file "path/to/computer_names.html"
```

### Examples
```bash
# Process 'naft' folder with IP-based reporting
python batch_merge_reports.py -d "naft" --ip

# Process current directory with vulnerability-based reporting
python batch_merge_reports.py -d "." --vuln

# Advanced IP reporting with computer names
python batch_merge_reports.py -d "scan_results" --ip --advancedip --html-file "C:/path/to/computer_list.html"
```

## 📊 Report Modes

### Vulnerability-Based Reports (`--vuln`)
- Each vulnerability gets its own dedicated table
- Shows all affected IPs for each vulnerability
- Ideal for detailed vulnerability analysis

### IP-Based Reports (`--ip`)
- Each IP address gets a single table
- Lists all vulnerabilities found on that IP
- Vulnerabilities sorted by severity (Critical → High → Medium → Low → Info)
- Optional computer name integration: "آدرس شبکه : x.x.x.x - نام کامپیوتر"

## 🎨 Visual Formatting

The generated reports include professional formatting:

- **Header Row**: Light gray background (`#F5F5F5`)
- **Plugin ID**: Dark gray background (`#D3D3D3`), center-aligned
- **Severity Colors**:
  - Critical: Dark red background (`#8B0000`)
  - High: Bright red background (`#DC143C`)
  - Medium: Orange background (`#FF8C00`)
  - Low: Yellow background (`#FFD700`)
  - Info: Blue background (`#007ACC`)
- **Plugin Output**: Left-aligned with reduced spacing for compact display

## 📁 Files Overview

### Core Files
- `batch_merge_reports.py`: Main script for batch processing and report generation
- `doc_Creator.py`: Word document creation and formatting
- `nessus_parser.py`: Nessus XML file parsing
- `simple_deduplicator.py`: Vulnerability deduplication logic
- `html_parser.py`: HTML file parsing for computer names
- `charteditor.py`: Excel chart editing within Word documents

### Data Files
- `vulnlistRTL.py`: Persian vulnerability knowledge base
- `Template.docx`: Word template with placeholders and embedded charts
- `placeholders.cfg`: Configuration for template placeholders
- `RTLConverter.py`: RTL text formatting utilities

## 🔧 Advanced Features

### Deduplication Logic
The tool intelligently deduplicates vulnerabilities by:
- Grouping by IP address
- Keeping only the highest severity vulnerability per IP
- Preserving different services (if applicable)

### Plugin Output Handling
- Extracts raw plugin output directly from `.nessus` files
- Displays in English without translation
- Handles missing plugin output gracefully with informative messages
- Optimized formatting for reduced file size

### Computer Name Integration
When using `--advancedip` mode:
- Reads computer names from specified HTML file
- Formats IP titles as "آدرس شبکه : x.x.x.x - نام کامپیوتر"
- Uses Unicode control characters for proper RTL/LTR text ordering

## 📈 Statistical Charts

The embedded Excel charts automatically update to show:
- Number of affected IPs per severity level (not just unique vulnerability types)
- Accurate representation of actual impact across the network
- Professional visual presentation of security posture

## 🛠️ Requirements

- Python 3.6+
- python-docx library
- openpyxl library (for chart editing)
- No external dependencies for HTML parsing (uses built-in `re` module)

## 📝 Notes

- All Persian text is properly formatted with RTL support
- Plugin output is preserved in its original English format
- Generated files include version numbers to prevent conflicts
- The tool handles mixed RTL/LTR text correctly using Unicode control characters





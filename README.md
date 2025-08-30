


# Nessus2Persian-Docx

A Python-based utility that parses `.nessus` scan files and generates professionally formatted, Persian-language Word reports (`.docx`) and Excel reports (`.xlsx`) with enhanced features including **smart vulnerability deduplication**, plugin output extraction, and multiple report modes.

## 🧰 Features

- **Comprehensive Nessus Parsing**: Extracts all vulnerability data including `pluginName`, `severity`, `CVE`, `description`, `solution`, `see_also`, and **plugin output**
- **Smart Vulnerability Deduplication**: Intelligently groups vulnerabilities by IP and service/OS type, keeping only the highest severity vulnerability per group
- **Multiple Report Formats**:
  - **Word Reports** (`.docx`): Professional Persian-language reports with embedded charts
  - **Excel Reports** (`.xlsx`): Clean, organized spreadsheets with color-coded severity levels
- **Multiple Report Modes**:
  - `--vuln`: Vulnerability-based reports - each vulnerability gets its own table
  - `--ip`: IP-based reports - each IP gets a single table with all its vulnerabilities
  - `--advancedip`: IP-based reports with computer names from HTML files
- **Batch Processing**: Processes all `.nessus` files in a directory and subdirectories
- **Enhanced Visual Formatting**:
  - Header rows with professional styling
  - Severity-based color coding (Critical: dark red, High: crimson, Medium: orange, Low: gold, Info: blue)
  - Plugin output with optimized spacing
- **Computer Name Integration**: Extracts computer names from HTML files for IP-based reports
- **RTL Support**: Full right-to-left text support for Persian content
- **Statistical Charts**: Auto-updated charts based on affected IP counts per severity level
- **Memory Efficient**: Optimized for handling large Nessus files without memory errors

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
# Vulnerability-based Word report (default)
python batch_merge_reports.py --vuln

# IP-based Word report
python batch_merge_reports.py --ip

# IP-based Word report with computer names from HTML file
python batch_merge_reports.py --ip --advancedip --html-file "path/to/computer_names.html"
```

### Excel Export
```bash
# Generate simple Excel reports (memory efficient)
python simple_excel_exporter.py -d "path/to/nessus/files"

# Generate Excel reports with custom output directory
python simple_excel_exporter.py -d "path/to/nessus/files" -o "custom_output_folder"
```

### Examples
```bash
# Process 'mega' folder with IP-based Word reporting
python batch_merge_reports.py -d "C:\Users\Pentest\Downloads\mega" --ip --advancedip --html-file "D:\desktop\mega\megamotor.html"

# Process current directory with vulnerability-based Word reporting
python batch_merge_reports.py -d "." --vuln

# Generate Excel reports for all Nessus files
python simple_excel_exporter.py -d "C:\Users\Pentest\Downloads\mega"
```

## 📊 Report Modes

### Vulnerability-Based Reports (`--vuln`)
- Each vulnerability gets its own dedicated table
- Shows all affected IPs for each vulnerability
- Ideal for detailed vulnerability analysis
- Smart deduplication reduces redundancy while preserving distinct services

### IP-Based Reports (`--ip`)
- Each IP address gets a single table
- Lists all vulnerabilities found on that IP
- Vulnerabilities sorted by severity (Critical → High → Medium → Low → Info)
- Optional computer name integration: "آدرس شبکه : x.x.x.x - نام کامپیوتر"

### Excel Reports
- **Vulnerability-based Excel**: All vulnerabilities in a single spreadsheet
- **IP-based Excel**: Vulnerabilities grouped by IP address
- **Smart Deduplication**: Reduces redundant entries while maintaining service diversity
- **Color-coded Severity**: Visual severity indicators for quick analysis
- **Memory Optimized**: Handles large files without memory errors

## 🎨 Visual Formatting

### Word Reports
- **Header Row**: Professional styling with light gray background
- **Plugin ID**: Dark gray background, center-aligned
- **Severity Colors**:
  - Critical: Dark red background (`#8B0000`)
  - High: Bright red background (`#DC143C`)
  - Medium: Orange background (`#FF8C00`)
  - Low: Yellow background (`#FFD700`)
  - Info: Blue background (`#007ACC`)
- **Plugin Output**: Left-aligned with optimized spacing

### Excel Reports
- **Professional Headers**: Bold white text on blue background
- **Severity Color Coding**: Same color scheme as Word reports
- **Optimized Column Widths**: Auto-sized for readability
- **Clean Formatting**: Wrapped text and proper alignment

## 🔍 Smart Deduplication

### How It Works
The smart deduplication algorithm:

1. **Service/OS Detection**: Analyzes plugin names and descriptions to identify services/OS types
2. **IP Grouping**: Groups vulnerabilities by IP address
3. **Service Grouping**: Within each IP, groups vulnerabilities by detected service/OS
4. **Severity Selection**: Keeps only the highest severity vulnerability per service group
5. **Service Preservation**: Maintains distinct services (e.g., Ubuntu and MySQL on same IP)

### Example Results
```
📊 Processing IP 172.20.180.82:
  ✅ active_directory: 2 vulnerabilities -> 1 (Severity: 4)
  ✅ snmp: 18 vulnerabilities -> 1 (Severity: 3)
  ✅ ssh: 5 vulnerabilities -> 1 (Severity: 0)
  ✅ windows: 1 vulnerability (kept)
  ✅ mysql: 3 vulnerabilities -> 1 (Severity: 2)
```

### Benefits
- **Reduces Redundancy**: Eliminates duplicate vulnerabilities for same service/OS
- **Preserves Diversity**: Keeps distinct services separate
- **Maintains Severity**: Always keeps highest severity vulnerability
- **Improves Readability**: Cleaner, more focused reports

## 📁 Files Overview

### Core Files
- `batch_merge_reports.py`: Main script for Word report generation
- `simple_excel_exporter.py`: Excel report generation (memory efficient)
- `smart_deduplicator.py`: Advanced deduplication logic
- `doc_Creator.py`: Word document creation and formatting
- `nessus_parser.py`: Nessus XML file parsing
- `html_parser.py`: HTML file parsing for computer names
- `charteditor.py`: Excel chart editing within Word documents

### Data Files
- `vulnlistRTL.py`: Persian vulnerability knowledge base
- `Template.docx`: Word template with placeholders and embedded charts
- `placeholders.cfg`: Configuration for template placeholders
- `RTLConverter.py`: RTL text formatting utilities

### Legacy Files
- `simple_deduplicator.py`: Original deduplication logic (replaced by smart_deduplicator.py)

## 🔧 Advanced Features

### Smart Deduplication Logic
The tool intelligently deduplicates vulnerabilities by:
- **Service Detection**: Identifies services/OS from plugin names and descriptions
- **IP Grouping**: Groups by IP address
- **Service Grouping**: Groups by detected service within each IP
- **Severity Selection**: Keeps highest severity per service group
- **Service Preservation**: Maintains distinct services

### Plugin Output Handling
- Extracts raw plugin output directly from `.nessus` files
- Displays in English without translation
- Handles missing plugin output gracefully
- Optimized formatting for reduced file size

### Computer Name Integration
When using `--advancedip` mode:
- Reads computer names from specified HTML file
- Formats IP titles as "آدرس شبکه : x.x.x.x - نام کامپیوتر"
- Uses Unicode control characters for proper RTL/LTR text ordering

### Memory Optimization
- **Excel Reports**: Truncates long text fields to prevent memory errors
- **Large File Support**: Handles Nessus files with thousands of vulnerabilities
- **Efficient Processing**: Optimized algorithms for speed and memory usage

## 📈 Statistical Charts

The embedded Excel charts automatically update to show:
- Number of affected IPs per severity level
- Accurate representation of actual impact across the network
- Professional visual presentation of security posture

## 🛠️ Requirements

- Python 3.6+
- python-docx library
- openpyxl library (for Excel operations)
- pandas library (for Excel data processing)
- No external dependencies for HTML parsing (uses built-in `re` module)

## 📝 Notes

- All Persian text is properly formatted with RTL support
- Plugin output is preserved in its original English format
- Generated files include version numbers to prevent conflicts
- The tool handles mixed RTL/LTR text correctly using Unicode control characters
- Smart deduplication significantly reduces report size while maintaining accuracy
- Excel reports are optimized for large datasets without memory issues

## 🎯 Performance Statistics

### Typical Deduplication Results
- **Large Files**: 40,000+ vulnerabilities → 100-200 vulnerabilities (99%+ reduction)
- **Medium Files**: 1,000+ vulnerabilities → 50-100 vulnerabilities (90%+ reduction)
- **Small Files**: 100+ vulnerabilities → 20-50 vulnerabilities (50-80% reduction)

### Memory Usage
- **Word Reports**: Efficient memory usage, suitable for large files
- **Excel Reports**: Optimized for large datasets, prevents memory errors
- **Batch Processing**: Processes multiple files without memory accumulation

## 🔄 Recent Updates

- **Smart Deduplication**: Replaced simple deduplication with intelligent service-based grouping
- **Excel Export**: Added comprehensive Excel report generation
- **Memory Optimization**: Improved handling of large Nessus files
- **Enhanced Formatting**: Professional styling for both Word and Excel reports
- **Error Handling**: Better error messages and graceful failure handling





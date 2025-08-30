# Nessus2Persian-Docx Web Interface

A modern web application for generating professional Nessus scan reports with smart deduplication and multiple output formats.

## 🌟 Features

### 📁 Multiple Upload Options
- **File Upload**: Drag & drop or browse for individual files
- **ZIP Archives**: Upload compressed folders containing multiple files
- **Folder Path**: Specify local folder path for batch processing
- **HTML Integration**: Include IP Scanner HTML files for computer names

### 📊 Report Types
- **Word Vulnerability Reports**: Each vulnerability gets its own table
- **Word IP-based Reports**: Each IP gets a single table with all vulnerabilities
- **Excel Vulnerability Reports**: All vulnerabilities in a single spreadsheet
- **Excel IP-based Reports**: Vulnerabilities grouped by IP address

### 🧠 Smart Processing
- **Intelligent Deduplication**: Groups vulnerabilities by IP and service/OS type
- **Memory Optimized**: Handles large files without memory errors
- **Background Processing**: Non-blocking file processing with real-time status
- **Error Handling**: Graceful error handling with detailed error messages

### 📦 Output Management
- **ZIP Download**: All reports packaged in a single ZIP file
- **Processing Summary**: Detailed summary of processing results
- **Original Files**: Original Nessus files included in download
- **File Cleanup**: Automatic cleanup of temporary files

## 🚀 Quick Start

### 1. Installation

```bash
# Clone the repository
git clone https://github.com/l4tr0d3ctism/Nessus2Persian-Docx.git
cd Nessus2Persian-Docx

# Install dependencies
pip install -r requirements.txt
```

### 2. Run the Web Application

```bash
# Start the web server
python web_app.py
```

### 3. Access the Interface

Open your browser and navigate to: `http://localhost:5000`

## 📋 Usage Guide

### Step 1: Upload Files
1. **Drag & Drop**: Drag files directly onto the upload area
2. **Browse Files**: Click the upload area to select files
3. **Folder Path**: Enter the full path to a folder containing .nessus files
4. **ZIP Upload**: Upload a ZIP file containing multiple .nessus files

### Step 2: Select Report Options
- ✅ **Word Vulnerability Report**: Professional Word document with vulnerability tables
- ✅ **Word IP-based Report**: Word document organized by IP addresses
- ✅ **Excel Vulnerability Report**: Spreadsheet with all vulnerabilities
- ✅ **Excel IP-based Report**: Excel file grouped by IP addresses

### Step 3: Start Processing
- Click "Start Processing" to begin
- Monitor progress in real-time
- Wait for completion notification

### Step 4: Download Results
- Download the ZIP file containing all reports
- Extract and review your generated reports
- Clean up processing files if needed

## 🎨 User Interface

### Modern Design
- **Responsive Layout**: Works on desktop, tablet, and mobile
- **Drag & Drop**: Intuitive file upload interface
- **Real-time Progress**: Live progress updates during processing
- **Status Monitoring**: Detailed status information and error reporting

### Visual Features
- **Color-coded Reports**: Different colors for different report types
- **Progress Indicators**: Visual progress bars and status messages
- **File Previews**: See uploaded files before processing
- **Error Display**: Clear error messages with suggestions

## 🔧 Technical Details

### Supported File Formats
- **.nessus**: Nessus scan files (primary input)
- **.html**: IP Scanner HTML files (for computer names)
- **.zip**: Archive files containing multiple .nessus files

### Processing Features
- **Smart Deduplication**: Reduces redundant vulnerabilities by 90%+
- **Memory Management**: Optimized for large files (up to 500MB)
- **Background Processing**: Non-blocking web interface
- **Error Recovery**: Continues processing even if individual files fail

### Output Structure
```
nessus_reports_[ID].zip
├── original_files/
│   ├── scan1.nessus
│   ├── scan2.nessus
│   └── computer_names.html
├── reports/
│   ├── scan1_vuln_based_report.docx
│   ├── scan1_ip_based_report.docx
│   ├── scan1_vuln_based_report.xlsx
│   ├── scan1_ip_based_report.xlsx
│   └── ...
└── processing_summary.txt
```

## 🛠️ Configuration

### File Size Limits
- **Maximum File Size**: 500MB per file
- **Total Upload Size**: No limit (handled by available memory)
- **Processing Time**: 1-10 minutes depending on file size

### Directory Structure
```
Nessus2Persian-Docx/
├── web_app.py              # Main web application
├── templates/              # HTML templates
│   ├── base.html          # Base template
│   ├── index.html         # Upload page
│   └── status.html        # Status page
├── uploads/               # Temporary upload storage
├── processing/            # Temporary processing files
├── outputs/               # Generated reports
└── requirements.txt       # Python dependencies
```

## 🔒 Security Features

### File Validation
- **Extension Checking**: Only allows .nessus, .html, .zip files
- **Filename Sanitization**: Prevents path traversal attacks
- **Size Limits**: Prevents memory exhaustion attacks

### Session Management
- **Unique Processing IDs**: Each processing session gets a unique identifier
- **File Isolation**: Processing files are isolated by session
- **Automatic Cleanup**: Temporary files are cleaned up after download

## 🐛 Troubleshooting

### Common Issues

**File Upload Fails**
- Check file size (max 500MB)
- Ensure file extension is supported (.nessus, .html, .zip)
- Verify file is not corrupted

**Processing Takes Too Long**
- Large files may take 5-10 minutes
- Check server resources (CPU, memory)
- Monitor progress bar for updates

**Download Fails**
- Ensure processing is complete
- Check browser download settings
- Try refreshing the page

### Error Messages

**"No valid files found"**
- Upload .nessus files or specify valid folder path
- Check file extensions are correct

**"Processing failed"**
- Check server logs for detailed error
- Verify file integrity
- Try with smaller files first

## 📈 Performance

### Processing Times
- **Small Files** (< 10MB): 1-2 minutes
- **Medium Files** (10-100MB): 3-5 minutes
- **Large Files** (> 100MB): 5-10 minutes

### Memory Usage
- **Optimized Processing**: Minimal memory footprint
- **Large File Support**: Handles files up to 500MB
- **Background Processing**: Non-blocking web interface

## 🔄 Updates and Maintenance

### Regular Maintenance
- **File Cleanup**: Automatic cleanup of old processing files
- **Log Rotation**: Server logs are rotated automatically
- **Memory Management**: Efficient memory usage and cleanup

### Future Enhancements
- **Batch Processing**: Process multiple folders simultaneously
- **Report Templates**: Customizable report templates
- **API Integration**: REST API for programmatic access
- **Cloud Storage**: Integration with cloud storage providers

## 📞 Support

For issues and questions:
1. Check the troubleshooting section
2. Review server logs for error details
3. Create an issue on GitHub with detailed information

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

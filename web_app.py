#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import zipfile
import tempfile
import shutil
from datetime import datetime
from pathlib import Path
from flask import Flask, render_template, request, jsonify, send_file, flash, redirect, url_for
from werkzeug.utils import secure_filename
import threading
import queue
import uuid

# Import our existing modules
from batch_merge_reports import process_nessus_file
from simple_excel_exporter import create_simple_vulnerability_excel, create_simple_ip_based_excel
from smart_deduplicator import smart_deduplicate_vulnerabilities
from nessus_parser import NESSUS

app = Flask(__name__)
app.secret_key = 'nessus2persian-docx-secret-key-2024'

# Configuration
UPLOAD_FOLDER = 'uploads'
PROCESSING_FOLDER = 'processing'
OUTPUT_FOLDER = 'outputs'
ALLOWED_EXTENSIONS = {'nessus', 'html', 'zip'}
MAX_CONTENT_LENGTH = 500 * 1024 * 1024  # 500MB max file size

# Create directories
for folder in [UPLOAD_FOLDER, PROCESSING_FOLDER, OUTPUT_FOLDER]:
    Path(folder).mkdir(exist_ok=True)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['PROCESSING_FOLDER'] = PROCESSING_FOLDER
app.config['OUTPUT_FOLDER'] = OUTPUT_FOLDER

# Global processing queue
processing_queue = queue.Queue()
processing_results = {}

def allowed_file(filename, extensions=None):
    if extensions is None:
        extensions = ALLOWED_EXTENSIONS
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in extensions

def process_nessus_files_web(processing_id, files_info, options):
    """Process Nessus files for web interface"""
    try:
        results = {
            'status': 'processing',
            'progress': 0,
            'files_processed': 0,
            'total_files': len(files_info),
            'output_files': [],
            'errors': []
        }
        
        processing_results[processing_id] = results
        
        # Create output directory for this processing session
        output_dir = Path(app.config['OUTPUT_FOLDER']) / processing_id
        output_dir.mkdir(exist_ok=True)
        
        # Process each file
        for i, file_info in enumerate(files_info):
            try:
                file_path = file_info['path']
                file_name = file_info['name']
                
                # Update progress
                results['progress'] = int((i / len(files_info)) * 100)
                results['files_processed'] = i
                processing_results[processing_id] = results
                
                # Generate reports based on options
                if options.get('word_vuln', False):
                    word_vuln_path = output_dir / f"{Path(file_name).stem}_vuln_based_report.docx"
                    try:
                        # Process Word vulnerability report
                        success = process_nessus_file(
                            str(file_path), 
                            str(word_vuln_path),
                            report_mode='vuln',
                            html_file=options.get('html_file')
                        )
                        if success:
                            results['output_files'].append({
                                'type': 'word_vuln',
                                'path': str(word_vuln_path),
                                'name': word_vuln_path.name,
                                'source': file_name
                            })
                    except Exception as e:
                        results['errors'].append(f"Word vuln report error for {file_name}: {str(e)}")
                
                if options.get('word_ip', False):
                    word_ip_path = output_dir / f"{Path(file_name).stem}_ip_based_report.docx"
                    try:
                        # Process Word IP-based report
                        success = process_nessus_file(
                            str(file_path), 
                            str(word_ip_path),
                            report_mode='ip',
                            html_file=options.get('html_file')
                        )
                        if success:
                            results['output_files'].append({
                                'type': 'word_ip',
                                'path': str(word_ip_path),
                                'name': word_ip_path.name,
                                'source': file_name
                            })
                    except Exception as e:
                        results['errors'].append(f"Word IP report error for {file_name}: {str(e)}")
                
                if options.get('excel_vuln', False):
                    excel_vuln_path = output_dir / f"{Path(file_name).stem}_vuln_based_report.xlsx"
                    try:
                        success = create_simple_vulnerability_excel(str(file_path), str(excel_vuln_path))
                        if success:
                            results['output_files'].append({
                                'type': 'excel_vuln',
                                'path': str(excel_vuln_path),
                                'name': excel_vuln_path.name,
                                'source': file_name
                            })
                    except Exception as e:
                        results['errors'].append(f"Excel vuln report error for {file_name}: {str(e)}")
                
                if options.get('excel_ip', False):
                    excel_ip_path = output_dir / f"{Path(file_name).stem}_ip_based_report.xlsx"
                    try:
                        success = create_simple_ip_based_excel(str(file_path), str(excel_ip_path))
                        if success:
                            results['output_files'].append({
                                'type': 'excel_ip',
                                'path': str(excel_ip_path),
                                'name': excel_ip_path.name,
                                'source': file_name
                            })
                    except Exception as e:
                        results['errors'].append(f"Excel IP report error for {file_name}: {str(e)}")
                
            except Exception as e:
                results['errors'].append(f"Error processing {file_name}: {str(e)}")
        
        # Create ZIP file with all outputs
        zip_path = output_dir / f"nessus_reports_{processing_id}.zip"
        try:
            with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
                # Add original Nessus files
                for file_info in files_info:
                    zipf.write(file_info['path'], f"original_files/{file_info['name']}")
                
                # Add generated reports
                for output_file in results['output_files']:
                    zipf.write(output_file['path'], f"reports/{output_file['name']}")
                
                # Add processing summary
                summary_content = f"""
Nessus2Persian-Docx Processing Summary
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Processing ID: {processing_id}

Files Processed: {len(files_info)}
Reports Generated: {len(results['output_files'])}

Options Selected:
- Word Vulnerability Reports: {options.get('word_vuln', False)}
- Word IP-based Reports: {options.get('word_ip', False)}
- Excel Vulnerability Reports: {options.get('excel_vuln', False)}
- Excel IP-based Reports: {options.get('excel_ip', False)}
- HTML File Used: {options.get('html_file', 'None')}

Generated Reports:
"""
                for output_file in results['output_files']:
                    summary_content += f"- {output_file['name']} ({output_file['type']})\n"
                
                if results['errors']:
                    summary_content += "\nErrors:\n"
                    for error in results['errors']:
                        summary_content += f"- {error}\n"
                
                zipf.writestr("processing_summary.txt", summary_content)
            
            results['zip_file'] = {
                'path': str(zip_path),
                'name': zip_path.name
            }
            
        except Exception as e:
            results['errors'].append(f"Error creating ZIP file: {str(e)}")
        
        # Update final status
        results['status'] = 'completed'
        results['progress'] = 100
        results['files_processed'] = len(files_info)
        processing_results[processing_id] = results
        
    except Exception as e:
        results = {
            'status': 'error',
            'error': str(e),
            'progress': 0
        }
        processing_results[processing_id] = results

def process_uploaded_files(files, html_file=None):
    """Process uploaded files and return file information"""
    files_info = []
    
    for file in files:
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            file_path = Path(app.config['UPLOAD_FOLDER']) / filename
            
            # Save file
            file.save(str(file_path))
            
            # Handle different file types
            if filename.endswith('.nessus'):
                files_info.append({
                    'path': str(file_path),
                    'name': filename,
                    'type': 'nessus'
                })
            elif filename.endswith('.html'):
                # HTML file will be used for computer names
                if html_file is None:
                    html_file = str(file_path)
            elif filename.endswith('.zip'):
                # Extract ZIP file
                try:
                    extract_dir = Path(app.config['PROCESSING_FOLDER']) / Path(filename).stem
                    extract_dir.mkdir(exist_ok=True)
                    
                    with zipfile.ZipFile(file_path, 'r') as zip_ref:
                        zip_ref.extractall(str(extract_dir))
                    
                    # Find all .nessus files in extracted directory
                    for nessus_file in extract_dir.rglob("*.nessus"):
                        files_info.append({
                            'path': str(nessus_file),
                            'name': nessus_file.name,
                            'type': 'nessus'
                        })
                    
                    # Find HTML files
                    for html_file_path in extract_dir.rglob("*.html"):
                        if html_file is None:
                            html_file = str(html_file_path)
                    
                except Exception as e:
                    flash(f"Error extracting ZIP file {filename}: {str(e)}", 'error')
    
    return files_info, html_file

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/upload', methods=['POST'])
def upload_files():
    try:
        # Get form data
        word_vuln = request.form.get('word_vuln') == 'on'
        word_ip = request.form.get('word_ip') == 'on'
        excel_vuln = request.form.get('excel_vuln') == 'on'
        excel_ip = request.form.get('excel_ip') == 'on'
        folder_path = request.form.get('folder_path', '').strip()
        
        # Check if at least one report type is selected
        if not any([word_vuln, word_ip, excel_vuln, excel_ip]):
            flash('Please select at least one report type!', 'error')
            return redirect(url_for('index'))
        
        files_info = []
        html_file = None
        
        # Handle folder path input
        if folder_path:
            folder_path = Path(folder_path)
            if folder_path.exists() and folder_path.is_dir():
                # Find all .nessus files in the folder
                for nessus_file in folder_path.rglob("*.nessus"):
                    files_info.append({
                        'path': str(nessus_file),
                        'name': nessus_file.name,
                        'type': 'nessus'
                    })
                
                # Find HTML files
                for html_file_path in folder_path.rglob("*.html"):
                    if html_file is None:
                        html_file = str(html_file_path)
                
                if not files_info:
                    flash(f'No .nessus files found in the specified folder: {folder_path}', 'error')
                    return redirect(url_for('index'))
            else:
                flash(f'Invalid folder path: {folder_path}', 'error')
                return redirect(url_for('index'))
        
        # Handle uploaded files
        uploaded_files = request.files.getlist('files')
        if uploaded_files and uploaded_files[0].filename:
            uploaded_files_info, uploaded_html = process_uploaded_files(uploaded_files, html_file)
            files_info.extend(uploaded_files_info)
            if uploaded_html:
                html_file = uploaded_html
        
        if not files_info:
            flash('No valid files found! Please upload .nessus files or provide a valid folder path.', 'error')
            return redirect(url_for('index'))
        
        # Create processing options
        options = {
            'word_vuln': word_vuln,
            'word_ip': word_ip,
            'excel_vuln': excel_vuln,
            'excel_ip': excel_ip,
            'html_file': html_file
        }
        
        # Generate unique processing ID
        processing_id = str(uuid.uuid4())
        
        # Start processing in background thread
        thread = threading.Thread(
            target=process_nessus_files_web,
            args=(processing_id, files_info, options)
        )
        thread.daemon = True
        thread.start()
        
        flash(f'Processing started! Processing ID: {processing_id[:8]}...', 'success')
        return redirect(url_for('status', processing_id=processing_id))
        
    except Exception as e:
        flash(f'Error during upload: {str(e)}', 'error')
        return redirect(url_for('index'))

@app.route('/status/<processing_id>')
def status(processing_id):
    return render_template('status.html', processing_id=processing_id)

@app.route('/api/status/<processing_id>')
def api_status(processing_id):
    if processing_id in processing_results:
        return jsonify(processing_results[processing_id])
    else:
        return jsonify({'status': 'not_found'})

@app.route('/download/<processing_id>')
def download_results(processing_id):
    if processing_id in processing_results:
        result = processing_results[processing_id]
        if result['status'] == 'completed' and 'zip_file' in result:
            zip_path = result['zip_file']['path']
            return send_file(
                zip_path,
                as_attachment=True,
                download_name=result['zip_file']['name']
            )
        else:
            flash('Processing not completed or no results available.', 'error')
    else:
        flash('Processing ID not found.', 'error')
    
    return redirect(url_for('index'))

@app.route('/cleanup/<processing_id>')
def cleanup(processing_id):
    """Clean up processing files"""
    try:
        if processing_id in processing_results:
            # Remove output directory
            output_dir = Path(app.config['OUTPUT_FOLDER']) / processing_id
            if output_dir.exists():
                shutil.rmtree(str(output_dir))
            
            # Remove from results
            del processing_results[processing_id]
            
            flash('Cleanup completed successfully.', 'success')
        else:
            flash('Processing ID not found.', 'error')
    except Exception as e:
        flash(f'Error during cleanup: {str(e)}', 'error')
    
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=8085)

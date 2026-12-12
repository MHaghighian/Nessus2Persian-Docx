#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import shutil
import threading
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
from flask import Flask, render_template, request, jsonify, send_file, flash, redirect, url_for, session
from werkzeug.utils import secure_filename

from batch_merge_reports import process_nessus_file
from html_parser import HTMLParser
from simple_excel_exporter import create_simple_vulnerability_excel, create_simple_ip_based_excel

BASE_DIR = Path(__file__).resolve().parent

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET_KEY', 'nessus2persian-docx-secret-key-2024')

UPLOAD_FOLDER = BASE_DIR / 'uploads'
PROCESSING_FOLDER = BASE_DIR / 'processing'
OUTPUT_FOLDER = BASE_DIR / 'outputs'
ALLOWED_EXTENSIONS = {'nessus', 'html', 'zip'}
MAX_CONTENT_LENGTH = 500 * 1024 * 1024  # 500MB max request size

for folder in (UPLOAD_FOLDER, PROCESSING_FOLDER, OUTPUT_FOLDER):
    folder.mkdir(exist_ok=True)

app.config['UPLOAD_FOLDER'] = str(UPLOAD_FOLDER)
app.config['PROCESSING_FOLDER'] = str(PROCESSING_FOLDER)
app.config['OUTPUT_FOLDER'] = str(OUTPUT_FOLDER)
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH
app.config['TEMPLATES_AUTO_RELOAD'] = True

processing_results = {}
results_lock = threading.Lock()

UI_TRANSLATIONS = {
    'en': {
        'subtitle': 'Professional Persian Nessus Scan Report Generator',
        'page_upload_title': 'Upload Files - Nessus2Persian-Docx',
        'page_status_title': 'Processing Status - Nessus2Persian-Docx',
        'key_features': 'Key Features',
        'feat_upload_title': 'Multiple Upload Options',
        'feat_upload_desc': 'Upload individual files, ZIP archives, or specify folder paths',
        'feat_dedup_title': 'Smart Deduplication',
        'feat_dedup_desc': 'Intelligent vulnerability grouping by IP and service type',
        'feat_formats_title': 'Multiple Formats',
        'feat_formats_desc': 'Generate Persian Word and Excel reports with clean RTL formatting',
        'feat_zip_title': 'ZIP Download',
        'feat_zip_desc': 'Download all reports in a single ZIP archive or individually',
        'upload_header': 'Upload Files',
        'upload_label': 'Upload Files',
        'drag_drop': 'Drag & Drop Files Here',
        'or_browse': 'or click to browse',
        'supported_formats': 'Supported formats: .nessus, .html, .zip',
        'max_size': 'Maximum file size: 500MB',
        'folder_label': 'Or Specify Folder Path',
        'folder_placeholder': r'e.g., C:\Users\Pentest\Downloads\nessus_scans',
        'folder_help': 'Enter the full path to a folder containing .nessus files',
        'report_options': 'Report Options',
        'select_all': 'Select All',
        'clear_all': 'Clear All',
        'word_vuln': 'Word Vulnerability Report',
        'word_vuln_desc': 'Each vulnerability gets its own table',
        'word_ip': 'Word IP-based Report',
        'word_ip_desc': 'Each IP gets a single table with all vulnerabilities',
        'excel_vuln': 'Excel Vulnerability Report',
        'excel_vuln_desc': 'All vulnerabilities in a single spreadsheet',
        'excel_ip': 'Excel IP-based Report',
        'excel_ip_desc': 'Vulnerabilities grouped by IP address',
        'auto_translate': 'Auto-Translate Unseen Plugins to Persian',
        'auto_translate_desc': 'Translates plugins outside the built-in 794-plugin Persian database and caches results locally',
        'start_processing': 'Start Processing',
        'uploading_starting': 'Uploading & Starting...',
        'info_header': 'Information',
        'supported_files_title': 'Supported Files',
        'nessus_desc': 'Nessus scan files',
        'html_desc': 'Computer names from IP Scanner',
        'zip_desc': 'Archive containing multiple files',
        'smart_features_title': 'Smart Features',
        'sf_dedup': 'Intelligent deduplication',
        'sf_service': 'Service-based grouping',
        'sf_severity': 'Severity-based selection',
        'sf_memory': 'Memory-optimized processing',
        'proc_time_title': 'Processing Time',
        'proc_time_desc': 'Processing time depends on file size and number of vulnerabilities:',
        'time_small': 'Small files: 1-2 minutes',
        'time_medium': 'Medium files: 3-5 minutes',
        'time_large': 'Large files: 5-10 minutes',
        'tip_label': 'Tip:',
        'tip_text': 'Include an HTML file from IP Scanner for computer name integration in IP-based reports.',
        'alert_select_report': 'Please select at least one report type!',
        'alert_select_file': 'Please upload files or specify a folder path!',
        'status_header': 'Processing Status',
        'processing_id_label': 'Processing ID:',
        'initializing': 'Initializing...',
        'please_wait': 'Please wait while we process your files...',
        'files_processed_suffix': 'files processed',
        'generated_reports': 'Generated Reports',
        'errors_title': 'Errors (if any)',
        'download_zip': 'Download All Reports (ZIP)',
        'zip_contents_note': 'The ZIP file contains all generated reports, original files, and a processing summary.',
        'back_to_upload': 'Back to Upload',
        'cleanup_files': 'Cleanup Files',
        'processing_files': 'Processing Files...',
        'processing_file_of': 'Processing file {current} of {total}',
        'processing_completed': 'Processing Completed!',
        'successfully_processed': 'Successfully processed {count} files',
        'processing_failed': 'Processing Failed',
        'session_not_found': 'Processing session not found or server was restarted.',
        'failed_check_status': 'Failed to check processing status',
        'no_reports_generated': 'No reports generated',
        'no_errors': 'No errors occurred',
        'download_this_file': 'Download this file',
        'confirm_cleanup': 'Are you sure you want to cleanup the processing files? This action cannot be undone.',
        'source_label': 'Source:',
        'flash_select_report': 'Please select at least one report type!',
        'flash_no_nessus_in_folder': 'No .nessus files found in the specified folder: {folder}',
        'flash_invalid_folder': 'Invalid folder path: {folder}',
        'flash_no_valid_files': 'No valid files found! Please upload .nessus files or provide a valid folder path.',
        'flash_started': 'Processing started! Processing ID: {id}...',
        'flash_not_completed': 'Processing not completed or no results available.',
        'flash_id_not_found': 'Processing ID not found.',
        'flash_file_not_found': 'Requested report file not found.',
        'flash_cleanup_done': 'Cleanup completed successfully.',
    },
    'fa': {
        'subtitle': 'تولیدکننده حرفه‌ای گزارش‌های فارسی اسکن Nessus',
        'page_upload_title': 'آپلود فایل‌ها - Nessus2Persian-Docx',
        'page_status_title': 'وضعیت پردازش - Nessus2Persian-Docx',
        'key_features': 'امکانات کلیدی',
        'feat_upload_title': 'روش‌های متنوع آپلود',
        'feat_upload_desc': 'آپلود فایل‌های تکی، آرشیو ZIP یا وارد کردن مسیر پوشه محلی',
        'feat_dedup_title': 'حذف هوشمند تکراری‌ها',
        'feat_dedup_desc': 'گروه‌بندی هوشمند آسیب‌پذیری‌ها بر اساس IP و نوع سرویس',
        'feat_formats_title': 'خروجی‌های متنوع',
        'feat_formats_desc': 'تولید گزارش‌های فارسی Word و Excel با چیدمان استاندارد راست‌به‌چپ',
        'feat_zip_title': 'دانلود تکی و یکجا',
        'feat_zip_desc': 'دریافت تمام گزارش‌ها در یک فایل ZIP یا دانلود جداگانه هر فایل',
        'upload_header': 'بارگذاری فایل‌ها',
        'upload_label': 'انتخاب فایل‌های اسکن',
        'drag_drop': 'فایل‌ها را اینجا بکشید و رها کنید',
        'or_browse': 'یا برای انتخاب فایل کلیک کنید',
        'supported_formats': 'فرمت‌های پشتیبانی‌شده: .nessus، .html، .zip',
        'max_size': 'حداکثر حجم مجاز: ۵۰۰ مگابایت',
        'folder_label': 'یا مسیر پوشه محلی را وارد کنید',
        'folder_placeholder': r'مثال: C:\Users\Pentest\Downloads\nessus_scans',
        'folder_help': 'مسیر کامل پوشه حاوی فایل‌های .nessus را وارد کنید',
        'report_options': 'تنظیمات خروجی گزارش',
        'select_all': 'انتخاب همه',
        'clear_all': 'پاک کردن انتخاب‌ها',
        'word_vuln': 'گزارش Word بر اساس آسیب‌پذیری',
        'word_vuln_desc': 'هر آسیب‌پذیری در یک جدول مجزا قرار می‌گیرد',
        'word_ip': 'گزارش Word بر اساس IP',
        'word_ip_desc': 'هر آدرس IP یک جدول شامل تمام آسیب‌پذیری‌های خود دارد',
        'excel_vuln': 'گزارش Excel بر اساس آسیب‌پذیری',
        'excel_vuln_desc': 'تمامی آسیب‌پذیری‌ها در یک فایل اکسل',
        'excel_ip': 'گزارش Excel بر اساس IP',
        'excel_ip_desc': 'آسیب‌پذیری‌ها دسته‌بندی‌شده بر اساس آدرس IP',
        'auto_translate': 'ترجمه خودکار پلاگین‌های جدید به فارسی',
        'auto_translate_desc': 'پلاگین‌های خارج از دیتابیس ۷۹۴تایی فارسی را ترجمه و در کش محلی ذخیره می‌کند',
        'start_processing': 'شروع پردازش',
        'uploading_starting': 'در حال بارگذاری و شروع...',
        'info_header': 'راهنما و اطلاعات',
        'supported_files_title': 'فایل‌های پشتیبانی‌شده',
        'nessus_desc': 'فایل‌های خروجی اسکن Nessus',
        'html_desc': 'استخراج نام کامپیوترها از فایل HTML اسکنر شبکه',
        'zip_desc': 'آرشیو فشرده شامل چندین فایل اسکن',
        'smart_features_title': 'قابلیت‌های هوشمند',
        'sf_dedup': 'حذف هوشمند موارد تکراری',
        'sf_service': 'گروه‌بندی بر اساس سرویس',
        'sf_severity': 'اولویت‌بندی بر اساس سطح حساسیت',
        'sf_memory': 'پردازش بهینه و کم‌مصرف',
        'proc_time_title': 'زمان تقریبی پردازش',
        'proc_time_desc': 'مدت‌زمان پردازش به حجم فایل و تعداد آسیب‌پذیری‌ها بستگی دارد:',
        'time_small': 'فایل‌های کوچک: ۱ تا ۲ دقیقه',
        'time_medium': 'فایل‌های متوسط: ۳ تا ۵ دقیقه',
        'time_large': 'فایل‌های بزرگ: ۵ تا ۱۰ دقیقه',
        'tip_label': 'نکته:',
        'tip_text': 'برای نمایش نام کامپیوترها در گزارش‌های مبتنی بر IP، فایل HTML خروجی IP Scanner را نیز اضافه کنید.',
        'alert_select_report': 'لطفاً حداقل یک نوع گزارش را انتخاب کنید!',
        'alert_select_file': 'لطفاً فایل آپلود کنید یا مسیر یک پوشه معتبر وارد نمایید!',
        'status_header': 'وضعیت پردازش',
        'processing_id_label': 'شناسه پردازش:',
        'initializing': 'در حال آماده‌سازی...',
        'please_wait': 'لطفاً تا پایان پردازش فایل‌ها منتظر بمانید...',
        'files_processed_suffix': 'فایل پردازش شده',
        'generated_reports': 'گزارش‌های تولیدشده',
        'errors_title': 'خطاها (در صورت وجود)',
        'download_zip': 'دانلود تمام گزارش‌ها (ZIP)',
        'zip_contents_note': 'فایل ZIP شامل تمام گزارش‌های تولیدشده، فایل‌های اصلی و خلاصه پردازش است.',
        'back_to_upload': 'بازگشت به صفحه بارگذاری',
        'cleanup_files': 'پاک‌سازی فایل‌ها',
        'processing_files': 'در حال پردازش فایل‌ها...',
        'processing_file_of': 'در حال پردازش فایل {current} از {total}',
        'processing_completed': 'پردازش با موفقیت انجام شد!',
        'successfully_processed': '{count} فایل با موفقیت پردازش شد',
        'processing_failed': 'پردازش با خطا مواجه شد',
        'session_not_found': 'نشست پردازش یافت نشد یا سرور مجدداً راه‌اندازی شده است.',
        'failed_check_status': 'بررسی وضعیت پردازش با خطا مواجه شد',
        'no_reports_generated': 'هیچ گزارشی تولید نشد',
        'no_errors': 'هیچ خطایی رخ نداد',
        'download_this_file': 'دانلود این فایل',
        'confirm_cleanup': 'آیا از پاک‌سازی فایل‌های این پردازش مطمئن هستید؟ این عملیات قابل بازگشت نیست.',
        'source_label': 'منبع:',
        'flash_select_report': 'لطفاً حداقل یک نوع گزارش را انتخاب کنید!',
        'flash_no_nessus_in_folder': 'هیچ فایل .nessus در پوشه مشخص‌شده یافت نشد: {folder}',
        'flash_invalid_folder': 'مسیر پوشه نامعتبر است: {folder}',
        'flash_no_valid_files': 'فایل معتبری یافت نشد! لطفاً فایل .nessus آپلود کنید یا مسیر پوشه وارد نمایید.',
        'flash_started': 'پردازش آغاز شد! شناسه: {id}...',
        'flash_not_completed': 'پردازش هنوز تمام نشده یا خروجی موجود نیست.',
        'flash_id_not_found': 'شناسه پردازش یافت نشد.',
        'flash_file_not_found': 'فایل گزارش درخواستی یافت نشد.',
        'flash_cleanup_done': 'فایل‌های موقت با موفقیت پاک‌سازی شدند.',
    },
}


def get_lang():
    q_lang = request.args.get('lang')
    if q_lang in ('en', 'fa'):
        session['lang'] = q_lang
    lang = session.get('lang', 'en')
    return lang if lang in ('en', 'fa') else 'en'


@app.context_processor
def inject_i18n():
    lang = get_lang()
    return {
        'lang': lang,
        'is_rtl': lang == 'fa',
        't': UI_TRANSLATIONS[lang],
    }


@app.route('/set-lang/<lang_code>')
def set_language(lang_code):
    if lang_code in ('en', 'fa'):
        session['lang'] = lang_code
    next_url = request.referrer or url_for('index')
    return redirect(next_url)


def allowed_file(filename, extensions=None):
    if extensions is None:
        extensions = ALLOWED_EXTENSIONS
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in extensions


def _unique_stem(stem: str, used_stems: set) -> str:
    candidate = stem
    idx = 2
    while candidate in used_stems:
        candidate = f"{stem}_{idx}"
        idx += 1
    used_stems.add(candidate)
    return candidate


def process_nessus_files_web(processing_id, files_info, options):
    """Process Nessus files in a background thread for the web interface."""
    try:
        results = {
            'status': 'processing',
            'progress': 0,
            'files_processed': 0,
            'total_files': len(files_info),
            'output_files': [],
            'errors': []
        }
        with results_lock:
            processing_results[processing_id] = dict(results)

        output_dir = OUTPUT_FOLDER / processing_id
        output_dir.mkdir(parents=True, exist_ok=True)

        template_path = str(BASE_DIR / 'Template.docx')
        html_parser_obj = HTMLParser(options['html_file']) if options.get('html_file') else None
        auto_translate = options.get('auto_translate', True)
        used_stems = set()

        for i, file_info in enumerate(files_info):
            file_path = file_info['path']
            file_name = file_info['name']
            stem = _unique_stem(Path(file_name).stem, used_stems)

            try:
                with results_lock:
                    results['progress'] = int((i / max(1, len(files_info))) * 100)
                    results['files_processed'] = i
                    processing_results[processing_id] = dict(results)

                if options.get('word_vuln', False):
                    word_vuln_path = output_dir / f"{stem}_vuln_based_report.docx"
                    try:
                        success = process_nessus_file(
                            str(file_path),
                            template_path=template_path,
                            report_mode='vuln',
                            html_parser=html_parser_obj,
                            output_path=str(word_vuln_path),
                            auto_translate=auto_translate,
                        )
                        if success:
                            results['output_files'].append({
                                'type': 'word_vuln',
                                'path': str(word_vuln_path),
                                'name': word_vuln_path.name,
                                'source': file_name
                            })
                        else:
                            results['errors'].append(f"Word vuln report failed for {file_name}")
                    except Exception as e:
                        results['errors'].append(f"Word vuln report error for {file_name}: {str(e)}")

                if options.get('word_ip', False):
                    word_ip_path = output_dir / f"{stem}_ip_based_report.docx"
                    try:
                        success = process_nessus_file(
                            str(file_path),
                            template_path=template_path,
                            report_mode='ip',
                            html_parser=html_parser_obj,
                            output_path=str(word_ip_path),
                            auto_translate=auto_translate,
                        )
                        if success:
                            results['output_files'].append({
                                'type': 'word_ip',
                                'path': str(word_ip_path),
                                'name': word_ip_path.name,
                                'source': file_name
                            })
                        else:
                            results['errors'].append(f"Word IP report failed for {file_name}")
                    except Exception as e:
                        results['errors'].append(f"Word IP report error for {file_name}: {str(e)}")

                if options.get('excel_vuln', False):
                    excel_vuln_path = output_dir / f"{stem}_vuln_based_report.xlsx"
                    try:
                        success = create_simple_vulnerability_excel(
                            str(file_path),
                            str(excel_vuln_path),
                            auto_translate=auto_translate,
                        )
                        if success:
                            results['output_files'].append({
                                'type': 'excel_vuln',
                                'path': str(excel_vuln_path),
                                'name': excel_vuln_path.name,
                                'source': file_name
                            })
                        else:
                            results['errors'].append(f"Excel vuln report failed for {file_name}")
                    except Exception as e:
                        results['errors'].append(f"Excel vuln report error for {file_name}: {str(e)}")

                if options.get('excel_ip', False):
                    excel_ip_path = output_dir / f"{stem}_ip_based_report.xlsx"
                    try:
                        success = create_simple_ip_based_excel(
                            str(file_path),
                            str(excel_ip_path),
                            auto_translate=auto_translate,
                        )
                        if success:
                            results['output_files'].append({
                                'type': 'excel_ip',
                                'path': str(excel_ip_path),
                                'name': excel_ip_path.name,
                                'source': file_name
                            })
                        else:
                            results['errors'].append(f"Excel IP report failed for {file_name}")
                    except Exception as e:
                        results['errors'].append(f"Excel IP report error for {file_name}: {str(e)}")

            except Exception as e:
                results['errors'].append(f"Error processing {file_name}: {str(e)}")

        zip_path = output_dir / f"nessus_reports_{processing_id}.zip"
        try:
            with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
                used_orig = set()
                for file_info in files_info:
                    orig_name = Path(file_info['name']).name
                    if orig_name in used_orig:
                        orig_name = f"{len(used_orig)}_{orig_name}"
                    used_orig.add(orig_name)
                    zipf.write(file_info['path'], f"original_files/{orig_name}")

                for output_file in results['output_files']:
                    zipf.write(output_file['path'], f"reports/{output_file['name']}")

                summary_lines = [
                    "Nessus2Persian-Docx Processing Summary",
                    f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                    f"Processing ID: {processing_id}",
                    "",
                    f"Files Processed: {len(files_info)}",
                    f"Reports Generated: {len(results['output_files'])}",
                    "",
                    "Options Selected:",
                    f"- Word Vulnerability Reports: {options.get('word_vuln', False)}",
                    f"- Word IP-based Reports: {options.get('word_ip', False)}",
                    f"- Excel Vulnerability Reports: {options.get('excel_vuln', False)}",
                    f"- Excel IP-based Reports: {options.get('excel_ip', False)}",
                    f"- Auto-Translate Enabled: {auto_translate}",
                    f"- HTML File Used: {options.get('html_file') or 'None'}",
                    "",
                    "Generated Reports:",
                ]
                for output_file in results['output_files']:
                    summary_lines.append(f"- {output_file['name']} ({output_file['type']})")
                if results['errors']:
                    summary_lines.append("\nErrors:")
                    for error in results['errors']:
                        summary_lines.append(f"- {error}")

                zipf.writestr("processing_summary.txt", "\n".join(summary_lines) + "\n")

            results['zip_file'] = {
                'path': str(zip_path),
                'name': zip_path.name
            }
        except Exception as e:
            results['errors'].append(f"Error creating ZIP file: {str(e)}")

        results['status'] = 'completed'
        results['progress'] = 100
        results['files_processed'] = len(files_info)
        with results_lock:
            processing_results[processing_id] = results

    except Exception as e:
        with results_lock:
            processing_results[processing_id] = {
                'status': 'error',
                'error': str(e),
                'progress': 0
            }


def process_uploaded_files(processing_id, files, html_file=None):
    """Save uploaded files into a session-isolated directory and extract ZIPs safely."""
    files_info = []
    session_upload_dir = UPLOAD_FOLDER / processing_id
    session_upload_dir.mkdir(parents=True, exist_ok=True)

    for file in files:
        if not file or not file.filename or not allowed_file(file.filename):
            continue

        filename = secure_filename(file.filename)
        if not filename:
            continue
        file_path = session_upload_dir / filename
        file.save(str(file_path))

        lower_name = filename.lower()
        if lower_name.endswith('.nessus'):
            files_info.append({
                'path': str(file_path),
                'name': filename,
                'type': 'nessus'
            })
        elif lower_name.endswith('.html'):
            if html_file is None:
                html_file = str(file_path)
        elif lower_name.endswith('.zip'):
            try:
                extract_dir = PROCESSING_FOLDER / processing_id / Path(filename).stem
                extract_dir.mkdir(parents=True, exist_ok=True)
                extract_root = extract_dir.resolve()

                with zipfile.ZipFile(file_path, 'r') as zip_ref:
                    for member in zip_ref.infolist():
                        if member.is_dir():
                            continue
                        target_path = (extract_dir / member.filename).resolve()
                        if not str(target_path).startswith(str(extract_root)):
                            continue
                        target_path.parent.mkdir(parents=True, exist_ok=True)
                        with zip_ref.open(member) as src, open(target_path, 'wb') as dst:
                            shutil.copyfileobj(src, dst)

                for nessus_file in extract_dir.rglob("*.nessus"):
                    files_info.append({
                        'path': str(nessus_file),
                        'name': nessus_file.name,
                        'type': 'nessus'
                    })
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
    t = UI_TRANSLATIONS[get_lang()]
    try:
        word_vuln = request.form.get('word_vuln') == 'on'
        word_ip = request.form.get('word_ip') == 'on'
        excel_vuln = request.form.get('excel_vuln') == 'on'
        excel_ip = request.form.get('excel_ip') == 'on'
        auto_translate = request.form.get('auto_translate') == 'on'
        folder_path_str = request.form.get('folder_path', '').strip()

        if not any([word_vuln, word_ip, excel_vuln, excel_ip]):
            flash(t['flash_select_report'], 'error')
            return redirect(url_for('index'))

        processing_id = str(uuid.uuid4())
        files_info = []
        html_file = None

        if folder_path_str:
            folder_path = Path(folder_path_str)
            if folder_path.exists() and folder_path.is_dir():
                for nessus_file in folder_path.rglob("*.nessus"):
                    files_info.append({
                        'path': str(nessus_file),
                        'name': nessus_file.name,
                        'type': 'nessus'
                    })
                for html_file_path in folder_path.rglob("*.html"):
                    if html_file is None:
                        html_file = str(html_file_path)

                if not files_info:
                    flash(t['flash_no_nessus_in_folder'].format(folder=folder_path), 'error')
                    return redirect(url_for('index'))
            else:
                flash(t['flash_invalid_folder'].format(folder=folder_path), 'error')
                return redirect(url_for('index'))

        uploaded_files = request.files.getlist('files')
        if uploaded_files and any(f.filename for f in uploaded_files):
            uploaded_files_info, uploaded_html = process_uploaded_files(processing_id, uploaded_files, html_file)
            files_info.extend(uploaded_files_info)
            if uploaded_html:
                html_file = uploaded_html

        if not files_info:
            flash(t['flash_no_valid_files'], 'error')
            return redirect(url_for('index'))

        options = {
            'word_vuln': word_vuln,
            'word_ip': word_ip,
            'excel_vuln': excel_vuln,
            'excel_ip': excel_ip,
            'auto_translate': auto_translate,
            'html_file': html_file
        }

        with results_lock:
            processing_results[processing_id] = {
                'status': 'processing',
                'progress': 0,
                'files_processed': 0,
                'total_files': len(files_info),
                'output_files': [],
                'errors': []
            }

        thread = threading.Thread(
            target=process_nessus_files_web,
            args=(processing_id, files_info, options),
            daemon=True,
        )
        thread.start()

        flash(t['flash_started'].format(id=processing_id[:8]), 'success')
        return redirect(url_for('status', processing_id=processing_id))

    except Exception as e:
        flash(f'Error during upload: {str(e)}', 'error')
        return redirect(url_for('index'))


@app.route('/status/<processing_id>')
def status(processing_id):
    return render_template('status.html', processing_id=processing_id)


@app.route('/api/status/<processing_id>')
def api_status(processing_id):
    with results_lock:
        data = processing_results.get(processing_id)
    if data is not None:
        return jsonify(data)
    return jsonify({'status': 'not_found'})


@app.route('/download/<processing_id>')
def download_results(processing_id):
    t = UI_TRANSLATIONS[get_lang()]
    with results_lock:
        result = processing_results.get(processing_id)
    if result:
        if result.get('status') == 'completed' and 'zip_file' in result:
            zip_path = result['zip_file']['path']
            if Path(zip_path).exists():
                return send_file(
                    zip_path,
                    as_attachment=True,
                    download_name=result['zip_file']['name']
                )
        flash(t['flash_not_completed'], 'error')
    else:
        flash(t['flash_id_not_found'], 'error')
    return redirect(url_for('index'))


@app.route('/download/<processing_id>/<path:filename>')
def download_single_file(processing_id, filename):
    t = UI_TRANSLATIONS[get_lang()]
    safe_name = Path(filename).name
    with results_lock:
        result = processing_results.get(processing_id)
    if not result:
        flash(t['flash_id_not_found'], 'error')
        return redirect(url_for('index'))

    for output_file in result.get('output_files', []):
        if output_file['name'] == safe_name and Path(output_file['path']).exists():
            return send_file(
                output_file['path'],
                as_attachment=True,
                download_name=safe_name
            )
    flash(t['flash_file_not_found'], 'error')
    return redirect(url_for('status', processing_id=processing_id))


@app.route('/cleanup/<processing_id>')
def cleanup(processing_id):
    """Clean up uploaded, extracted, and output files for a processing session."""
    t = UI_TRANSLATIONS[get_lang()]
    try:
        for base in (OUTPUT_FOLDER, UPLOAD_FOLDER, PROCESSING_FOLDER):
            session_dir = base / processing_id
            if session_dir.exists():
                shutil.rmtree(str(session_dir), ignore_errors=True)

        with results_lock:
            existed = processing_id in processing_results
            processing_results.pop(processing_id, None)

        if existed:
            flash(t['flash_cleanup_done'], 'success')
        else:
            flash(t['flash_id_not_found'], 'error')
    except Exception as e:
        flash(f'Error during cleanup: {str(e)}', 'error')

    return redirect(url_for('index'))


if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=8085)

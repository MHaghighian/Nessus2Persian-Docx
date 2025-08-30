#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import glob
import argparse
from pathlib import Path
import pandas as pd
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils.dataframe import dataframe_to_rows
from openpyxl.chart import BarChart, Reference
from nessus_parser import NESSUS
from smart_deduplicator import smart_deduplicate_vulnerabilities, analyze_vulnerability_groups

def convert_to_ip_based(vulns):
    """تبدیل آسیب‌پذیری‌ها به فرمت بر اساس IP"""
    ip_based = {}
    
    for plugin_id, vuln in vulns.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]
        
        for target in targets:
            if ':' in target:
                ip = target.split(':')[0]
            else:
                ip = target
            
            if ip not in ip_based:
                ip_based[ip] = {
                    'ip': ip,
                    'vulnerabilities': []
                }
            
            # کپی آسیب‌پذیری و اضافه کردن plugin_id
            vuln_copy = vuln.copy()
            vuln_copy['plugin_id'] = plugin_id
            ip_based[ip]['vulnerabilities'].append(vuln_copy)
    
    # مرتب‌سازی آسیب‌پذیری‌ها در هر IP بر اساس severity
    for ip_data in ip_based.values():
        ip_data['vulnerabilities'].sort(key=lambda x: int(x.get('severity', '0')), reverse=True)
    
    return ip_based

def create_vulnerability_excel(nessus_file_path, output_path):
    """ایجاد فایل Excel برای گزارش بر اساس آسیب‌پذیری - با deduplication هوشمند"""
    print(f"📊 Creating vulnerability-based Excel report (SMART DEDUP) for: {Path(nessus_file_path).name}")
    
    # خواندن فایل .nessus
    try:
        with open(nessus_file_path, 'r', encoding='utf-8') as f:
            nessus_xml_content = f.read()
    except Exception as e:
        print(f"❌ Error reading file {nessus_file_path}: {e}")
        return False
    
    # پارس کردن فایل Nessus
    nessus = NESSUS(nessus_xml_content)
    vulns = nessus.parse_nessus_by_vuln()
    
    print(f"📊 Original vulnerabilities count: {len(vulns)}")
    
    # تحلیل گروه‌های آسیب‌پذیری
    analyze_vulnerability_groups(vulns)
    
    # اعمال deduplication هوشمند
    deduplicated_vulns = smart_deduplicate_vulnerabilities(vulns)
    
    # ایجاد DataFrame
    vuln_data = []
    for plugin_id, vuln in deduplicated_vulns.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]
        
        for target in targets:
            if ':' in target:
                ip = target.split(':')[0]
            else:
                ip = target
            
            # تبدیل داده‌های پیچیده به رشته
            cve_data = vuln.get('cve', [])
            if isinstance(cve_data, list):
                cve_str = ', '.join([str(cve) for cve in cve_data if cve])
            else:
                cve_str = str(cve_data) if cve_data else ''
            
            description = vuln.get('description', '')
            if isinstance(description, list):
                description = ' '.join([str(desc) for desc in description if desc])
            
            solution = vuln.get('solution', '')
            if isinstance(solution, list):
                solution = ' '.join([str(sol) for sol in solution if sol])
            
            see_also = vuln.get('see_also', '')
            if isinstance(see_also, list):
                see_also = ' '.join([str(ref) for ref in see_also if ref])
            
            plugin_output = vuln.get('plugin_output', '')
            if isinstance(plugin_output, list):
                plugin_output = ' '.join([str(output) for output in plugin_output if output])
            
            vuln_data.append({
                'Plugin ID': str(plugin_id),
                'Vulnerability Name': str(vuln.get('pluginName', '')),
                'Severity': str(vuln.get('severity', '')),
                'CVE': cve_str,
                'IP Address': str(ip),
                'Description': str(description),
                'Solution': str(solution),
                'See Also': str(see_also),
                'Plugin Output': str(plugin_output)
            })
    
    df = pd.DataFrame(vuln_data)
    print(f"📊 Total rows in DataFrame: {len(df)}")
    print(f"📊 Unique Plugin IDs: {df['Plugin ID'].nunique()}")
    print(f"📊 Unique IPs: {df['IP Address'].nunique()}")
    
    # مرتب‌سازی بر اساس severity و plugin ID
    severity_order = {'4': 0, '3': 1, '2': 2, '1': 3, '0': 4}
    df['Severity_Order'] = df['Severity'].map(severity_order)
    df = df.sort_values(['Severity_Order', 'Plugin ID', 'IP Address'])
    df = df.drop('Severity_Order', axis=1)
    
    # ایجاد فایل Excel
    wb = Workbook()
    ws = wb.active
    ws.title = "Vulnerabilities (Smart Dedup)"
    
    # اضافه کردن داده‌ها
    for r in dataframe_to_rows(df, index=False, header=True):
        ws.append(r)
    
    # فرمت‌بندی
    format_excel_worksheet(ws, "Vulnerability")
    
    # ایجاد چارت
    create_severity_chart(ws, df)
    
    # ذخیره فایل
    wb.save(output_path)
    print(f"✅ Vulnerability Excel report (SMART DEDUP) saved: {output_path}")
    return True

def create_ip_based_excel(nessus_file_path, output_path):
    """ایجاد فایل Excel برای گزارش بر اساس IP - با deduplication هوشمند"""
    print(f"📊 Creating IP-based Excel report (SMART DEDUP) for: {Path(nessus_file_path).name}")
    
    # خواندن فایل .nessus
    try:
        with open(nessus_file_path, 'r', encoding='utf-8') as f:
            nessus_xml_content = f.read()
    except Exception as e:
        print(f"❌ Error reading file {nessus_file_path}: {e}")
        return False
    
    # پارس کردن فایل Nessus
    nessus = NESSUS(nessus_xml_content)
    vulns = nessus.parse_nessus_by_vuln()
    
    print(f"📊 Original vulnerabilities count: {len(vulns)}")
    
    # اعمال deduplication هوشمند
    deduplicated_vulns = smart_deduplicate_vulnerabilities(vulns)
    
    # تبدیل به فرمت IP-based
    ip_based_vulns = convert_to_ip_based(deduplicated_vulns)
    
    print(f"📊 Unique IPs found: {len(ip_based_vulns)}")
    
    # ایجاد DataFrame
    ip_data = []
    for ip, ip_info in ip_based_vulns.items():
        vulnerabilities = ip_info['vulnerabilities']
        print(f"📊 IP {ip}: {len(vulnerabilities)} vulnerabilities")
        
        for vuln in vulnerabilities:
            # تبدیل داده‌های پیچیده به رشته
            cve_data = vuln.get('cve', [])
            if isinstance(cve_data, list):
                cve_str = ', '.join([str(cve) for cve in cve_data if cve])
            else:
                cve_str = str(cve_data) if cve_data else ''
            
            description = vuln.get('description', '')
            if isinstance(description, list):
                description = ' '.join([str(desc) for desc in description if desc])
            
            solution = vuln.get('solution', '')
            if isinstance(solution, list):
                solution = ' '.join([str(sol) for sol in solution if sol])
            
            see_also = vuln.get('see_also', '')
            if isinstance(see_also, list):
                see_also = ' '.join([str(ref) for ref in see_also if ref])
            
            plugin_output = vuln.get('plugin_output', '')
            if isinstance(plugin_output, list):
                plugin_output = ' '.join([str(output) for output in plugin_output if output])
            
            ip_data.append({
                'IP Address': str(ip),
                'Plugin ID': str(vuln.get('plugin_id', '')),
                'Vulnerability Name': str(vuln.get('pluginName', '')),
                'Severity': str(vuln.get('severity', '')),
                'CVE': cve_str,
                'Description': str(description),
                'Solution': str(solution),
                'See Also': str(see_also),
                'Plugin Output': str(plugin_output)
            })
    
    df = pd.DataFrame(ip_data)
    print(f"📊 Total rows in DataFrame: {len(df)}")
    
    # مرتب‌سازی بر اساس IP و severity
    severity_order = {'4': 0, '3': 1, '2': 2, '1': 3, '0': 4}
    df['Severity_Order'] = df['Severity'].map(severity_order)
    df = df.sort_values(['IP Address', 'Severity_Order', 'Plugin ID'])
    df = df.drop('Severity_Order', axis=1)
    
    # ایجاد فایل Excel
    wb = Workbook()
    ws = wb.active
    ws.title = "IP-Based Vulnerabilities (Smart Dedup)"
    
    # اضافه کردن داده‌ها
    for r in dataframe_to_rows(df, index=False, header=True):
        ws.append(r)
    
    # فرمت‌بندی
    format_excel_worksheet(ws, "IP")
    
    # ایجاد چارت
    create_severity_chart(ws, df)
    
    # ذخیره فایل
    wb.save(output_path)
    print(f"✅ IP-based Excel report (SMART DEDUP) saved: {output_path}")
    return True

def format_excel_worksheet(ws, report_type):
    """فرمت‌بندی worksheet"""
    # تنظیم عرض ستون‌ها
    column_widths = {
        'A': 15,  # Plugin ID / IP Address
        'B': 50,  # Vulnerability Name / Plugin ID
        'C': 15,  # Severity / Vulnerability Name
        'D': 20,  # CVE / Severity
        'E': 30,  # IP Address / CVE
        'F': 40,  # Description
        'G': 40,  # Solution
        'H': 30,  # See Also
        'I': 50   # Plugin Output
    }
    
    for col, width in column_widths.items():
        ws.column_dimensions[col].width = width
    
    # فرمت‌بندی هدر
    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
    header_alignment = Alignment(horizontal="center", vertical="center")
    
    for cell in ws[1]:
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = header_alignment
    
    # فرمت‌بندی سلول‌های severity
    severity_colors = {
        '4': '8B0000',  # Critical - Dark Red
        '3': 'DC143C',  # High - Crimson
        '2': 'FF8C00',  # Medium - Orange
        '1': 'FFD700',  # Low - Gold
        '0': '007ACC'   # Info - Blue
    }
    
    severity_col = 3 if report_type == "Vulnerability" else 4  # Column C for vuln, D for IP
    
    for row in range(2, ws.max_row + 1):
        severity_cell = ws.cell(row=row, column=severity_col)
        severity_value = str(severity_cell.value)
        
        if severity_value in severity_colors:
            severity_cell.fill = PatternFill(
                start_color=severity_colors[severity_value],
                end_color=severity_colors[severity_value],
                fill_type="solid"
            )
            severity_cell.font = Font(color="FFFFFF", bold=True)
            severity_cell.alignment = Alignment(horizontal="center")
        
        # فرمت‌بندی سایر سلول‌ها
        for col in range(1, ws.max_column + 1):
            cell = ws.cell(row=row, column=col)
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    
    # اضافه کردن border
    thin_border = Border(
        left=Side(style='thin'),
        right=Side(style='thin'),
        top=Side(style='thin'),
        bottom=Side(style='thin')
    )
    
    for row in ws.iter_rows(min_row=1, max_row=ws.max_row, min_col=1, max_col=ws.max_column):
        for cell in row:
            cell.border = thin_border

def create_severity_chart(ws, df):
    """ایجاد چارت severity"""
    # شمارش تعداد بر اساس severity
    severity_counts = df['Severity'].value_counts().sort_index()
    
    # ایجاد worksheet جدید برای چارت
    wb = ws.parent
    chart_ws = wb.create_sheet("Severity Chart")
    
    # اضافه کردن داده‌های چارت
    chart_ws['A1'] = 'Severity'
    chart_ws['B1'] = 'Count'
    
    severity_labels = {'4': 'Critical', '3': 'High', '2': 'Medium', '1': 'Low', '0': 'Info'}
    
    row = 2
    for severity, count in severity_counts.items():
        chart_ws[f'A{row}'] = severity_labels.get(str(severity), str(severity))
        chart_ws[f'B{row}'] = count
        row += 1
    
    # ایجاد چارت
    chart = BarChart()
    chart.title = "Vulnerabilities by Severity (Smart Dedup)"
    chart.x_axis.title = "Severity Level"
    chart.y_axis.title = "Number of Vulnerabilities"
    
    data = Reference(chart_ws, min_col=2, min_row=1, max_row=row-1, max_col=2)
    cats = Reference(chart_ws, min_col=1, min_row=2, max_row=row-1)
    
    chart.add_data(data, titles_from_data=True)
    chart.set_categories(cats)
    
    chart_ws.add_chart(chart, "D2")

def process_directory(directory_path, output_dir=None):
    """پردازش تمام فایل‌های .nessus در پوشه - با deduplication هوشمند"""
    if output_dir is None:
        output_dir = Path(directory_path) / "smart_dedup_reports"
    
    # ایجاد پوشه خروجی
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    
    # جستجوی فایل‌های .nessus
    nessus_files = list(Path(directory_path).rglob("*.nessus"))
    
    if not nessus_files:
        print(f"❌ No .nessus files found in {directory_path}")
        return
    
    print(f"📁 Found {len(nessus_files)} .nessus files")
    
    successful = 0
    failed = 0
    
    for nessus_file in nessus_files:
        base_name = nessus_file.stem
        
        # ایجاد گزارش vulnerability-based
        vuln_output = Path(output_dir) / f"{base_name}_vulnerability_report_SMART_DEDUP.xlsx"
        if create_vulnerability_excel(str(nessus_file), str(vuln_output)):
            successful += 1
        else:
            failed += 1
        
        # ایجاد گزارش IP-based
        ip_output = Path(output_dir) / f"{base_name}_ip_based_report_SMART_DEDUP.xlsx"
        if create_ip_based_excel(str(nessus_file), str(ip_output)):
            successful += 1
        else:
            failed += 1
    
    print(f"\n🎉 Excel export (SMART DEDUP) completed!")
    print(f"✅ Successful: {successful} files")
    print(f"❌ Failed: {failed} files")
    print(f"📂 Output directory: {output_dir}")

def main():
    parser = argparse.ArgumentParser(
        description="Export Nessus reports to organized Excel files (SMART DEDUPLICATION)",
        formatter_class=argparse.RawTextHelpFormatter
    )
    
    parser.add_argument(
        '-d', '--directory',
        type=str,
        required=True,
        help='Directory containing .nessus files'
    )
    
    parser.add_argument(
        '-o', '--output',
        type=str,
        help='Output directory for Excel files (default: smart_dedup_reports subfolder)'
    )
    
    args = parser.parse_args()
    
    if not Path(args.directory).exists():
        print(f"❌ Directory '{args.directory}' not found!")
        return
    
    process_directory(args.directory, args.output)

if __name__ == "__main__":
    main()

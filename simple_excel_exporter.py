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
from nessus_parser import NESSUS
from smart_deduplicator import smart_deduplicate_vulnerabilities

def create_simple_vulnerability_excel(nessus_file_path, output_path):
    """ایجاد فایل Excel ساده برای گزارش بر اساس آسیب‌پذیری"""
    print(f"📊 Creating simple vulnerability Excel report for: {Path(nessus_file_path).name}")
    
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
    
    # ایجاد DataFrame ساده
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
            
            # تبدیل داده‌های پیچیده به رشته - ساده‌سازی
            cve_data = vuln.get('cve', [])
            if isinstance(cve_data, list):
                cve_str = ', '.join([str(cve) for cve in cve_data[:3] if cve])  # حداکثر 3 CVE
            else:
                cve_str = str(cve_data) if cve_data else ''
            
            # محدود کردن طول متن‌ها
            description = str(vuln.get('description', ''))
            if len(description) > 500:
                description = description[:500] + "..."
            
            solution = str(vuln.get('solution', ''))
            if len(solution) > 500:
                solution = solution[:500] + "..."
            
            vuln_data.append({
                'Plugin ID': str(plugin_id),
                'Vulnerability Name': str(vuln.get('pluginName', ''))[:100],
                'Severity': str(vuln.get('severity', '')),
                'CVE': cve_str,
                'IP Address': str(ip),
                'Description': description,
                'Solution': solution
            })
    
    df = pd.DataFrame(vuln_data)
    print(f"📊 Total rows in DataFrame: {len(df)}")
    
    # مرتب‌سازی بر اساس severity و plugin ID
    severity_order = {'4': 0, '3': 1, '2': 2, '1': 3, '0': 4}
    df['Severity_Order'] = df['Severity'].map(severity_order)
    df = df.sort_values(['Severity_Order', 'Plugin ID', 'IP Address'])
    df = df.drop('Severity_Order', axis=1)
    
    # ایجاد فایل Excel
    wb = Workbook()
    ws = wb.active
    ws.title = "Vulns_Smart_Dedup"
    
    # اضافه کردن داده‌ها
    for r in dataframe_to_rows(df, index=False, header=True):
        ws.append(r)
    
    # فرمت‌بندی ساده
    format_simple_excel_worksheet(ws)
    
    # ذخیره فایل
    wb.save(output_path)
    print(f"✅ Simple vulnerability Excel report saved: {output_path}")
    return True

def create_simple_ip_based_excel(nessus_file_path, output_path):
    """ایجاد فایل Excel ساده برای گزارش بر اساس IP"""
    print(f"📊 Creating simple IP-based Excel report for: {Path(nessus_file_path).name}")
    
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
    ip_based_vulns = {}
    for plugin_id, vuln in deduplicated_vulns.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]
        
        for target in targets:
            if ':' in target:
                ip = target.split(':')[0]
            else:
                ip = target
            
            if ip not in ip_based_vulns:
                ip_based_vulns[ip] = []
            
            ip_based_vulns[ip].append({
                'plugin_id': plugin_id,
                'vuln': vuln
            })
    
    print(f"📊 Unique IPs found: {len(ip_based_vulns)}")
    
    # ایجاد DataFrame
    ip_data = []
    for ip, vuln_list in ip_based_vulns.items():
        for item in vuln_list:
            vuln = item['vuln']
            
            # تبدیل داده‌های پیچیده به رشته - ساده‌سازی
            cve_data = vuln.get('cve', [])
            if isinstance(cve_data, list):
                cve_str = ', '.join([str(cve) for cve in cve_data[:3] if cve])  # حداکثر 3 CVE
            else:
                cve_str = str(cve_data) if cve_data else ''
            
            # محدود کردن طول متن‌ها
            description = str(vuln.get('description', ''))
            if len(description) > 500:
                description = description[:500] + "..."
            
            solution = str(vuln.get('solution', ''))
            if len(solution) > 500:
                solution = solution[:500] + "..."
            
            ip_data.append({
                'IP Address': str(ip),
                'Plugin ID': str(item['plugin_id']),
                'Vulnerability Name': str(vuln.get('pluginName', ''))[:100],
                'Severity': str(vuln.get('severity', '')),
                'CVE': cve_str,
                'Description': description,
                'Solution': solution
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
    ws.title = "IP_Vulns_Smart_Dedup"
    
    # اضافه کردن داده‌ها
    for r in dataframe_to_rows(df, index=False, header=True):
        ws.append(r)
    
    # فرمت‌بندی ساده
    format_simple_excel_worksheet(ws)
    
    # ذخیره فایل
    wb.save(output_path)
    print(f"✅ Simple IP-based Excel report saved: {output_path}")
    return True

def format_simple_excel_worksheet(ws):
    """فرمت‌بندی ساده worksheet"""
    # تنظیم عرض ستون‌ها
    column_widths = {
        'A': 15,  # Plugin ID / IP Address
        'B': 50,  # Vulnerability Name / Plugin ID
        'C': 15,  # Severity / Vulnerability Name
        'D': 20,  # CVE / Severity
        'E': 30,  # IP Address / CVE
        'F': 40,  # Description
        'G': 40   # Solution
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
    
    severity_col = 3  # Column C
    
    for row in range(2, min(ws.max_row + 1, 1000)):  # محدود کردن به 1000 ردیف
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

def process_directory(directory_path, output_dir=None):
    """پردازش تمام فایل‌های .nessus در پوشه - نسخه ساده"""
    if output_dir is None:
        output_dir = Path(directory_path) / "simple_excel_reports"
    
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
        vuln_output = Path(output_dir) / f"{base_name}_vulnerability_report_SIMPLE.xlsx"
        if create_simple_vulnerability_excel(str(nessus_file), str(vuln_output)):
            successful += 1
        else:
            failed += 1
        
        # ایجاد گزارش IP-based
        ip_output = Path(output_dir) / f"{base_name}_ip_based_report_SIMPLE.xlsx"
        if create_simple_ip_based_excel(str(nessus_file), str(ip_output)):
            successful += 1
        else:
            failed += 1
    
    print(f"\n🎉 Simple Excel export completed!")
    print(f"✅ Successful: {successful} files")
    print(f"❌ Failed: {failed} files")
    print(f"📂 Output directory: {output_dir}")

def main():
    parser = argparse.ArgumentParser(
        description="Export Nessus reports to simple Excel files (MEMORY EFFICIENT)",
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
        help='Output directory for Excel files (default: simple_excel_reports subfolder)'
    )
    
    args = parser.parse_args()
    
    if not Path(args.directory).exists():
        print(f"❌ Directory '{args.directory}' not found!")
        return
    
    process_directory(args.directory, args.output)

if __name__ == "__main__":
    main()

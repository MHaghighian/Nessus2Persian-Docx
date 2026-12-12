#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import copy
from pathlib import Path
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment

from nessus_parser import NESSUS
from smart_deduplicator import smart_deduplicate_vulnerabilities
from translator import apply_translations


def _prepare_vulns(nessus_file_path, auto_translate=True):
    with open(nessus_file_path, 'r', encoding='utf-8', errors='replace') as f:
        nessus_xml_content = f.read()

    nessus = NESSUS(nessus_xml_content)
    vulns = nessus.parse_nessus_by_vuln()
    print(f"📊 Original vulnerabilities count: {len(vulns)}")

    working = copy.deepcopy(vulns)
    for v in working.values():
        v['_orig_pluginName'] = v.get('pluginName', '')
        v['_orig_description'] = v.get('description', '')

    deduplicated_vulns = smart_deduplicate_vulnerabilities(working)
    apply_translations(deduplicated_vulns, auto_translate=auto_translate, skip_info=False)
    return deduplicated_vulns


def create_simple_vulnerability_excel(nessus_file_path, output_path, auto_translate=True):
    """ایجاد فایل Excel ساده برای گزارش بر اساس آسیب‌پذیری"""
    print(f"📊 Creating simple vulnerability Excel report for: {Path(nessus_file_path).name}")

    try:
        deduplicated_vulns = _prepare_vulns(nessus_file_path, auto_translate=auto_translate)
    except Exception as e:
        print(f"❌ Error reading/parsing file {nessus_file_path}: {e}")
        return False

    severity_order = {'4': 0, '3': 1, '2': 2, '1': 3, '0': 4}
    rows = []

    for plugin_id, vuln in deduplicated_vulns.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]

        cve_data = vuln.get('cve', [])
        if isinstance(cve_data, list):
            cve_str = ', '.join(str(cve) for cve in cve_data[:3] if cve)
        else:
            cve_str = str(cve_data) if cve_data else ''

        description = str(vuln.get('description', ''))
        if len(description) > 1000:
            description = description[:1000] + "..."

        solution = str(vuln.get('solution', ''))
        if len(solution) > 1000:
            solution = solution[:1000] + "..."

        severity = str(vuln.get('severity', '0'))
        plugin_name = str(vuln.get('pluginName', ''))[:150]

        for target in targets:
            ip = target.split(':')[0] if ':' in target else target
            rows.append((
                severity_order.get(severity, 5),
                str(plugin_id),
                str(ip),
                [str(plugin_id), plugin_name, severity, cve_str, str(ip), description, solution],
            ))

    rows.sort(key=lambda r: (r[0], r[1], r[2]))
    print(f"📊 Total rows: {len(rows)}")

    wb = Workbook()
    ws = wb.active
    ws.title = "Vulns_Smart_Dedup"
    ws.append(['Plugin ID', 'Vulnerability Name', 'Severity', 'CVE', 'IP Address', 'Description', 'Solution'])
    for _, _, _, row_vals in rows:
        ws.append(row_vals)

    format_simple_excel_worksheet(ws, severity_col=3)

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    wb.save(output_path)
    print(f"✅ Simple vulnerability Excel report saved: {output_path}")
    return True


def create_simple_ip_based_excel(nessus_file_path, output_path, auto_translate=True):
    """ایجاد فایل Excel ساده برای گزارش بر اساس IP"""
    print(f"📊 Creating simple IP-based Excel report for: {Path(nessus_file_path).name}")

    try:
        deduplicated_vulns = _prepare_vulns(nessus_file_path, auto_translate=auto_translate)
    except Exception as e:
        print(f"❌ Error reading/parsing file {nessus_file_path}: {e}")
        return False

    severity_order = {'4': 0, '3': 1, '2': 2, '1': 3, '0': 4}
    rows = []

    for plugin_id, vuln in deduplicated_vulns.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]

        cve_data = vuln.get('cve', [])
        if isinstance(cve_data, list):
            cve_str = ', '.join(str(cve) for cve in cve_data[:3] if cve)
        else:
            cve_str = str(cve_data) if cve_data else ''

        description = str(vuln.get('description', ''))
        if len(description) > 1000:
            description = description[:1000] + "..."

        solution = str(vuln.get('solution', ''))
        if len(solution) > 1000:
            solution = solution[:1000] + "..."

        severity = str(vuln.get('severity', '0'))
        plugin_name = str(vuln.get('pluginName', ''))[:150]

        for target in targets:
            ip = target.split(':')[0] if ':' in target else target
            rows.append((
                str(ip),
                severity_order.get(severity, 5),
                str(plugin_id),
                [str(ip), str(plugin_id), plugin_name, severity, cve_str, description, solution],
            ))

    rows.sort(key=lambda r: (r[0], r[1], r[2]))
    print(f"📊 Total rows: {len(rows)}")

    wb = Workbook()
    ws = wb.active
    ws.title = "IP_Vulns_Smart_Dedup"
    ws.append(['IP Address', 'Plugin ID', 'Vulnerability Name', 'Severity', 'CVE', 'Description', 'Solution'])
    for _, _, _, row_vals in rows:
        ws.append(row_vals)

    format_simple_excel_worksheet(ws, severity_col=4)

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    wb.save(output_path)
    print(f"✅ Simple IP-based Excel report saved: {output_path}")
    return True


def format_simple_excel_worksheet(ws, severity_col=3):
    """فرمت‌بندی ساده worksheet"""
    column_widths = {
        'A': 18,
        'B': 45,
        'C': 20,
        'D': 18,
        'E': 28,
        'F': 45,
        'G': 45,
    }
    for col, width in column_widths.items():
        ws.column_dimensions[col].width = width

    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
    header_alignment = Alignment(horizontal="center", vertical="center")

    for cell in ws[1]:
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = header_alignment

    severity_colors = {
        '4': '8B0000',
        '3': 'DC143C',
        '2': 'FF8C00',
        '1': 'FFD700',
        '0': '007ACC',
    }

    for row in range(2, ws.max_row + 1):
        for col in range(1, ws.max_column + 1):
            cell = ws.cell(row=row, column=col)
            cell.alignment = Alignment(vertical="top", wrap_text=True)

        severity_cell = ws.cell(row=row, column=severity_col)
        severity_value = str(severity_cell.value)
        if severity_value in severity_colors:
            severity_cell.fill = PatternFill(
                start_color=severity_colors[severity_value],
                end_color=severity_colors[severity_value],
                fill_type="solid",
            )
            fg = "000000" if severity_value == '1' else "FFFFFF"
            severity_cell.font = Font(color=fg, bold=True)
            severity_cell.alignment = Alignment(horizontal="center", vertical="top")


def process_directory(directory_path, output_dir=None, auto_translate=True):
    """پردازش تمام فایل‌های .nessus در پوشه - نسخه ساده"""
    if output_dir is None:
        output_dir = Path(directory_path) / "simple_excel_reports"

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    nessus_files = list(Path(directory_path).rglob("*.nessus"))

    if not nessus_files:
        print(f"❌ No .nessus files found in {directory_path}")
        return

    print(f"📁 Found {len(nessus_files)} .nessus files")

    successful = 0
    failed = 0

    for nessus_file in nessus_files:
        base_name = nessus_file.stem

        vuln_output = Path(output_dir) / f"{base_name}_vulnerability_report_SIMPLE.xlsx"
        if create_simple_vulnerability_excel(str(nessus_file), str(vuln_output), auto_translate=auto_translate):
            successful += 1
        else:
            failed += 1

        ip_output = Path(output_dir) / f"{base_name}_ip_based_report_SIMPLE.xlsx"
        if create_simple_ip_based_excel(str(nessus_file), str(ip_output), auto_translate=auto_translate):
            successful += 1
        else:
            failed += 1

    print("\n🎉 Simple Excel export completed!")
    print(f"✅ Successful: {successful} files")
    print(f"❌ Failed: {failed} files")
    print(f"📂 Output directory: {output_dir}")


def main():
    parser = argparse.ArgumentParser(
        description="Export Nessus reports to simple Excel files (MEMORY EFFICIENT)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument('-d', '--directory', type=str, required=True, help='Directory containing .nessus files')
    parser.add_argument('-o', '--output', type=str, help='Output directory for Excel files')
    parser.add_argument('--no-translate', action='store_true', help='Disable online auto-translation')

    args = parser.parse_args()
    if not Path(args.directory).exists():
        print(f"❌ Directory '{args.directory}' not found!")
        return

    process_directory(args.directory, args.output, auto_translate=not args.no_translate)


if __name__ == "__main__":
    main()

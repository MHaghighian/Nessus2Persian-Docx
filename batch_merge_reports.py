#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import glob
import argparse
from pathlib import Path
from nessus_parser import NESSUS
from doc_Creator import WORDDOCX
from vuln_list import *
from smart_deduplicator import smart_deduplicate_vulnerabilities
from html_parser import HTMLParser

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

def group_vulns(group_type, plugID, vulns, vulns_rus):
    """گروه‌بندی آسیب‌پذیری‌های مشابه"""
    if not group_type in vulns.keys():
        if 'cve' in vulns[plugID]:
            cve = vulns[plugID]['cve']
        else:
            cve = ''
        if cve != '':
            vulns_rus[group_type]['cve'] = cve
        vulns_rus[group_type]['target'] = vulns[plugID]['target']
        vulns[group_type] = vulns_rus[group_type]
        del vulns[plugID]
    else:
        vulns[group_type]['target'].extend(vulns[plugID]['target'])
        if 'cve' in vulns[plugID]:
            cve = vulns[plugID]['cve']
        else:
            cve = ''
        if 'cve' in vulns[group_type] and cve != '':
            vulns[group_type]['cve'].extend(vulns[plugID]['cve'])
        elif not 'cve' in vulns[group_type] and cve != '':
            vulns[group_type]['cve'] = cve
        del vulns[plugID]
    return vulns

def process_nessus_file(nessus_file_path, template_path='Template.docx', report_mode='vuln', html_parser=None):
    """Process a .nessus file and create docx report"""
    
    print(f"\n🔄 Processing: {nessus_file_path}")
    print(f"📊 Report mode: {'Vulnerability-based' if report_mode == 'vuln' else 'IP-based'}")
    
    # خواندن فایل .nessus
    try:
        with open(nessus_file_path, 'r', encoding='utf-8') as f:
            nessus_xml_content = f.read()
    except Exception as e:
        print(f"❌ Error reading file {nessus_file_path}: {e}")
        return False
    
    # شناسه‌های آسیب‌پذیری‌های گروهی
    id_ssl_weak = ['26928', '78479', '58751', '81606', '94437', '89058', '69551']
    id_ssl_wrong = ['45411', '15901', '124410']
    id_cisco_ikev1_benigncertain = ['93736', '96802']
    id_esxi_vulns = ['123518', '118885', '111759']
    
    try:
        # پارس کردن فایل Nessus
        nessus = NESSUS(nessus_xml_content)
        vulns = nessus.parse_nessus_by_vuln()
        vulns_translated = vulns.copy()

        # ترجمه متن‌ها
        print("🔤 Translating texts...")
        for plugID in vulns.keys():
            for rusplugID in vulns_rus:
                if plugID == rusplugID:
                    vulns_translated[plugID]['pluginName'] = vulns_rus[rusplugID]['pluginName']
                    vulns_translated[plugID]['description'] = vulns_rus[rusplugID]['description']
                    vulns_translated[plugID]['solution'] = vulns_rus[rusplugID]['solution']
                    if 'see_also' in vulns_rus[rusplugID]:
                        vulns_translated[plugID]['see_also'] = vulns_rus[rusplugID]['see_also']
                    if 'severity' in vulns_rus[rusplugID]:
                        vulns_translated[plugID]['severity'] = vulns_rus[rusplugID]['severity']
                    break
                if plugID in id_ssl_weak:
                    vulns_translated = group_vulns('ssl_weak', plugID, vulns_translated, vulns_rus)
                    break
                elif plugID in id_ssl_wrong:
                    vulns_translated = group_vulns('ssl_wrong', plugID, vulns_translated, vulns_rus)
                    break
                elif plugID in id_cisco_ikev1_benigncertain:
                    vulns_translated = group_vulns('cisco_ikev1_benigncertain', plugID, vulns_translated, vulns_rus)
                    break
                elif plugID in id_esxi_vulns:
                    vulns_translated = group_vulns('esxi_vulns', plugID, vulns_translated, vulns_rus)
                    break

        # مرتب‌سازی آسیب‌پذیری‌ها
        print("📊 Sorting vulnerabilities...")
        sorted_rus_vulns = {}
        for i in sorted(vulns_translated, key=lambda i:vulns_translated[i]['severity'], reverse=True):
            sorted_rus_vulns[i] = vulns_translated[i]

        # حذف تکراری‌ها
        print("🔍 Removing duplicate vulnerabilities...")
        deduplicated_vulns = smart_deduplicate_vulnerabilities(sorted_rus_vulns)

        # تعیین مسیر خروجی
        nessus_path = Path(nessus_file_path)
        output_dir = nessus_path.parent
        base_name = nessus_path.stem
        
        if report_mode == 'ip':
            output_file = output_dir / f"{base_name}_ip_based_report_v3.docx"
        else:
            output_file = output_dir / f"{base_name}_vuln_based_report_v3.docx"

        # ایجاد گزارش با Template
        print("📄 Creating Word report...")
        docx = WORDDOCX(template_path)
        
        if report_mode == 'ip':
            # تبدیل به فرمت IP-based
            ip_based_vulns = convert_to_ip_based(deduplicated_vulns)
            docx.create_nessus_docx_ip_based(str(output_file), ip_based_vulns, html_parser)
        else:
            # حالت پیش‌فرض (vuln-based)
            docx.create_nessus_docx(str(output_file), deduplicated_vulns)

        print(f"✅ Report created: {output_file}")
        return True
        
    except Exception as e:
        print(f"❌ Error processing file {nessus_file_path}: {e}")
        return False

def main():
    """Process all .nessus files in the specified directory"""
    
    # Command line argument setup
    parser = argparse.ArgumentParser(
        description="🚀 Batch processing of Nessus files and merging with Template",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""Usage examples:
  python batch_merge_reports.py                          # Process 'report list' folder (vuln mode)
  python batch_merge_reports.py --vuln                   # Vulnerability-based report (default)
  python batch_merge_reports.py --ip                     # IP-based report
  python batch_merge_reports.py -d "naft" --ip           # Process naft folder with IP-based report
  python batch_merge_reports.py -d . -t "MyTemplate.docx" --vuln # Process current folder
  python batch_merge_reports.py -d "naft" --ip --advancedip --html-file "C:/path/to/naft esf.html" # With computer names
        """
    )
    
    parser.add_argument(
        '-d', '--directory', 
        metavar='PATH',
        type=str, 
        default='report list',
        help='Directory path for searching .nessus files (default: "report list")'
    )
    
    parser.add_argument(
        '-t', '--template',
        metavar='TEMPLATE.docx',
        type=str,
        default='Template.docx',
        help='Path to Template.docx file (default: "Template.docx")'
    )
    
    parser.add_argument(
        '-r', '--recursive',
        action='store_true',
        default=True,
        help='Recursive search in subdirectories (default: enabled)'
    )
    
    parser.add_argument(
        '--vuln',
        action='store_true',
        help='Vulnerability-based report (default) - each vulnerability gets its own table'
    )
    
    parser.add_argument(
        '--ip',
        action='store_true',
        help='IP-based report - each IP gets a separate table with all its vulnerabilities'
    )
    
    parser.add_argument(
        '--advancedip',
        action='store_true',
        help='Use computer names from HTML file'
    )
    
    parser.add_argument(
        '--html-file',
        type=str,
        help='Path to HTML file for extracting computer names'
    )
    
    args = parser.parse_args()
    
    # تعیین حالت گزارش
    if args.ip:
        report_mode = 'ip'
    else:
        report_mode = 'vuln'  # پیش‌فرض
    
    print("🚀 Starting batch processing of Nessus files...")
    print(f"📂 Search directory: {args.directory}")
    print(f"📄 Template: {args.template}")
    print(f"📊 Report mode: {'IP-based' if report_mode == 'ip' else 'Vulnerability-based'}")
    
    # بررسی و بارگذاری فایل HTML (اگر درخواست شده باشد)
    html_parser = None
    if args.advancedip:
        if not args.html_file:
            print("❌ For using --advancedip, --html-file must also be specified!")
            return
        
        html_file_path = Path(args.html_file)
        if not html_file_path.exists():
            print(f"❌ HTML file not found: {html_file_path}")
            return
        
        print(f"📄 Loading HTML file: {html_file_path}")
        html_parser = HTMLParser(str(html_file_path))
    
    # بررسی وجود پوشه
    search_dir = Path(args.directory)
    if not search_dir.exists():
        print(f"❌ Directory '{args.directory}' not found!")
        return
    
    # جستجوی فایل‌های .nessus
    if args.recursive:
        nessus_files = list(search_dir.rglob("*.nessus"))
        print(f"🔍 Recursive search in all subdirectories...")
    else:
        nessus_files = list(search_dir.glob("*.nessus"))
        print(f"🔍 Search only in main directory...")
    
    if not nessus_files:
        print(f"❌ No .nessus files found in '{args.directory}'!")
        return
    
    print(f"📁 {len(nessus_files)} .nessus files found:")
    for i, nessus_file in enumerate(nessus_files, 1):
        print(f"  {i:2d}. {nessus_file}")
    
    # بررسی وجود Template
    template_path = Path(args.template)
    if not template_path.exists():
        print(f"❌ Template file '{args.template}' not found!")
        return
    
    print(f"\n✅ Template found: {template_path}")
    
    successful = 0
    failed = 0
    
    # پردازش هر فایل
    for nessus_file in nessus_files:
        if process_nessus_file(str(nessus_file), str(template_path), report_mode, html_parser):
            successful += 1
        else:
            failed += 1
    
    print(f"\n🎉 Processing completed!")
    print(f"✅ Successful: {successful} files")
    print(f"❌ Failed: {failed} files")
    
    if successful > 0:
        print(f"\n📋 Generated files:")
        for nessus_file in nessus_files:
            nessus_path = Path(nessus_file)
            output_dir = nessus_path.parent
            base_name = nessus_path.stem
            final_file = output_dir / f"{base_name}_merged_report_final.docx"
            if final_file.exists():
                print(f"  ✅ {final_file}")

if __name__ == "__main__":
    main()

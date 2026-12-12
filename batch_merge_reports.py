#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import copy
from pathlib import Path

from doc_Creator import WORDDOCX
from html_parser import HTMLParser
from nessus_parser import NESSUS
from smart_deduplicator import smart_deduplicate_vulnerabilities
from translator import apply_translations
from vuln_list import vulns_rus

BASE_DIR = Path(__file__).resolve().parent

_GROUP_RULES = {
    'ssl_weak': {'26928', '78479', '58751', '81606', '94437', '89058', '69551'},
    'ssl_wrong': {'45411', '15901', '124410'},
    'cisco_ikev1_benigncertain': {'93736', '96802'},
    'esxi_vulns': {'123518', '118885', '111759'},
}
_PLUGIN_TO_GROUP = {
    pid: group_name
    for group_name, pids in _GROUP_RULES.items()
    for pid in pids
}


def convert_to_ip_based(vulns):
    """Group vulnerabilities by IP address and sort each host's findings by severity."""
    ip_based = {}

    for plugin_id, vuln in vulns.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]

        for target in targets:
            ip = target.split(':')[0] if ':' in target else target

            if ip not in ip_based:
                ip_based[ip] = {
                    'ip': ip,
                    'vulnerabilities': []
                }

            vuln_copy = copy.deepcopy(vuln)
            vuln_copy['plugin_id'] = plugin_id
            ip_based[ip]['vulnerabilities'].append(vuln_copy)

    for ip_data in ip_based.values():
        ip_data['vulnerabilities'].sort(
            key=lambda x: int(x.get('severity', '0') or 0),
            reverse=True,
        )

    return ip_based


def group_vulns(group_type, plug_id, vulns, translations_db):
    """Group related plugins into a single summary entry without mutating the source DB."""
    src = vulns[plug_id]
    src_targets = list(src.get('target', []))
    src_cve = src.get('cve', [])
    if isinstance(src_cve, str):
        src_cve = [src_cve] if src_cve else []
    else:
        src_cve = list(src_cve)

    src_outputs = list(src.get('plugin_output', [])) if isinstance(src.get('plugin_output'), list) else (
        [src['plugin_output']] if src.get('plugin_output') else []
    )

    if group_type not in vulns:
        grouped = copy.deepcopy(translations_db[group_type])
        grouped['target'] = src_targets
        if src_cve:
            grouped['cve'] = src_cve
        if src_outputs:
            grouped['plugin_output'] = src_outputs
        grouped['_orig_pluginName'] = src.get('_orig_pluginName', src.get('pluginName', ''))
        grouped['_orig_description'] = src.get('_orig_description', src.get('description', ''))
        vulns[group_type] = grouped
    else:
        existing = vulns[group_type]
        for t in src_targets:
            if t not in existing['target']:
                existing['target'].append(t)
        if src_cve:
            existing_cve = existing.get('cve', [])
            if isinstance(existing_cve, str):
                existing_cve = [existing_cve] if existing_cve else []
            for c in src_cve:
                if c not in existing_cve:
                    existing_cve.append(c)
            existing['cve'] = existing_cve
        if src_outputs:
            existing.setdefault('plugin_output', [])
            for out in src_outputs:
                if out not in existing['plugin_output']:
                    existing['plugin_output'].append(out)

    del vulns[plug_id]
    return vulns


def _resolve_template_path(template_path):
    p = Path(template_path)
    if p.exists():
        return str(p)
    fallback = BASE_DIR / template_path
    if fallback.exists():
        return str(fallback)
    default_tpl = BASE_DIR / 'Template.docx'
    if default_tpl.exists():
        return str(default_tpl)
    return str(p)


def process_nessus_file(
    nessus_file_path,
    template_path='Template.docx',
    report_mode='vuln',
    html_parser=None,
    output_path=None,
    auto_translate=True,
    deduplicate=True,
):
    """Process a .nessus file and create a Persian docx report."""
    print(f"\n🔄 Processing: {nessus_file_path}")
    print(f"📊 Report mode: {'Vulnerability-based' if report_mode == 'vuln' else 'IP-based'}")

    try:
        with open(nessus_file_path, 'r', encoding='utf-8', errors='replace') as f:
            nessus_xml_content = f.read()
    except Exception as e:
        print(f"❌ Error reading file {nessus_file_path}: {e}")
        return False

    resolved_template = _resolve_template_path(template_path)

    try:
        nessus = NESSUS(nessus_xml_content)
        vulns = nessus.parse_nessus_by_vuln()
        vulns_translated = copy.deepcopy(vulns)

        # Preserve original English text for accurate service matching during deduplication
        for v in vulns_translated.values():
            v['_orig_pluginName'] = v.get('pluginName', '')
            v['_orig_description'] = v.get('description', '')

        # Group related plugin families prior to translation
        for plug_id in list(vulns_translated.keys()):
            group_type = _PLUGIN_TO_GROUP.get(plug_id)
            if group_type and group_type in vulns_rus:
                vulns_translated = group_vulns(group_type, plug_id, vulns_translated, vulns_rus)

        print("🔤 Translating texts...")
        apply_translations(vulns_translated, auto_translate=auto_translate, skip_info=True)

        print("📊 Sorting vulnerabilities...")
        sorted_rus_vulns = dict(
            sorted(
                vulns_translated.items(),
                key=lambda item: int(item[1].get('severity', '0') or 0),
                reverse=True,
            )
        )

        if deduplicate:
            print("🔍 Removing duplicate vulnerabilities...")
            final_vulns = smart_deduplicate_vulnerabilities(sorted_rus_vulns)
        else:
            final_vulns = sorted_rus_vulns

        if output_path:
            output_file = Path(output_path)
            output_file.parent.mkdir(parents=True, exist_ok=True)
        else:
            nessus_path = Path(nessus_file_path)
            output_dir = nessus_path.parent
            base_name = nessus_path.stem
            if report_mode == 'ip':
                output_file = output_dir / f"{base_name}_ip_based_report_v3.docx"
            else:
                output_file = output_dir / f"{base_name}_vuln_based_report_v3.docx"

        print("📄 Creating Word report...")
        docx = WORDDOCX(resolved_template)

        if report_mode == 'ip':
            ip_based_vulns = convert_to_ip_based(final_vulns)
            docx.create_nessus_docx_ip_based(str(output_file), ip_based_vulns, html_parser)
        else:
            docx.create_nessus_docx(str(output_file), final_vulns)

        print(f"✅ Report created: {output_file}")
        return str(output_file)

    except Exception as e:
        print(f"❌ Error processing file {nessus_file_path}: {e}")
        return False


def main():
    """Process all .nessus files in the specified directory."""
    parser = argparse.ArgumentParser(
        description="🚀 Batch processing of Nessus files and merging with Template",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""Usage examples:
  python batch_merge_reports.py                          # Process 'report list' folder (vuln mode)
  python batch_merge_reports.py --vuln                   # Vulnerability-based report (default)
  python batch_merge_reports.py --ip                     # IP-based report
  python batch_merge_reports.py -d "scans" --ip          # Process scans folder with IP-based report
  python batch_merge_reports.py -d . -t "MyTemplate.docx" --vuln # Process current folder
  python batch_merge_reports.py -d "scans" --ip --advancedip --html-file "C:/path/to/hosts.html"
        """,
    )

    parser.add_argument(
        '-d', '--directory',
        metavar='PATH',
        type=str,
        default='report list',
        help='Directory path for searching .nessus files (default: "report list")',
    )
    parser.add_argument(
        '-t', '--template',
        metavar='TEMPLATE.docx',
        type=str,
        default='Template.docx',
        help='Path to Template.docx file (default: "Template.docx")',
    )
    parser.add_argument(
        '-r', '--recursive',
        action='store_true',
        default=True,
        help='Recursive search in subdirectories (default: enabled)',
    )
    parser.add_argument(
        '--vuln',
        action='store_true',
        help='Vulnerability-based report (default) - each vulnerability gets its own table',
    )
    parser.add_argument(
        '--ip',
        action='store_true',
        help='IP-based report - each IP gets a separate table with all its vulnerabilities',
    )
    parser.add_argument(
        '--advancedip',
        action='store_true',
        help='Use computer names from HTML file',
    )
    parser.add_argument(
        '--html-file',
        type=str,
        help='Path to HTML file for extracting computer names',
    )
    parser.add_argument(
        '--no-translate',
        action='store_true',
        help='Disable online auto-translation for plugins outside the local database',
    )
    parser.add_argument(
        '--no-dedup',
        action='store_true',
        help='Disable smart deduplication',
    )

    args = parser.parse_args()
    report_mode = 'ip' if args.ip else 'vuln'

    print("🚀 Starting batch processing of Nessus files...")
    print(f"📂 Search directory: {args.directory}")
    print(f"📄 Template: {args.template}")
    print(f"📊 Report mode: {'IP-based' if report_mode == 'ip' else 'Vulnerability-based'}")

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

    search_dir = Path(args.directory)
    if not search_dir.exists():
        print(f"❌ Directory '{args.directory}' not found!")
        return

    if args.recursive:
        nessus_files = list(search_dir.rglob("*.nessus"))
        print("🔍 Recursive search in all subdirectories...")
    else:
        nessus_files = list(search_dir.glob("*.nessus"))
        print("🔍 Search only in main directory...")

    if not nessus_files:
        print(f"❌ No .nessus files found in '{args.directory}'!")
        return

    print(f"📁 {len(nessus_files)} .nessus files found:")
    for i, nessus_file in enumerate(nessus_files, 1):
        print(f"  {i:2d}. {nessus_file}")

    resolved_template = Path(_resolve_template_path(args.template))
    if not resolved_template.exists():
        print(f"❌ Template file '{args.template}' not found!")
        return

    print(f"\n✅ Template found: {resolved_template}")

    generated_files = []
    failed = 0

    for nessus_file in nessus_files:
        res = process_nessus_file(
            str(nessus_file),
            str(resolved_template),
            report_mode=report_mode,
            html_parser=html_parser,
            auto_translate=not args.no_translate,
            deduplicate=not args.no_dedup,
        )
        if res:
            generated_files.append(res)
        else:
            failed += 1

    print("\n🎉 Processing completed!")
    print(f"✅ Successful: {len(generated_files)} files")
    print(f"❌ Failed: {failed} files")

    if generated_files:
        print("\n📋 Generated files:")
        for gen_path in generated_files:
            print(f"  ✅ {gen_path}")


if __name__ == "__main__":
    main()

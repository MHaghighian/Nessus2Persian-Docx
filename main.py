#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import copy
from pathlib import Path

from doc_Creator import WORDDOCX
from nessus_parser import NESSUS
from translator import apply_translations
from vuln_list import vulns_rus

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


def group_vulns(group_type, plug_id, vulns, translations_db):
    src = vulns[plug_id]
    src_targets = list(src.get('target', []))
    src_cve = src.get('cve', [])
    if isinstance(src_cve, str):
        src_cve = [src_cve] if src_cve else []
    else:
        src_cve = list(src_cve)

    if group_type not in vulns:
        grouped = copy.deepcopy(translations_db[group_type])
        grouped['target'] = src_targets
        if src_cve:
            grouped['cve'] = src_cve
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

    del vulns[plug_id]
    return vulns


def main():
    parser = argparse.ArgumentParser(
        description="Nessus report parser",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="Example: python main.py -i report.nessus -o output.docx -t Template.docx",
    )
    parser.add_argument('-i', '--input', metavar='report.nessus', type=str, required=True, help="Input nessus file")
    parser.add_argument('-o', '--output', metavar='output.docx', type=str, required=True, help="Output report file")
    parser.add_argument('-t', '--template', metavar='Template.docx', type=str, default='Template.docx', help="Template of report file")
    parser.add_argument('--no-translate', action='store_true', help="Disable online auto-translation")
    args = parser.parse_args()

    if not args.input.strip() or not args.output.strip():
        print("Input and output filenames cannot be empty")
        return

    template_path = Path(args.template)
    if not template_path.exists():
        fallback = Path(__file__).resolve().parent / args.template
        if fallback.exists():
            template_path = fallback

    with open(args.input, 'r', encoding='utf-8', errors='replace') as f:
        nessus_xml_content = f.read()

    docx = WORDDOCX(str(template_path))

    print("(*) Nessus file processing")
    nessus = NESSUS(nessus_xml_content)
    print("(*) Nessus file parsing")
    vulns = nessus.parse_nessus_by_vuln()
    vulns_translated = copy.deepcopy(vulns)

    print("(*) Text translation")
    for plug_id in list(vulns_translated.keys()):
        group_type = _PLUGIN_TO_GROUP.get(plug_id)
        if group_type and group_type in vulns_rus:
            vulns_translated = group_vulns(group_type, plug_id, vulns_translated, vulns_rus)

    apply_translations(vulns_translated, auto_translate=not args.no_translate, skip_info=True)

    print("(*) Vulns sorting")
    sorted_rus_vulns = dict(
        sorted(
            vulns_translated.items(),
            key=lambda item: int(item[1].get('severity', '0') or 0),
            reverse=True,
        )
    )

    print("(*) Document creating")
    docx.create_nessus_docx(args.output, sorted_rus_vulns)


if __name__ == "__main__":
    main()

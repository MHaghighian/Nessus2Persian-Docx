import os
import shutil
import tempfile
from pathlib import Path
from openpyxl import load_workbook


def count_severity_levels(vulns):
    """Count unique affected IPs per severity level (excluding Informational)."""
    severity_map = {'1': 'کم', '2': 'معمولی', '3': 'بالا', '4': 'بحرانی'}
    severity_counts = {'کم': 0, 'معمولی': 0, 'بالا': 0, 'بحرانی': 0}

    for vuln in vulns.values():
        severity = str(vuln.get("severity", "")).strip()
        severity_name = severity_map.get(severity)
        if not severity_name:
            continue

        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]

        unique_ips = set()
        for target in targets:
            ip = target.split(':')[0] if ':' in target else target
            if ip:
                unique_ips.add(ip)

        severity_counts[severity_name] += len(unique_ips)

    return severity_counts


def update_embedded_excel_in_docx(docx_path, updated_counts, in_place=True):
    """Update the embedded Excel chart workbook inside a generated DOCX file."""
    docx_path = str(docx_path)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_docx = os.path.join(tmpdir, "unzipped_docx")
        shutil.unpack_archive(docx_path, tmp_docx, 'zip')

        embeddings_dir = Path(tmp_docx) / "word" / "embeddings"
        embedded_excel_path = embeddings_dir / "Microsoft_Excel_Worksheet.xlsx"
        if not embedded_excel_path.exists() and embeddings_dir.exists():
            xlsx_files = sorted(embeddings_dir.glob("*.xlsx"))
            if xlsx_files:
                embedded_excel_path = xlsx_files[0]

        if not embedded_excel_path.exists():
            print("⚠️ No embedded Excel chart found in template; skipping chart update.")
            return docx_path

        wb = load_workbook(embedded_excel_path)
        sheet = wb.active

        for row in sheet.iter_rows(min_row=2, max_col=2):
            label_cell, value_cell = row[0], row[1]
            label = label_cell.value
            if label in updated_counts:
                value_cell.value = updated_counts[label]

        wb.save(embedded_excel_path)

        base_zip = os.path.join(tmpdir, "repacked")
        archive_path = shutil.make_archive(base_zip, 'zip', tmp_docx)

        target_path = docx_path if in_place else docx_path.replace(".docx", "_final.docx")
        shutil.move(archive_path, target_path)

        print(f"📊 Chart updated and saved: {target_path}")
        return target_path

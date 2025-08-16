import zipfile
import shutil
import tempfile
from openpyxl import load_workbook
from collections import Counter

def count_severity_levels(vulns):
    severity_map = {'1': 'کم', '2': 'معمولی', '3': 'بالا', '4': 'بحرانی'}
    
    # شمارش بر اساس تعداد IP ها، نه تعداد انواع آسیب‌پذیری‌ها
    severity_counts = {'کم': 0, 'معمولی': 0, 'بالا': 0, 'بحرانی': 0}
    
    for vuln in vulns.values():
        severity = vuln.get("severity", "")
        severity_name = severity_map.get(severity, "")
        
        # شمارش تعداد IP هایی که این آسیب‌پذیری را دارند
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]
        
        # شمارش IP های منحصر به فرد
        unique_ips = set()
        for target in targets:
            if ':' in target:
                ip = target.split(':')[0]
            else:
                ip = target
            unique_ips.add(ip)
        
        # اضافه کردن تعداد IP ها به شمارنده
        severity_counts[severity_name] += len(unique_ips)
    
    return severity_counts

def update_embedded_excel_in_docx(docx_path, updated_counts):
    # فایل Word به صورت فایل zip باز می‌شود
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_docx = f"{tmpdir}/unzipped_docx"
        shutil.unpack_archive(docx_path, tmp_docx, 'zip')

        embedded_excel_path = f"{tmp_docx}/word/embeddings/Microsoft_Excel_Worksheet.xlsx"
        wb = load_workbook(embedded_excel_path)
        sheet = wb.active  # معمولاً چارت در شیت اول است

        # فرض: داده‌ها از ردیف 2 به بعد هستند: A: label, B: value
        for row in sheet.iter_rows(min_row=2, max_col=2):
            label_cell = row[0]
            value_cell = row[1]
            label = label_cell.value
            if label in updated_counts:
                value_cell.value = updated_counts[label]

        wb.save(embedded_excel_path)

        # ساخت فایل جدید Word از فولدر zipشده
        new_docx_path = docx_path.replace(".docx", "_final.docx")
        shutil.make_archive(new_docx_path.replace(".docx", ""), 'zip', tmp_docx)
        shutil.move(new_docx_path.replace(".docx", ".zip"), new_docx_path)

        print(f"📊 چارت به‌روزرسانی شد و فایل جدید ذخیره شد: {new_docx_path}")

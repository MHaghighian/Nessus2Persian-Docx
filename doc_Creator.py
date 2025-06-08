#!/usr/bin/env python3
from docx import Document
from docx.table import _Cell
from docx.shared import Mm, Pt, RGBColor
from docx.enum.text import WD_LINE_SPACING, WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from progress.bar import FillingSquaresBar
from charteditor import count_severity_levels, update_embedded_excel_in_docx

class WORDDOCX:
    def __init__(self, template_filename=None):
        if template_filename:
            self.doc = Document(template_filename)
        else:
            self.doc = Document()

    def set_cell_borders(self, cell: _Cell):
        tc = cell._tc
        tcPr = tc.get_or_add_tcPr()
        borders = OxmlElement('w:tcBorders')
        for border_name in ['top', 'left', 'bottom', 'right']:
            border = OxmlElement(f'w:{border_name}')
            border.set(qn('w:val'), 'single')
            border.set(qn('w:sz'), '8')
            border.set(qn('w:space'), '0')
            border.set(qn('w:color'), 'auto')
            borders.append(border)
        tcPr.append(borders)

    def set_table_rtl(self, table):
        tbl = table._tbl
        tblPr = tbl.tblPr
        if tblPr is None:
            tblPr = OxmlElement('w:tblPr')
            tbl.insert(0, tblPr)

        bidi = tblPr.find(qn('w:bidiVisual'))
        if bidi is None:
            bidi = OxmlElement('w:bidiVisual')
            bidi.set(qn('w:val'), '1')
            tblPr.append(bidi)

    def set_paragraph_rtl(self, paragraph):
        p = paragraph._p
        pPr = p.get_or_add_pPr()
        bidi = OxmlElement('w:bidi')
        bidi.set(qn('w:val'), '1')
        pPr.append(bidi)

    def add_vuln_table(self, vuln):
        pluginName = vuln.get('pluginName', '')
        title_para = self.doc.add_paragraph(pluginName, style='Heading 2')
        title_para.alignment = WD_ALIGN_PARAGRAPH.LEFT
        self.set_paragraph_rtl(title_para)

        run = title_para.runs[0]
        run.bold = True
        run.font.name = 'B Nazanin'
        run.font.size = Pt(12)
        run.font.color.rgb = RGBColor(0x00, 0x6E, 0xC1)

        table = self.doc.add_table(rows=0, cols=2)
        table.autofit = False
        self.set_table_rtl(table)

        col_widths_mm = [45, 130]

        def add_row(label, value, highlight=False, gray_background=False):
            row = table.add_row()
            row.cells[0].text = label
            row.cells[1].text = str(value)

            for i, cell in enumerate(row.cells):
                p = cell.paragraphs[0]
                fmt = p.paragraph_format
                fmt.first_line_indent = Mm(0)
                fmt.left_indent = Mm(0)
                fmt.right_indent = Mm(0)
                fmt.space_before = Pt(1)
                fmt.space_after = Pt(1)
                fmt.line_spacing_rule = WD_LINE_SPACING.MULTIPLE
                fmt.line_spacing = 1.5
                p.alignment = WD_ALIGN_PARAGRAPH.RIGHT

                if p.runs:
                    run = p.runs[0]
                else:
                    run = p.add_run()
                run.font.name = 'B Nazanin'
                run.font.size = Pt(11)
                run.bold = True if i == 0 else False

                self.set_cell_borders(cell)
                cell.width = Mm(col_widths_mm[i])

                if highlight and i in [0, 1]:
                    shading = OxmlElement('w:shd')
                    shading.set(qn('w:fill'), highlight)
                    cell._tc.get_or_add_tcPr().append(shading)
                elif gray_background and i == 0:
                    shading = OxmlElement('w:shd')
                    shading.set(qn('w:fill'), 'D9D9D9')
                    cell._tc.get_or_add_tcPr().append(shading)

        severity_map = {'1': 'کم', '2': 'معمولی', '3': 'بالا', '4': 'بحرانی'}
        severity_color_map = {
            'بحرانی': 'C00000',
            'بالا': 'FF0000',
            'معمولی': 'FFA500',
            'کم': 'FFFF00'
        }

        severity_key = vuln.get('severity', '')
        severity = severity_map.get(severity_key, severity_key)
        severity_color = severity_color_map.get(severity, None)

        cve = vuln.get('cve', '')
        if isinstance(cve, list):
            cve = ', '.join(cve)

        descr = vuln.get('description', '')
        solution = vuln.get('solution', '')
        targets = vuln.get('target', '')
        if isinstance(targets, list):
            targets = ', '.join(targets)

        add_row("درجه حساسیت", severity, highlight=severity_color)
        add_row("CVE", cve, gray_background=True)
        add_row("توضیحات", descr, gray_background=True)
        add_row("پیشنهادات", solution, gray_background=True)
        add_row("اهداف", targets, gray_background=True)

        self.doc.add_paragraph('')

    def load_placeholders(self, config_file="placeholders.cfg"):
        placeholders = {}
        try:
            with open(config_file, "r", encoding="utf-8") as f:
                for line in f:
                    if ":" in line:
                        key, value = line.strip().split(":", 1)
                        placeholders[key.strip()] = value.strip()
        except Exception as e:
            print(f"[!] Failed to load placeholders: {e}")
        return placeholders

    def replace_placeholders(self, replacements: dict):
        for p in self.doc.paragraphs:
            for key, value in replacements.items():
                if key in p.text:
                    for run in p.runs:
                        run.text = run.text.replace(key, value)

        for table in self.doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    for paragraph in cell.paragraphs:
                        for run in paragraph.runs:
                            for key, value in replacements.items():
                                run.text = run.text.replace(key, value)

    def create_nessus_docx(self, report_filename, vulns):
        bar = FillingSquaresBar('Please Wait ', max=len(vulns),
                                suffix='%(index)d/%(max)d [%(elapsed)ds / %(eta)ds]')
        for v in vulns.values():
            if v.get('severity', '0') == '0':
                continue
            self.add_vuln_table(v)
            bar.next()
        bar.finish()

        # جایگزینی متغیرها
        replacements = self.load_placeholders()
        self.replace_placeholders(replacements)

        self.doc.save(report_filename)

        # مرحله 2: بروزرسانی چارت
        severity_counts = count_severity_levels(vulns)
        update_embedded_excel_in_docx(report_filename, severity_counts)

        print(f"\n✅ فایل Word با چارت بروزرسانی‌شده ذخیره شد.")

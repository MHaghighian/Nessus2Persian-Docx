#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from pathlib import Path
from docx import Document
from docx.table import _Cell
from docx.shared import Mm, Pt, RGBColor
from docx.enum.text import WD_LINE_SPACING, WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from charteditor import count_severity_levels, update_embedded_excel_in_docx

try:
    from progress.bar import FillingSquaresBar
except ImportError:
    class FillingSquaresBar:
        """Fallback progress bar when 'progress' package is not installed."""
        def __init__(self, message='', max=100, suffix=''):
            self.message = message
            self.max = max
            self.index = 0

        def next(self):
            self.index += 1

        def finish(self):
            pass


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

    def set_paragraph_rtl(self, paragraph, rtl: bool = True):
        p = paragraph._p
        pPr = p.get_or_add_pPr()
        bidi = pPr.find(qn('w:bidi'))
        if bidi is None:
            bidi = OxmlElement('w:bidi')
            pPr.append(bidi)
        bidi.set(qn('w:val'), '1' if rtl else '0')

    def set_run_font(self, run, font_name: str, size_pt: int, bold: bool = False, rtl: bool = True, color_rgb: RGBColor = None):
        run.bold = bold
        run.font.name = font_name
        run.font.size = Pt(size_pt)
        if color_rgb is not None:
            run.font.color.rgb = color_rgb

        rPr = run._r.get_or_add_rPr()
        rFonts = rPr.find(qn('w:rFonts'))
        if rFonts is None:
            rFonts = OxmlElement('w:rFonts')
            rPr.insert(0, rFonts)
        rFonts.set(qn('w:ascii'), font_name)
        rFonts.set(qn('w:hAnsi'), font_name)
        rFonts.set(qn('w:cs'), font_name)

        r_rtl = rPr.find(qn('w:rtl'))
        if rtl:
            if r_rtl is None:
                r_rtl = OxmlElement('w:rtl')
                rPr.append(r_rtl)
            r_rtl.set(qn('w:val'), '1')
        elif r_rtl is not None:
            rPr.remove(r_rtl)

    def _set_cell_shading(self, cell: _Cell, fill_hex: str):
        shading = OxmlElement('w:shd')
        shading.set(qn('w:fill'), fill_hex)
        cell._tc.get_or_add_tcPr().append(shading)

    def add_vuln_table(self, vuln):
        plugin_name = str(vuln.get('pluginName', '') or '').strip() or 'آسیب‌پذیری بدون عنوان'
        title_para = self.doc.add_paragraph(plugin_name, style='Heading 2')
        title_para.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        self.set_paragraph_rtl(title_para, rtl=True)

        run = title_para.runs[0] if title_para.runs else title_para.add_run(plugin_name)
        self.set_run_font(run, 'Tahoma', 12, bold=True, rtl=True, color_rgb=RGBColor(0x00, 0x6E, 0xC1))

        table = self.doc.add_table(rows=0, cols=2)
        table.autofit = False
        self.set_table_rtl(table)

        col_widths_mm = [45, 130]

        def add_row(label, value, highlight=None, text_color=None, gray_background=False, is_plugin_output=False, ltr_value=False):
            row = table.add_row()
            row.cells[0].text = str(label)
            row.cells[1].text = str(value)

            for i, cell in enumerate(row.cells):
                p = cell.paragraphs[0]
                fmt = p.paragraph_format
                fmt.first_line_indent = Mm(0)
                fmt.left_indent = Mm(0)
                fmt.right_indent = Mm(0)

                if is_plugin_output:
                    fmt.space_before = Pt(0)
                    fmt.space_after = Pt(0)
                    fmt.line_spacing_rule = WD_LINE_SPACING.SINGLE
                    fmt.line_spacing = 1.0
                else:
                    fmt.space_before = Pt(1)
                    fmt.space_after = Pt(1)
                    fmt.line_spacing_rule = WD_LINE_SPACING.MULTIPLE
                    fmt.line_spacing = 1.35

                is_ltr_cell = (i == 1 and (is_plugin_output or ltr_value))
                if is_ltr_cell:
                    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
                    self.set_paragraph_rtl(p, rtl=False)
                else:
                    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
                    self.set_paragraph_rtl(p, rtl=True)

                run = p.runs[0] if p.runs else p.add_run()
                font_name = 'Consolas' if (is_plugin_output and i == 1) else 'B Nazanin'
                font_size = 9 if (is_plugin_output and i == 1) else 11
                cell_text_color = text_color if (highlight and i in (0, 1) and text_color) else None
                self.set_run_font(
                    run,
                    font_name=font_name,
                    size_pt=font_size,
                    bold=(i == 0 or (highlight is not None and i == 1)),
                    rtl=not is_ltr_cell,
                    color_rgb=cell_text_color,
                )

                self.set_cell_borders(cell)
                cell.width = Mm(col_widths_mm[i])

                if highlight and i in (0, 1):
                    self._set_cell_shading(cell, highlight)
                elif gray_background and i == 0:
                    self._set_cell_shading(cell, 'D9D9D9')

        severity_map = {'0': 'اطلاعاتی', '1': 'کم', '2': 'معمولی', '3': 'بالا', '4': 'بحرانی'}
        severity_styles = {
            '4': ('8B0000', RGBColor(0xFF, 0xFF, 0xFF)),
            '3': ('DC143C', RGBColor(0xFF, 0xFF, 0xFF)),
            '2': ('FF8C00', RGBColor(0xFF, 0xFF, 0xFF)),
            '1': ('FFD700', RGBColor(0x00, 0x00, 0x00)),
            '0': ('007ACC', RGBColor(0xFF, 0xFF, 0xFF)),
        }

        severity_key = str(vuln.get('severity', '0')).strip()
        severity = severity_map.get(severity_key, severity_key)
        severity_color, severity_text_color = severity_styles.get(
            severity_key, ('007ACC', RGBColor(0xFF, 0xFF, 0xFF))
        )

        cve = vuln.get('cve', '')
        if isinstance(cve, list):
            cve = ', '.join(str(c) for c in cve if c)

        descr = vuln.get('description', '')
        solution = vuln.get('solution', '')
        targets = vuln.get('target', '')
        if isinstance(targets, list):
            targets = ', '.join(str(t) for t in targets if t)

        add_row("درجه حساسیت", severity, highlight=severity_color, text_color=severity_text_color)
        add_row("CVE", cve or "-", gray_background=True, ltr_value=bool(cve))
        add_row("توضیحات", descr, gray_background=True)
        add_row("پیشنهادات", solution, gray_background=True)
        add_row("اهداف", targets, gray_background=True, ltr_value=True)

        plugin_output = vuln.get('plugin_output', '')
        if plugin_output:
            if isinstance(plugin_output, list):
                flat_outputs = []
                for item in plugin_output:
                    if isinstance(item, list):
                        flat_outputs.extend(str(sub) for sub in item if sub)
                    elif item:
                        flat_outputs.append(str(item))
                plugin_output_text = '\n\n'.join(flat_outputs)
            else:
                plugin_output_text = str(plugin_output)

            plugin_output_text = plugin_output_text.replace('\\n', '\n').strip()
            if plugin_output_text:
                add_row("Plugin Output", plugin_output_text, gray_background=True, is_plugin_output=True)
            else:
                add_row("Plugin Output", "اطلاعات خروجی پلاگین در این اسکن موجود نیست", gray_background=True, is_plugin_output=False)
        else:
            add_row("Plugin Output", "اطلاعات خروجی پلاگین در این اسکن موجود نیست", gray_background=True, is_plugin_output=False)

        self.doc.add_paragraph('')

    def load_placeholders(self, config_file="placeholders.cfg"):
        placeholders = {}
        cfg_path = Path(config_file)
        if not cfg_path.exists():
            cfg_path = Path(__file__).resolve().parent / config_file
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                for line in f:
                    if ":" in line:
                        key, value = line.strip().split(":", 1)
                        placeholders[key.strip()] = value.strip()
        except Exception as e:
            print(f"[!] Failed to load placeholders: {e}")
        return placeholders

    def _replace_in_paragraph(self, paragraph, replacements: dict):
        full_text = paragraph.text
        if not any(k in full_text for k in replacements):
            return
        # تلاش اول: جایگزینی در سطح run برای حفظ استایل مجزا
        for run in paragraph.runs:
            for key, value in replacements.items():
                if key in run.text:
                    run.text = run.text.replace(key, value)
        # اگر placeholder بین چند run شکسته شده بود، در کل متن پاراگراف جایگزین کن
        if any(k in paragraph.text for k in replacements):
            updated = paragraph.text
            for key, value in replacements.items():
                updated = updated.replace(key, value)
            if paragraph.runs:
                paragraph.runs[0].text = updated
                for run in paragraph.runs[1:]:
                    run.text = ""
            else:
                paragraph.text = updated

    def replace_placeholders(self, replacements: dict):
        if not replacements:
            return
        for p in self.doc.paragraphs:
            self._replace_in_paragraph(p, replacements)

        for table in self.doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    for paragraph in cell.paragraphs:
                        self._replace_in_paragraph(paragraph, replacements)

    def create_nessus_docx(self, report_filename, vulns):
        self.doc.add_page_break()

        title_para = self.doc.add_paragraph('گزارش آسیب‌پذیری‌های شناسایی شده', style='Heading 1')
        title_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        self.set_paragraph_rtl(title_para, rtl=True)

        run = title_para.runs[0]
        self.set_run_font(run, 'B Nazanin', 16, bold=True, rtl=True, color_rgb=RGBColor(0x00, 0x6E, 0xC1))

        self.doc.add_paragraph('')

        bar = FillingSquaresBar('Please Wait ', max=max(1, len(vulns)),
                                suffix='%(index)d/%(max)d [%(elapsed)ds / %(eta)ds]')
        for v in vulns.values():
            if str(v.get('severity', '0')) == '0':
                bar.next()
                continue
            self.add_vuln_table(v)
            bar.next()
        bar.finish()

        replacements = self.load_placeholders()
        self.replace_placeholders(replacements)

        self.doc.save(report_filename)

        severity_counts = count_severity_levels(vulns)
        update_embedded_excel_in_docx(report_filename, severity_counts, in_place=True)

        print("\n✅ Word file with updated chart saved.")

    def add_ip_table(self, ip_data, computer_name=""):
        """اضافه کردن جدول برای یک IP با تمام آسیب‌پذیری‌هایش"""
        ip = ip_data['ip']
        vulnerabilities = [v for v in ip_data['vulnerabilities'] if str(v.get('severity', '0')) != '0']
        if not vulnerabilities:
            return

        if computer_name:
            title_text = f'\u202Bآدرس شبکه : {ip} - {computer_name}\u202C'
        else:
            title_text = f'\u202Bآدرس شبکه : {ip}\u202C'

        title_para = self.doc.add_paragraph(title_text, style='Heading 2')
        title_para.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        self.set_paragraph_rtl(title_para, rtl=True)

        run = title_para.runs[0]
        self.set_run_font(run, 'Tahoma', 14, bold=True, rtl=True, color_rgb=RGBColor(0x00, 0x6E, 0xC1))

        info_para = self.doc.add_paragraph(f'تعداد آسیب‌پذیری‌ها: {len(vulnerabilities)}')
        info_para.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        self.set_paragraph_rtl(info_para, rtl=True)
        self.set_run_font(info_para.runs[0], 'B Nazanin', 11, bold=False, rtl=True)

        self.doc.add_paragraph('')

        table = self.doc.add_table(rows=0, cols=4)
        table.autofit = False
        self.set_table_rtl(table)

        col_widths_mm = [35, 55, 35, 45]

        header_row = table.add_row()
        headers = ['Plugin ID', 'نام آسیب‌پذیری', 'درجه حساسیت', 'CVE']
        for i, header in enumerate(headers):
            cell = header_row.cells[i]
            cell.text = header
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            self.set_paragraph_rtl(p, rtl=(i in (1, 2)))
            self.set_run_font(
                p.runs[0],
                'B Nazanin',
                10,
                bold=True,
                rtl=(i in (1, 2)),
                color_rgb=RGBColor(0x2F, 0x2F, 0x2F),
            )
            self.set_cell_borders(cell)
            cell.width = Mm(col_widths_mm[i])
            self._set_cell_shading(cell, 'F5F5F5')

        severity_map = {'0': 'اطلاعاتی', '1': 'کم', '2': 'متوسط', '3': 'زیاد', '4': 'بحرانی'}
        severity_styles = {
            '4': ('8B0000', RGBColor(0xFF, 0xFF, 0xFF)),
            '3': ('DC143C', RGBColor(0xFF, 0xFF, 0xFF)),
            '2': ('FF8C00', RGBColor(0xFF, 0xFF, 0xFF)),
            '1': ('FFD700', RGBColor(0x00, 0x00, 0x00)),
            '0': ('007ACC', RGBColor(0xFF, 0xFF, 0xFF)),
        }

        for vuln in vulnerabilities:
            row = table.add_row()

            plugin_id = vuln.get('plugin_id', '')
            row.cells[0].text = str(plugin_id)
            row.cells[1].text = str(vuln.get('pluginName', ''))

            severity_key = str(vuln.get('severity', '0')).strip()
            row.cells[2].text = severity_map.get(severity_key, severity_key)

            cve = vuln.get('cve', '')
            if isinstance(cve, list):
                cve = ', '.join(str(c) for c in cve if c)
            row.cells[3].text = cve or '-'

            for i, cell in enumerate(row.cells):
                p = cell.paragraphs[0]
                run = p.runs[0] if p.runs else p.add_run()
                self.set_cell_borders(cell)
                cell.width = Mm(col_widths_mm[i])

                if i == 0:
                    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    self.set_paragraph_rtl(p, rtl=False)
                    self.set_run_font(run, 'B Nazanin', 9, bold=False, rtl=False, color_rgb=RGBColor(0x40, 0x40, 0x40))
                    self._set_cell_shading(cell, 'D3D3D3')
                elif i == 1:
                    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
                    self.set_paragraph_rtl(p, rtl=True)
                    self.set_run_font(run, 'B Nazanin', 9, bold=False, rtl=True)
                elif i == 2:
                    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    self.set_paragraph_rtl(p, rtl=True)
                    bg_hex, fg_rgb = severity_styles.get(severity_key, ('007ACC', RGBColor(0xFF, 0xFF, 0xFF)))
                    self.set_run_font(run, 'B Nazanin', 9, bold=(severity_key in ('1', '2', '3', '4')), rtl=True, color_rgb=fg_rgb)
                    self._set_cell_shading(cell, bg_hex)
                elif i == 3:
                    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    self.set_paragraph_rtl(p, rtl=False)
                    self.set_run_font(run, 'B Nazanin', 9, bold=False, rtl=False)

        self.doc.add_paragraph('')

    def create_nessus_docx_ip_based(self, report_filename, ip_based_vulns, html_parser=None):
        """ایجاد گزارش بر اساس IP"""
        self.doc.add_page_break()

        title_para = self.doc.add_paragraph('گزارش آسیب‌پذیری‌ها بر اساس IP', style='Heading 1')
        title_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        self.set_paragraph_rtl(title_para, rtl=True)

        self.set_run_font(title_para.runs[0], 'B Nazanin', 16, bold=True, rtl=True, color_rgb=RGBColor(0x00, 0x6E, 0xC1))

        self.doc.add_paragraph('')

        sorted_ips = sorted(
            ip_based_vulns.values(),
            key=lambda x: len([v for v in x['vulnerabilities'] if str(v.get('severity', '0')) != '0']),
            reverse=True,
        )

        bar = FillingSquaresBar('Please Wait ', max=max(1, len(sorted_ips)),
                                suffix='%(index)d/%(max)d [%(elapsed)ds / %(eta)ds]')

        for ip_data in sorted_ips:
            computer_name = ""
            if html_parser:
                computer_name = html_parser.get_computer_name(ip_data['ip'])
            self.add_ip_table(ip_data, computer_name)
            bar.next()
        bar.finish()

        replacements = self.load_placeholders()
        self.replace_placeholders(replacements)

        self.doc.save(report_filename)

        vulns_for_chart = {}
        for ip_data in ip_based_vulns.values():
            for vuln in ip_data['vulnerabilities']:
                plugin_id = vuln.get('plugin_id', 'unknown')
                if plugin_id not in vulns_for_chart:
                    v_copy = vuln.copy()
                    v_copy['target'] = [ip_data['ip']]
                    vulns_for_chart[plugin_id] = v_copy
                else:
                    if ip_data['ip'] not in vulns_for_chart[plugin_id]['target']:
                        vulns_for_chart[plugin_id]['target'].append(ip_data['ip'])

        severity_counts = count_severity_levels(vulns_for_chart)
        update_embedded_excel_in_docx(report_filename, severity_counts, in_place=True)

        print("\n✅ Word file with updated chart saved.")

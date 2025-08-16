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
        run.font.name = 'Tahoma'
        run.font.size = Pt(12)
        run.font.color.rgb = RGBColor(0x00, 0x6E, 0xC1)

        table = self.doc.add_table(rows=0, cols=2)
        table.autofit = False
        self.set_table_rtl(table)

        col_widths_mm = [45, 130]

        def add_row(label, value, highlight=False, gray_background=False, is_plugin_output=False):
            row = table.add_row()
            row.cells[0].text = label
            row.cells[1].text = str(value)

            for i, cell in enumerate(row.cells):
                p = cell.paragraphs[0]
                fmt = p.paragraph_format
                fmt.first_line_indent = Mm(0)
                fmt.left_indent = Mm(0)
                fmt.right_indent = Mm(0)
                
                # کاهش فاصله‌ها برای plugin output
                if is_plugin_output:
                    fmt.space_before = Pt(0)
                    fmt.space_after = Pt(0)
                    fmt.line_spacing_rule = WD_LINE_SPACING.SINGLE
                    fmt.line_spacing = 1.0
                else:
                    fmt.space_before = Pt(1)
                    fmt.space_after = Pt(1)
                    fmt.line_spacing_rule = WD_LINE_SPACING.MULTIPLE
                    fmt.line_spacing = 1.5
                
                # چپ چین برای plugin output، راست چین برای بقیه
                if is_plugin_output and i == 1:  # فقط محتوای plugin output
                    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
                else:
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
        
        # رنگ‌بندی استاندارد severity
        severity_color = None
        if severity_key == '4':  # بحرانی - قرمز تیره
            severity_color = '8B0000'
        elif severity_key == '3':  # زیاد - قرمز روشن
            severity_color = 'DC143C'
        elif severity_key == '2':  # متوسط - نارنجی
            severity_color = 'FF8C00'
        elif severity_key == '1':  # کم - زرد
            severity_color = 'FFD700'
        else:  # اطلاعاتی - آبی
            severity_color = '007ACC'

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
        
        # اضافه کردن plugin output اگر موجود باشد
        plugin_output = vuln.get('plugin_output', '')
        if plugin_output:
            if isinstance(plugin_output, list):
                # اگر لیست است، همه موارد را با خط جدید ترکیب کن
                plugin_output_text = '\n\n'.join([str(item) for item in plugin_output if item])
            else:
                plugin_output_text = str(plugin_output)
            
            # تبدیل \n به خط جدید واقعی
            plugin_output_text = plugin_output_text.replace('\\n', '\n')
            
            if plugin_output_text.strip():  # فقط اگر خالی نباشد
                add_row("Plugin Output", plugin_output_text, gray_background=True, is_plugin_output=True)
        else:
            # اگر plugin output موجود نیست، پیام مناسب نمایش ده
            add_row("Plugin Output", "اطلاعات خروجی پلاگین در این اسکن موجود نیست", gray_background=True, is_plugin_output=True)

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
        # اضافه کردن یک صفحه جدید بعد از Template
        self.doc.add_page_break()
        
        # اضافه کردن عنوان برای بخش آسیب‌پذیری‌ها
        title_para = self.doc.add_paragraph('گزارش آسیب‌پذیری‌های شناسایی شده', style='Heading 1')
        title_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        self.set_paragraph_rtl(title_para)
        
        run = title_para.runs[0]
        run.bold = True
        run.font.name = 'B Nazanin'
        run.font.size = Pt(16)
        run.font.color.rgb = RGBColor(0x00, 0x6E, 0xC1)
        
        self.doc.add_paragraph('')  # فاصله خالی
        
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

    def add_ip_table(self, ip_data, computer_name=""):
        """اضافه کردن جدول برای یک IP با تمام آسیب‌پذیری‌هایش"""
        ip = ip_data['ip']
        vulnerabilities = ip_data['vulnerabilities']
        
        # عنوان IP با نام کامپیوتر (اگر موجود باشد)
        if computer_name:
            # استفاده از Unicode Control Characters برای ترتیب صحیح فارسی و انگلیسی
            title_text = f'آدرس شبکه : {ip} - {computer_name}'
            # اضافه کردن RLE (Right-to-Left Embedding) برای اطمینان از ترتیب صحیح
            title_text = f'\u202B{title_text}\u202C'
        else:
            title_text = f'آدرس شبکه : {ip}'
            title_text = f'\u202B{title_text}\u202C'
        
        title_para = self.doc.add_paragraph(title_text, style='Heading 2')
        title_para.alignment = WD_ALIGN_PARAGRAPH.LEFT
        self.set_paragraph_rtl(title_para)

        run = title_para.runs[0]
        run.bold = True
        run.font.name = 'Tahoma'
        run.font.size = Pt(14)
        run.font.color.rgb = RGBColor(0x00, 0x6E, 0xC1)
        
        # اطلاعات کلی IP
        info_para = self.doc.add_paragraph(f'تعداد آسیب‌پذیری‌ها: {len(vulnerabilities)}')
        self.set_paragraph_rtl(info_para)
        run = info_para.runs[0]
        run.font.name = 'B Nazanin'
        run.font.size = Pt(11)
        
        self.doc.add_paragraph('')  # فاصله خالی
        
        # جدول آسیب‌پذیری‌ها
        table = self.doc.add_table(rows=0, cols=4)
        table.autofit = False
        self.set_table_rtl(table)

        col_widths_mm = [35, 55, 35, 45]  # افزایش عرض Plugin ID و تنظیم سایر ستون‌ها

        # هدر جدول با رنگ خاکستری روشن
        header_row = table.add_row()
        headers = ['Plugin ID', 'نام آسیب‌پذیری', 'درجه حساسیت', 'CVE']
        for i, header in enumerate(headers):
            cell = header_row.cells[i]
            cell.text = header
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = p.runs[0]
            run.font.name = 'B Nazanin'
            run.font.size = Pt(10)
            run.bold = True
            run.font.color.rgb = RGBColor(0x2F, 0x2F, 0x2F)  # رنگ متن تیره
            self.set_cell_borders(cell)
            cell.width = Mm(col_widths_mm[i])
            
            # رنگ پس‌زمینه خاکستری روشن برای هدر
            shading = OxmlElement('w:shd')
            shading.set(qn('w:fill'), 'F5F5F5')  # خاکستری روشن
            cell._tc.get_or_add_tcPr().append(shading)

        # اضافه کردن آسیب‌پذیری‌ها
        for vuln in vulnerabilities:
            if vuln.get('severity', '0') == '0':
                continue
                
            row = table.add_row()
            
            # Plugin ID
            plugin_id = vuln.get('plugin_id', '')
            row.cells[0].text = str(plugin_id)
            
            # نام آسیب‌پذیری
            plugin_name = vuln.get('pluginName', '')
            row.cells[1].text = plugin_name
            
            # درجه حساسیت با رنگ‌بندی
            severity_key = vuln.get('severity', '')
            severity_map = {'0': 'اطلاعاتی', '1': 'کم', '2': 'متوسط', '3': 'زیاد', '4': 'بحرانی'}
            severity = severity_map.get(severity_key, severity_key)
            row.cells[2].text = severity
            
            # CVE
            cve = vuln.get('cve', '')
            if isinstance(cve, list):
                cve = ', '.join(cve)
            row.cells[3].text = cve
            
            # فرمت‌بندی سلول‌ها
            for i, cell in enumerate(row.cells):
                p = cell.paragraphs[0]
                run = p.runs[0]
                run.font.name = 'B Nazanin'
                run.font.size = Pt(9)
                self.set_cell_borders(cell)
                cell.width = Mm(col_widths_mm[i])
                
                # تراز و رنگ‌بندی بر اساس نوع سلول
                if i == 0:  # Plugin ID - وسط چین و رنگ خاکستری تیره
                    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    run.font.color.rgb = RGBColor(0x40, 0x40, 0x40)  # خاکستری تیره‌تر
                    # رنگ پس‌زمینه خاکستری تیره برای کل سلول
                    shading = OxmlElement('w:shd')
                    shading.set(qn('w:fill'), 'D3D3D3')  # خاکستری تیره
                    cell._tc.get_or_add_tcPr().append(shading)
                elif i == 1:  # نام آسیب‌پذیری - راست چین
                    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
                elif i == 2:  # درجه حساسیت - وسط چین و رنگ پس‌زمینه بر اساس severity
                    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    if severity_key == '4':  # بحرانی - قرمز تیره
                        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)  # متن سفید
                        run.bold = True
                        # رنگ پس‌زمینه قرمز تیره
                        shading = OxmlElement('w:shd')
                        shading.set(qn('w:fill'), '8B0000')
                        cell._tc.get_or_add_tcPr().append(shading)
                    elif severity_key == '3':  # زیاد - قرمز روشن
                        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)  # متن سفید
                        run.bold = True
                        # رنگ پس‌زمینه قرمز روشن
                        shading = OxmlElement('w:shd')
                        shading.set(qn('w:fill'), 'DC143C')
                        cell._tc.get_or_add_tcPr().append(shading)
                    elif severity_key == '2':  # متوسط - نارنجی
                        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)  # متن سفید
                        run.bold = True
                        # رنگ پس‌زمینه نارنجی
                        shading = OxmlElement('w:shd')
                        shading.set(qn('w:fill'), 'FF8C00')
                        cell._tc.get_or_add_tcPr().append(shading)
                    elif severity_key == '1':  # کم - زرد
                        run.font.color.rgb = RGBColor(0x00, 0x00, 0x00)  # متن سیاه
                        run.bold = True
                        # رنگ پس‌زمینه زرد
                        shading = OxmlElement('w:shd')
                        shading.set(qn('w:fill'), 'FFD700')
                        cell._tc.get_or_add_tcPr().append(shading)
                    else:  # اطلاعاتی - آبی
                        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)  # متن سفید
                        # رنگ پس‌زمینه آبی
                        shading = OxmlElement('w:shd')
                        shading.set(qn('w:fill'), '007ACC')
                        cell._tc.get_or_add_tcPr().append(shading)
                elif i == 3:  # CVE - وسط چین
                    p.alignment = WD_ALIGN_PARAGRAPH.CENTER

        self.doc.add_paragraph('')  # فاصله خالی

    def create_nessus_docx_ip_based(self, report_filename, ip_based_vulns, html_parser=None):
        """ایجاد گزارش بر اساس IP"""
        # اضافه کردن یک صفحه جدید بعد از Template
        self.doc.add_page_break()
        
        # اضافه کردن عنوان برای بخش IP ها
        title_para = self.doc.add_paragraph('گزارش آسیب‌پذیری‌ها بر اساس IP', style='Heading 1')
        title_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
        self.set_paragraph_rtl(title_para)
        
        run = title_para.runs[0]
        run.bold = True
        run.font.name = 'B Nazanin'
        run.font.size = Pt(16)
        run.font.color.rgb = RGBColor(0x00, 0x6E, 0xC1)
        
        self.doc.add_paragraph('')  # فاصله خالی
        
        # مرتب‌سازی IP ها بر اساس تعداد آسیب‌پذیری‌ها
        sorted_ips = sorted(ip_based_vulns.values(), 
                           key=lambda x: len(x['vulnerabilities']), reverse=True)
        
        bar = FillingSquaresBar('Please Wait ', max=len(sorted_ips),
                                suffix='%(index)d/%(max)d [%(elapsed)ds / %(eta)ds]')
        
        for ip_data in sorted_ips:
            computer_name = ""
            if html_parser:
                computer_name = html_parser.get_computer_name(ip_data['ip'])
            self.add_ip_table(ip_data, computer_name)
            bar.next()
        bar.finish()

        # جایگزینی متغیرها
        replacements = self.load_placeholders()
        self.replace_placeholders(replacements)

        self.doc.save(report_filename)

        # مرحله 2: بروزرسانی چارت (تبدیل به فرمت vuln برای چارت)
        vulns_for_chart = {}
        for ip_data in ip_based_vulns.values():
            for vuln in ip_data['vulnerabilities']:
                plugin_id = vuln.get('plugin_id', 'unknown')
                vulns_for_chart[plugin_id] = vuln
        
        severity_counts = count_severity_levels(vulns_for_chart)
        update_embedded_excel_in_docx(report_filename, severity_counts)

        print(f"\n✅ فایل Word با چارت بروزرسانی‌شده ذخیره شد.")

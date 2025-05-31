#!/usr/bin/env python3
from docx import Document
from docx.table import _Cell
from docx.shared import Mm, Pt
from docx.enum.text import WD_LINE_SPACING, WD_ALIGN_PARAGRAPH
from docx.oxml.shared import OxmlElement, qn
from progress.bar import FillingSquaresBar

class WORDDOCX(object):
    def __init__(self, template_filename):
        self.doc = Document(template_filename)

    def set_repeat_table_header(self, row):
        tr = row._tr
        trPr = tr.get_or_add_trPr()
        tblHeader = OxmlElement('w:tblHeader')
        tblHeader.set(qn('w:val'), "true")
        trPr.append(tblHeader)
        return row

    def set_table_direction_rtl(self, table):
        tbl = table._tbl
        tblPr = tbl.tblPr
        if tblPr is None:
            tblPr = OxmlElement('w:tblPr')
            tbl.insert(0, tblPr)
        bidiVisual = tblPr.find(qn('w:bidiVisual'))
        if bidiVisual is None:
            bidiVisual = OxmlElement('w:bidiVisual')
            tblPr.append(bidiVisual)
        bidiVisual.set(qn('w:val'), 'true')  # راست به چپ
        tblPr.set(qn('w:bidi'), '1')

    def set_cell_margins(self, cell: _Cell, **kwargs):
        tc = cell._tc
        tcPr = tc.get_or_add_tcPr()
        tcMar = OxmlElement('w:tcMar')

        for m in ["top", "start", "bottom", "end"]:
            if m in kwargs:
                node = OxmlElement("w:{}".format(m))
                node.set(qn('w:w'), str(kwargs.get(m)))
                node.set(qn('w:type'), 'dxa')
                tcMar.append(node)
        tcPr.append(tcMar)
        return cell

    def create_nessus_docx(self, report_filename, vulns):
        doc = self.doc
        table = doc.add_table(1, 6, 'Table Grid')
        self.set_table_direction_rtl(table)  # تنظیم جدول راست به چپ
        table.autofit = False
        head_cells = table.rows[0].cells
        self.set_repeat_table_header(table.rows[0])

        headers = ['ردیف', 'CVE / نام آسیب پذیری', 'درجه حساسیت', 'Host / Application / Section', 'توضیحات و تاثیر', 'پیشنهادات و راه حل']
        for i, item in enumerate(headers):
            p = head_cells[i].paragraphs[0]
            fmt = p.paragraph_format
            fmt.first_line_indent = Mm(0)
            fmt.left_indent = Mm(0)
            fmt.right_indent = Mm(0)
            fmt.space_before = Mm(0)
            fmt.space_after = Mm(0)
            fmt.line_spacing_rule = WD_LINE_SPACING.SINGLE
            p.alignment = WD_ALIGN_PARAGRAPH.RIGHT  # راست چین
            txt = p.add_run(item)
            txt.bold = True
            txt.font.size = Pt(10)
            txt.font.name = 'Times New Roman'

        items = []
        bar = FillingSquaresBar('Status', max=len(vulns), suffix='%(index)d/%(max)d vulns [%(elapsed)ds / %(eta)ds]')
        for i, (k, v) in enumerate(vulns.items(), start=1):
            bar.next()
            plugName = v['pluginName']
            sev = v['severity']
            if sev == '0':
                continue
            elif sev == '1':
                severity = 'کم'
            elif sev == '2':
                severity = 'معمولی'
            elif sev == '3':
                severity = 'بالا'
            elif sev == '4':
                severity = 'بحرانی'
            else:
                severity = sev
            descr = v['description']
            solution = v['solution']
            see_also = v.get('see_also', '')
            cve = v.get('cve', '')
            if cve:
                if isinstance(cve, list):
                    cves = " ({0})".format(', '.join(cve))
                else:
                    cves = " ({0})".format(cve)
            else:
                cves = ''
            targets = ', '.join(v['target'])
            if see_also != '':
                recom = "{0} More info: {1}".format(solution, see_also)
            else:
                recom = solution
            vulnName = "{0}{1}".format(plugName, cves)
            item = [i, vulnName, severity, targets, descr, recom]
            items.append(item)
        bar.finish()

        for row in items:
            cells = table.add_row().cells
            for i, item in enumerate(row):
                cells[i].text = str(item)
                self.set_cell_rtl(cells[i])  # راست چین کردن سلول
                p = cells[i].paragraphs[0]
                fmt = p.paragraph_format
                fmt.first_line_indent = Mm(0)
                fmt.left_indent = Mm(0)
                fmt.right_indent = Mm(0)
                fmt.space_before = Mm(0)
                fmt.space_after = Mm(0)
                fmt.line_spacing_rule = WD_LINE_SPACING.SINGLE
                p.alignment = WD_ALIGN_PARAGRAPH.RIGHT  # راست چین
                txt = p.runs[0]
                txt.font.size = Pt(10)
                txt.font.name = 'Times New Roman'

        widths_cm = ['0.75', '3.75', '2.25', '4.25', '7.75', '7']
        for i, item in enumerate(widths_cm):
            for cell in table.columns[i].cells:
                w = int(float(item) * 360000)
                cell.width = w

        doc.save(report_filename)
        print(f"\nDocx file '{report_filename}' has been created")

    def set_cell_rtl(self, cell):
        tc = cell._tc
        tcPr = tc.get_or_add_tcPr()
        bidi = OxmlElement('w:bidi')
        bidi.set(qn('w:val'), '1')
        tcPr.append(bidi)

        for paragraph in cell.paragraphs:
            paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT

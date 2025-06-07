


# Nessus2Persian-Docx

A Python-based utility that parses `.nessus` scan files and generates a professionally formatted, Persian-language Word report (`.docx`) including custom charts and vulnerability descriptions.

## 🧰 Features
````markdown
- Parses `.nessus` files and extracts key vulnerability data:
- `pluginName`, `severity`, `CVE`, `description`, `solution`, `see_also`
- Automatically maps each vulnerability using its `pluginID` to a custom Persian-language knowledge base.
- Generates a full `.docx` report based on a customizable Word template (`Template.docx`).
- Supports placeholder replacement using a config file (`placeholders.cfg`).
- Inserts and auto-updates Excel-based severity charts embedded in the Word report.
- Fully RTL (right-to-left) compatible for Persian text output.

````

## 🚀 Usage

```bash
python .\main.py -i ./input_file.nessus -o output_report.docx
````

* `-i`: Input `.nessus` file exported from Nessus.
* `-o`: Output Word document to be created.

---

## 🧩 Template Customization

The tool uses `Template.docx` as a base document. You can insert placeholders such as:

```
{index1}, {index2}, {index3}, ...
```

These placeholders will be replaced using values defined in the `placeholders.cfg` file.
Example `placeholders.cfg`:

```
{index1}: COMPANYNAME
{index2}: REPORT DATE
{index3}: ETC
```

---

## 📊 Chart Auto-Update

After inserting the list of vulnerabilities, the tool analyzes and categorizes them by severity. It then opens the embedded Excel chart inside the Word template and updates the chart to reflect the actual counts. No manual editing required.

---

## 📁 Files Overview

* `main.py`: Main entry point for parsing and report generation.
* `doc_Creator.py`: Handles Word document creation and template population.
* `vuln_list.py` / `vulnlistRTL.py`: Persian vulnerability knowledge base.
* `Template.docx`: Word template with placeholders and embedded charts.
* `placeholders.cfg`: Key-value config for replacing template placeholders.
* `charteditor.py`: Handles in-place Excel chart editing inside the Word file.
* `RTLConverter.py`: Ensures Persian text formatting is RTL compliant.





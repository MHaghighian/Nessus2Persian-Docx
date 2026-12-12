# Nessus2Persian-Docx

> 🌐 **زبان:** [English](README.md) | **فارسی**

ابزار پایتون و رابط تحت وب برای خواندن فایل‌های خروجی اسکنر Nessus (`.nessus`)، ترجمه آسیب‌پذیری‌ها به زبان فارسی با استفاده از پایگاه داده داخلی + مترجم خودکار موازی و کش محلی، و تولید گزارش‌های حرفه‌ای راست‌به‌چپ در قالب Word (`.docx`) و Excel (`.xlsx`).

---

## امکانات

- **استخراج کامل اطلاعات Nessus**: خواندن `pluginName`، `severity`، `CVE`، `description`، `solution`، `see_also` و `plugin_output` از فایل‌های XML اسکنر Nessus.
- **پایگاه داده فارسی داخلی + ترجمه خودکار موازی**:
  - شامل **۷۹۴** آسیب‌پذیری ترجمه‌شده به فارسی در `vuln_list.py`.
  - ترجمه خودکار و موازی پلاگین‌های جدید خارج از دیتابیس از طریق **Gemini API** (در صورت تنظیم `GEMINI_API_KEY`) یا Google Translate، همراه با ذخیره‌سازی در فایل کش `translations_cache.json` برای سرعت بالا در اجراهای بعدی.
- **حذف هوشمند تکراری‌ها (Smart Deduplication)**: گروه‌بندی آسیب‌پذیری‌ها بر اساس IP و نوع سرویس/سیستم‌عامل با تطبیق دقیق مرز کلمات، نگهداری بالاترین سطح ریسک در هر سرویس و حفظ فهرست دقیق اهداف.
- **خروجی‌های متنوع Word و Excel**:
  - **گزارش Word (`.docx`)**: صفحه‌آرایی استاندارد راست‌به‌چپ (`w:bidi` و `w:bidiVisual`)، تنظیم فونت فارسی (`B Nazanin` و `Tahoma`)، رنگ‌بندی سطح حساسیت، جایگزینی متغیرهای قالب (`placeholders.cfg`) و به‌روزرسانی خودکار نمودار اکسل داخل قالب.
  - **گزارش Excel (`.xlsx`)**: خروجی فارسی بر اساس آسیب‌پذیری و بر اساس IP.
  - حالت `--vuln`: جدول مجزا برای هر آسیب‌پذیری (پیش‌فرض).
  - حالت `--ip`: جدول تجمیعی برای هر آدرس IP.
  - حالت `--advancedip --html-file`: افزودن نام رایانه‌ها از فایل HTML خروجی IP Scanner.
- **رابط وب دوزبانه (`EN | فارسی`)**: آپلود تکی/گروهی/ZIP یا مسیر پوشه، دانلود تکی یا یکجای ZIP و پاک‌سازی نشست‌ها.

---

## نصب و راه‌اندازی

```bash
git clone https://github.com/MHaghighian/Nessus2Persian-Docx.git
cd Nessus2Persian-Docx
pip install -r requirements.txt
```

تنظیم اختیاری کلید API جمینای برای ترجمه تخصصی پلاگین‌های جدید:
```bash
set GEMINI_API_KEY=your_api_key_here
```

---

## نحوه استفاده

### ۱. رابط کاربری وب
```bash
python web_app.py
```
سپس در مرورگر آدرس `http://localhost:8085` را باز کنید. جزئیات بیشتر در [WEB_README.fa.md](WEB_README.fa.md) آمده است.

### ۲. خط فرمان — گزارش‌های Word (`.docx`)
```bash
# پردازش تمام فایل‌های .nessus در پوشه پیش‌فرض 'report list'
python batch_merge_reports.py

# گزارش بر اساس آسیب‌پذیری برای یک پوشه مشخص
python batch_merge_reports.py -d "path/to/scans" --vuln

# گزارش بر اساس IP همراه با نام کامپیوترها از فایل HTML
python batch_merge_reports.py -d "path/to/scans" --ip --advancedip --html-file "path/to/hosts.html"

# استفاده از قالب Word سفارشی
python batch_merge_reports.py -d "path/to/scans" -t "MyTemplate.docx"

# اجرای کاملاً آفلاین (فقط دیتابیس داخلی و کش، بدون ترجمه آنلاین)
python batch_merge_reports.py -d "path/to/scans" --no-translate

# غیرفعال کردن حذف هوشمند تکراری‌ها
python batch_merge_reports.py -d "path/to/scans" --no-dedup
```

### ۳. خط فرمان — تک‌فایل
```bash
python main.py -i scan.nessus -o output.docx -t Template.docx
```

### ۴. خط فرمان — گزارش‌های Excel (`.xlsx`)
```bash
python simple_excel_exporter.py -d "path/to/scans"
python simple_excel_exporter.py -d "path/to/scans" -o "custom_output_folder"
```

---

## ساختار فایل‌های پروژه

- `web_app.py` — سرور وب Flask (رابط کاربری دوزبانه فارسی/انگلیسی، پردازش پس‌زمینه و دانلود ZIP/تکی)
- `batch_merge_reports.py` — اسکریپت اصلی پردازش گروهی فایل‌های `.nessus` و تولید `.docx`
- `main.py` — اسکریپت خط فرمان برای تبدیل یک فایل `.nessus` به `.docx`
- `translator.py` — موتور ترجمه موازی (Gemini / Google Translate) با کش محلی `translations_cache.json`
- `vuln_list.py` — پایگاه داده داخلی شامل ۷۹۴ پلاگین فارسی (`vulnlistRTL.py` برای سازگاری به آن ارجاع می‌دهد)
- `nessus_parser.py` — پارس‌کننده فایل‌های XML اسکنر Nessus
- `smart_deduplicator.py` — الگوریتم حذف هوشمند آسیب‌پذیری‌های تکراری بر اساس سرویس/سیستم‌عامل
- `doc_Creator.py` — سازنده سند Word فارسی با پشتیبانی کامل RTL
- `charteditor.py` — به‌روزرسانی خودکار نمودار اکسل تعبیه‌شده در فایل `.docx`
- `html_parser.py` — استخراج نام کامپیوترها از فایل HTML
- `simple_excel_exporter.py` — تولیدکننده گزارش‌های اکسل فارسی
- `Template.docx` و `placeholders.cfg` — فایل قالب Word و مقادیر جایگزین متن

---

## نکات
- بخش `Plugin Output` برای خوانایی بهتر به صورت چپ‌به‌راست و با فونت `Consolas` درج می‌شود.
- برای تغییر متن معرفی شرکت/سازمان در ابتدای گزارش، فایل `placeholders.cfg` و `Template.docx` را ویرایش کنید.

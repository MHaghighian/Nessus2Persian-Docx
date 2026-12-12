# رابط وب Nessus2Persian-Docx

> 🌐 **زبان:** [English](WEB_README.md) | **فارسی**

رابط کاربری وب دوزبانه (`EN | فارسی`) بر پایه Flask برای تبدیل فایل‌های اسکن Nessus (`.nessus`) به گزارش‌های فارسی Word (`.docx`) و Excel (`.xlsx`).

## امکانات

- **رابط کاربری دوزبانه (`EN | فارسی`)**: تغییر آنی زبان کل محیط وب بین انگلیسی (LTR) و فارسی کامل (RTL).
- **ورودی‌های متنوع**: آپلود فایل‌های `.nessus`، `.html`، آرشیو `.zip` با کشیدن و رها کردن (Drag & Drop) یا وارد کردن مسیر پوشه محلی.
- **انواع گزارش**:
  - گزارش Word بر اساس آسیب‌پذیری (`.docx`)
  - گزارش Word بر اساس IP (`.docx`)
  - گزارش Excel بر اساس آسیب‌پذیری (`.xlsx`)
  - گزارش Excel بر اساس IP (`.xlsx`)
  - گزینه فعال/غیرفعال‌سازی ترجمه خودکار پلاگین‌های جدید با ذخیره در `translations_cache.json`
- **پردازش پس‌زمینه و دانلود**: نمایش پیشرفت لحظه‌ای، دانلود تکی هر گزارش یا دانلود بسته کامل ZIP و دکمه پاک‌سازی فایل‌های موقت نشست.

## اجرای سریع

```bash
pip install -r requirements.txt
python web_app.py
```

سپس در مرورگر آدرس `http://localhost:8085` را باز کنید.

## ساختار فایل ZIP خروجی

```text
nessus_reports_[ID].zip
├── original_files/
│   └── scan1.nessus
├── reports/
│   ├── scan1_vuln_based_report.docx
│   ├── scan1_ip_based_report.docx
│   ├── scan1_vuln_based_report.xlsx
│   └── scan1_ip_based_report.xlsx
└── processing_summary.txt
```

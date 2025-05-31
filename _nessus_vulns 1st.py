#!/usr/bin/env python3
# -*- coding: utf-8 -*-

vulns_rus = {
	'57608':{
		'pluginName':'SMB Service بدون نیاز به امضای پیام',
		'description':'در میزبان‌ها، سرویس SMB نیازی به امضای پیام‌ها ندارد. مهاجم راه دور، بدون احراز هویت، می‌تواند از این مورد برای انجام حملات نوع "مرد میانی" روی سرور SMB استفاده کند. همچنین این میزبان‌ها می‌توانند در حملات NTLM/SMB Relay مورد استفاده قرار گیرند.',
		'solution':'فعال‌سازی امضای اجباری پیام‌های SMB در تنظیمات میزبان. در ویندوز، این مورد در تنظیمات policy با عنوان «Microsoft network server: Digitally sign communications (always)» قابل یافت است. در Samba این پارامتر «server signing» نام دارد.',
		'see_also':'https://support.microsoft.com/en-us/help/887429/overview-of-server-message-block-signing\nhttps://docs.microsoft.com/en-us/previous-versions/orphan-topics/ws.11/cc731957(v=ws.11)?redirectedfrom=MSDN\nhttps://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc786681(v=ws.10)?redirectedfrom=MSDN\nhttps://www.samba.org/samba/docs/current/man-html/smb.conf.5.html\nhttps://library.netapp.com/ecmdocs/ECMP1196993/html/GUID-084BBC00-EBD4-4899-AD85-9628368D3AF2.html'
	},
	'58453':{
		'pluginName':'پیکربندی ناامن سرویس Remote Desktop',
		'description':'سرویس‌های Remote Desktop بدون احراز هویت سطح شبکه (NLA) پیکربندی شده‌اند. NLA از پروتکل CredSSP برای انجام احراز هویت قوی سرور با استفاده از TLS/SSL یا Kerberos استفاده می‌کند، که از حملات نوع "مرد میانی" جلوگیری می‌کند. همچنین NLA با احراز هویت کاربر پیش از برقراری کامل ارتباط RDP، از سیستم از کاربران و نرم‌افزارهای مخرب محافظت می‌کند.',
		'solution':'فعال‌سازی احراز هویت سطح شبکه (NLA) روی سرور RDP. این گزینه معمولاً در بخش «Remote» از تنظیمات «System» در ویندوز در دسترس است.',
		'see_also':'https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc732713(v=ws.11)'
	},
	'20007':{
		'pluginName':'استفاده از نسخه‌های آسیب‌پذclearیر SSL',
		'severity':'2',
		'description':'در میزبان از SSL 2.0 و/یا SSL 3.0 استفاده می‌شود. این نسخه‌های SSL دارای آسیب‌پذیری هستند. مهاجم می‌تواند از این ضعف‌ها برای انجام حملات "مرد میانی" یا رمزگشایی تبادل داده بین سرویس آسیب‌پذیر و مشتریان استفاده کند.',
		'solution':'توصیه می‌شود SSL 2.0 و 3.0 غیرفعال شوند. به جای آن از TLS 1.2 (با cipher suite های تأیید شده) یا بالاتر استفاده گردد.',
		'see_also':'https://www.schneier.com/academic/paperfiles/paper-ssl.pdf\nhttps://www.openssl.org/~bodo/ssl-poodle.pdf'
	},
	'ssl_weak':{
		'pluginName':'استفاده از پروتکل TLS و/یا SSL ناامن',
		'severity':'1',
		'description':'میزبان از cipher های ضعیف در SSL استفاده می‌کند. استفاده از پروتکل‌های رمزنگاری قدیمی و ناامن امکان انجام حملاتی مانند POODLE، Lucky13، SWEET32 و/یا رمزگشایی ترافیک را به مهاجم می‌دهد.',
		'solution':'به‌روزرسانی پروتکل رمزنگاری به TLS 1.2 یا بالاتر. حذف استفاده از cipher های ضعیف (مانند 3DES، RC4). استفاده از cipher های امن مانند AES-GCM برای ارتباط.',
	},
	'ssl_wrong':{
		'pluginName':'استفاده از گواهی‌نامه SSL ناامن',
		'severity':'1',
		'description':'برای برقراری اتصال امن، سرویس از گواهی‌نامه SSL ناامن استفاده می‌کند: گواهی‌نامه با تاریخ انقضای گذشته، پیکربندی نادرست و/یا صادر شده توسط CA نامعتبر.',
		'solution':'استفاده از گواهی‌نامه‌های امن: صادر شده توسط CA معتبر؛ با طول کلید قوی رمزنگاری (RSA حداقل 2048 بیت، AES حداقل 256 بیت)؛ گواهی‌نامه معتبر باشد (منقضی نشده باشد)؛ امضاشده با تابع هش امن (مانند SHA-256)؛ فیلد CN با آدرس سرویسی که گواهی‌نامه روی آن نصب است مطابقت داشته باشد.',
	},
	'18405':{
		'pluginName':'پیکربندی ناامن RDP',
		'description':'پروتکل RDP روی سرور راه دور به حملات نوع "مرد میانی" حساس است. کلاینت RDP تلاشی برای تأیید هویت سرور هنگام تنظیم رمزنگاری نمی‌کند. چنین حمله‌ای به مهاجم امکان دستیابی به هرگونه اطلاعات محرمانه، از جمله اطلاعات احراز هویت را می‌دهد.',
		'solution':'توصیه می‌شود از SSL به عنوان لایه انتقال برای این سرویس استفاده شود، در صورت پشتیبانی. یا گزینه «Allow connections only from computers running Remote Desktop with Network Level Authentication» فعال گردد، در صورت وجود.',
		'see_also':'https://techcommunity.microsoft.com/t5/enterprise-mobility-security/configuring-terminal-servers-for-server-authentication-to/ba-p/246602\nhttps://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc782610(v=ws.10)?redirectedfrom=MSDN'
	},
	'57690':{
		'pluginName':'استفاده از رمزنگاری ضعیف در RDP',
		'description':'سرویس Remote Desktop به گونه‌ای پیکربندی نشده که از رمزنگاری قوی استفاده کند. استفاده از رمزنگاری ضعیف می‌تواند امکان شنود پیام‌ها و مشاهده فعالیت‌هایی مانند فشردن کلیدها یا مشاهده صفحه را برای مهاجم فراهم کند.',
		'solution':'تغییر سطح رمزنگاری در RDP به یکی از گزینه‌ها: 3. High؛ 4. FIPS Compliant.',
	},
	'97861':{
		'pluginName':'پیکربندی ناامن NTP',
		'description':'حالت ۶ در NTP اجازه اجرای حملات DoS تقویتی (NTP Amplification) را می‌دهد. بررسی‌ها نشان داده‌اند که این میزبان می‌تواند برای حملات NTP Amplification علیه سایر میزبان‌ها مورد سوء استفاده قرار گیرد. این موضوع ممکن است منجر به قطع سرویس میزبان قربانی شود و NTP سرور به ابزار حمله تبدیل شود.',
		'solution':'محدود کردن پردازش درخواست‌های NTP mode 6 در سرویس NTP میزبان.',
		'see_also':'https://ntpscan.shadowserver.org'
	},
	'90317':{
		'pluginName':'استفاده از الگوریتم‌های ضعیف در SSH',
		'description':'در SSH Server از الگوریتم‌های رمزنگاری ضعیف مانند Arcfour استفاده می‌شود یا اصلاً رمزنگاری قوی در نظر گرفته نشده است.',
		'solution':'توصیه می‌شود از الگوریتم‌های رمزنگاری قوی در SSH استفاده گردد (برای مثال، ECDSA با طول کلید 512).',
	},
	'108797':{
		'pluginName':'نسخه پشتیبانی‌نشده از ویندوز',
		'description':'در میزبان‌ها از نسخه‌ای از ویندوز استفاده می‌شود که دیگر توسط تولیدکننده پشتیبانی نمی‌شود. این بدان معناست که هیچ وصله امنیتی جدیدی برای این نسخه ارائه نخواهد شد و سیستم به تدریج در برابر آسیب‌پذیری‌های جدیدتر آسیب‌پذیرتر خواهد شد.',
		'solution':'ویندوز را به نسخه‌ای که هنوز پشتیبانی می‌شود به‌روزرسانی کنید. در صورت عدم امکان به‌روزرسانی، میزبان را از شبکه تولید جدا نمایید.',
	},
	'41028':{
		'pluginName':'Community Name پیش‌فرض (public) در SNMP',
		'description':'قابلیت اتصال به SNMP با استفاده از نام جامعه (community) پیش‌فرض (public) فراهم است. مهاجم می‌تواند از این مورد برای دسترسی به اطلاعات بیشتر درباره میزبان یا حتی تغییر پیکربندی آن (در صورت مجاز بودن) استفاده کند.',
		'solution':'غیرفعال کردن SNMP در میزبان، در صورتی که مورد استفاده نیست. یا فیلتر کردن بسته‌های UDP ورودی به این پورت، یا تغییر نام جامعه پیش‌فرض.',
	},
	'126263':{
		'pluginName':'آسیب‌پذیری سرریز بافر در SolarWinds Dameware Mini Remote Control',
		'description':'برنامه SolarWinds Dameware Mini Remote Control نصب‌شده روی میزبان راه دور دارای آسیب‌پذیری سرریز بافر است، به دلیل عدم اعتبارسنجی صحیح داده‌های ورودی کاربر. مهاجم غیرمجاز از راه دور می‌تواند با بهره‌برداری از این ضعف باعث ایجاد وضعیت "عدم سرویس‌دهی" شود.',
		'solution':'به‌روزرسانی SolarWinds Dameware Mini Remote Control به نسخه‌ای پایدار که فاقد این آسیب‌پذیری باشد.',
		'see_also':'https://support.solarwinds.com/SuccessCenter/s/article/Dameware-Mini-Remote-Control-12-1-0-Hotfix-2-Release-Notes?language=en_US'
	},
	'76474':{
		'pluginName':'Reflection DDoS در SNMP با درخواست GETBULK',
		'description':'سرویس SNMP از راه دور به درخواست GETBULK با مقدار زیاد «max-repetitions» پاسخ‌هایی با حجم بالا ارسال می‌کند. مهاجم می‌تواند از این سرویس برای انجام حمله DDoS بازتابی به یک میزبان دلخواه استفاده کند.',
		'solution':'غیرفعال‌سازی سرویس SNMP روی میزبان، در صورت عدم نیاز. یا محدودسازی و نظارت بر دسترسی به این سرویس.',
		'see_also':'https://www.darkreading.com/attacks-breaches/snmp-ddos-attacks-spike/d/d-id/1269149\nhttps://www.akamai.com/us/en/multimedia/documents/state-of-the-internet/snmp-reflector-attacks-threat-advisory.pdf'
	},
	'11213':{
		'pluginName':'HTTP Methods TRACE / TRACK فعال هستند',
		'severity':'1',
		'description':'وب‌سرور راه دور از متدهای TRACE و/یا TRACK پشتیبانی می‌کند. این متدهای HTTP برای اشکال‌زدایی استفاده می‌شوند و مهاجم می‌تواند از آن‌ها برای دریافت اطلاعات اضافی از سرور استفاده کند.',
		'solution':'توصیه می‌شود این متدها غیرفعال شوند.',
		'see_also':'https://www.cgisecurity.com/whitehat-mirror/WH-WhitePaper_XST_ebook.pdf'
	},
	'136929':{
		'pluginName':'XSS در نسخه‌های JQuery بین 1.2 تا 3.5.0',
		'description':'در میزبان، نسخه‌ای از JQuery نصب شده که دارای آسیب‌پذیری XSS است. این ضعف‌ها امکان اجرای حملات XSS را فراهم می‌کنند.',
		'solution':'به‌روزرسانی JQuery به آخرین نسخه پایدار.',
		'see_also':'https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/\nhttps://security.paloaltonetworks.com/PAN-SA-2020-0007.'
	},
	'90510':{
		'pluginName':'MS16-047: آسیب‌پذیری در SAM و LSAD',
		'description':'سیستم‌عامل ویندوز روی میزبان راه دور دارای آسیب‌پذیری در SAM و LSAD است که امکان افزایش سطح دسترسی را فراهم می‌کند، به دلیل تنظیمات نادرست احراز هویت در کانال‌های RPC. مهاجم میانی می‌تواند سطح احراز هویت را کاهش دهد و خود را به جای کاربر احراز هویت‌شده جا بزند و به دیتابیس SAM دسترسی پیدا کند.',
		'solution':'مایکروسافت مجموعه‌ای از اصلاحات برای نسخه‌های مختلف ویندوز منتشر کرده است، از جمله Vista، 2008، 7، 2008 R2، 2012، 8.1، RT 8.1، 2012 R2 و 10.',
		'see_also':'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2016/ms16-047'
	},

  "64394": {
    "pluginName": "RCE в Portable SDK for UPnP Devices  <1.6.18",
    "description": "نسخه استفاده شده از Portable SDK for UPnP Devices در برابر چندین آسیب‌پذیری بحرانی حساس است که اجازه اجرای کد دلخواه به صورت از راه دور را در سیستم آسیب‌پذیر می‌دهد.",
    "solution": "کتابخانه libupnp را به آخرین نسخه پایدار به‌روزرسانی کنید. اگر libupnp به عنوان کتابخانه جانبی توسط برنامه دیگری استفاده می‌شود، با ارائه‌دهنده آن برنامه برای اصلاح تماس بگیرید.",
    "see_also": "https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20130129-upnp\nhttps://cert-portal.siemens.com/productcert/pdf/ssa-963338.pdf"
  },
  "34460": {
    "pluginName": "Unsupported Web Server Version",
    "description": "در میزبان‌ها نسخه‌های قدیمی و غیرپشتیبانی شده از وب‌سرورها نصب شده‌اند. نبود پشتیبانی به این معناست که سازنده محصول به‌روزرسانی‌های امنیتی جدیدی ارائه نخواهد کرد و در نتیجه وب‌سرور آسیب‌پذیری‌های امنیتی خواهد داشت.",
    "solution": "وب‌سرورها را به آخرین نسخه‌های پایدار به‌روزرسانی کنید."
  },
  "12085": {
    "pluginName": "Default Apache Tomcat Files",
    "description": "در وب‌سرور Apache Tomcat فایل‌هایی مانند صفحه خطای پیش‌فرض، صفحه فهرست پیش‌فرض، نمونه‌های JSP و/یا نمونه‌های servlet در دسترس هستند. این فایل‌ها باید حذف شوند زیرا ممکن است به مهاجم کمک کنند تا اطلاعاتی درباره Tomcat نصب شده یا میزبان کسب کند.",
    "solution": "صفحه فهرست پیش‌فرض را حذف کرده و نمونه‌های JSP و servlet را پاک کنید. طبق راهنمای Tomcat یا OWASP صفحه خطای پیش‌فرض را جایگزین یا تغییر دهید.",
    "see_also": "https://www.owasp.org/index.php/Securing_tomcat\nhttps://cwiki.apache.org/confluence/display/TOMCAT/Miscellaneous#Miscellaneous-Q6"
  },
  "62694": {
    "pluginName": "Internet Key Exchange (IKE) supports Aggressive Mode with Pre-Shared Key",
    "description": "خدمت IKE حالت Aggressive را پشتیبانی می‌کند. چنین پیکربندی می‌تواند به مهاجم اجازه دهد کلید پیش‌اشتراک (PSK) گیت‌وی VPN را به دست آورد و به شبکه‌های خصوصی دسترسی غیرمجاز پیدا کند.",
    "solution": "حالت Aggressive را در صورت عدم استفاده غیرفعال کنید. در صورت امکان از کلید پیش‌اشتراک برای احراز هویت استفاده نکنید. در صورت اجبار به استفاده، از کلیدهای قوی بهره ببرید. در صورت امکان اجازه ندهید VPN از هر IP متصل شود.",
    "see_also": "http://www.nessus.org/u?8d6444d2\nhttps://www.ernw.de/download/pskattack.pdf\nhttps://www.securityfocus.com/bid/7423"
  },
  "125313": {
    "pluginName": "Microsoft RDP Protocol Vulnerability (BlueKeep)",
    "description": "میزبان از راه دور در برابر آسیب‌پذیری اجرای کد از راه دور (RCE) در پروتکل Remote Desktop (RDP) آسیب‌پذیر است. مهاجم غیرمجاز می‌تواند با ارسال درخواست‌های خاص کد دلخواه را روی میزبان دارای نسخه آسیب‌پذیر سیستم عامل ویندوز اجرا کند.",
    "solution": "مایکروسافت پچ‌هایی برای ویندوز XP، 2003، 2008، 7 و 2008 R2 ارائه داده است. توصیه می‌شود احراز هویت سطح شبکه (NLA) فعال شود و وصله‌های امنیتی نصب گردد.",
    "see_also": "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0708\nhttps://support.microsoft.com/ru-ru/help/4500705/customer-guidance-for-cve-2019-0708"
  },
  "97833": {
    "pluginName": "MS17-010: Multiple Vulnerabilities in SMB",
    "description": "میزبان ویندوز در برابر چندین آسیب‌پذیری SMBv1 آسیب‌پذیر است. این آسیب‌پذیری‌ها امکان اجرای کد از راه دور را فراهم می‌کنند. چندین اکسپلویت مانند ETERNALBLUE و برنامه‌های باج‌افزاری مانند WannaCry از این آسیب‌پذیری‌ها سوءاستفاده می‌کنند.",
    "solution": "مایکروسافت وصله‌هایی برای نسخه‌های مختلف ویندوز منتشر کرده است. توصیه می‌شود به‌روزرسانی‌های امنیتی مربوطه نصب شود و در صورت استفاده از سیستم‌عامل‌های قدیمی SMBv1 غیرفعال شود و پورت‌های مرتبط مسدود گردد.",
    "see_also": "https://support.microsoft.com/en-us/help/2696547/how-to-detect-enable-and-disable-smbv1-smbv2-and-smbv3-in-windows-and"
  },
  "10882": {
    "pluginName": "Unsafe SSH Configuration",
    "description": "SSH از نسخه‌های پروتکل SSH 1.33 و/یا 1.5 پشتیبانی می‌کند. این نسخه‌ها رمزنگاری ایمن ندارند و نباید استفاده شوند.",
    "solution": "توصیه می‌شود پشتیبانی از نسخه 1 پروتکل SSH غیرفعال شود."
  },
  "130458": {
    "pluginName": "RCE in SolarWinds Dameware Mini Remote Control",
    "description": "SolarWinds Dameware Mini Remote Control روی میزبان از راه دور به دلیل عدم بررسی صحیح داده‌های ورودی آسیب‌پذیر به اجرای کد از راه دور است. مهاجم غیرمجاز می‌تواند کد دلخواه اجرا کند.",
    "solution": "نسخه SolarWinds Dameware Mini Remote Control را به آخرین نسخه پایدار که این آسیب‌پذیری را رفع کرده به‌روزرسانی کنید.",
    "see_also": "https://support.solarwinds.com/SuccessCenter/s/article/Dameware-Mini-Remote-Control-12-1-0-Hotfix-3-Release-Notes?language=en_US"
  },
  "58987": {
    "pluginName": "Unsupported PHP Version",
    "description": "وب‌سایت از نسخه‌ای از PHP استفاده می‌کند که دیگر پشتیبانی نمی‌شود. نبود پشتیبانی به معنی عدم دریافت وصله‌های امنیتی جدید است و نسخه‌های قدیمی دارای چندین آسیب‌پذیری هستند.",
    "solution": "PHP را به آخرین نسخه پایدار به‌روزرسانی کنید."
  },
  "142591": {
    "pluginName": "Multiple Vulnerabilities in PHP",
    "description": "نسخه استفاده شده از PHP دارای آسیب‌پذیری‌هایی است که امکان اجرای کد از راه دور و حملات DoS را فراهم می‌کند.",
    "solution": "PHP را به آخرین نسخه پایدار به‌روزرسانی کنید."
  },
  "12217": {
    "pluginName": "DNS Server Allows Cache Snooping",
    "description": "سرور DNS به درخواست‌های دامنه‌های خارجی بدون بیت بازگشتی پاسخ می‌دهد. این می‌تواند به مهاجم از راه دور اجازه دهد تشخیص دهد چه دامنه‌هایی اخیراً از طریق این سرور رزولوشن شده‌اند و به این ترتیب اطلاعاتی درباره بازدیدهای اخیر کاربران کسب کند.",
    "solution": "با ارائه‌دهنده نرم‌افزار DNS برای دریافت اصلاح تماس بگیرید.",
    "see_also": "http://cs.unc.edu/~fabian/course_papers/cache_snooping.pdf"
  },
  "134220": {
    "pluginName": "Information Disclosure in nginx <1.17.7",
    "description": "نسخه استفاده شده از nginx دارای آسیب‌پذیری است که باعث افشای اطلاعات حساس می‌شود.",
    "solution": "nginx را به آخرین نسخه پایدار به‌روزرسانی کنید.",
    "see_also": "https://nginx.org/en/CHANGES"
  },
  "84729": {
    "pluginName": "Unsupported Microsoft Windows Server 2003 Version",
    "description": "روی میزبان نسخه‌ای از ویندوز سرور 2003 استفاده می‌شود که دیگر پشتیبانی نمی‌شود. نبود پشتیبانی به معنای عدم دریافت وصله‌های امنیتی و بررسی آسیب‌پذیری‌ها توسط مایکروسافت است.",
    "solution": "سیستم‌عامل ویندوز را به نسخه پشتیبانی شده به‌روزرسانی کنید.",
    "see_also": "https://msrc-blog.microsoft.com/2017/04/14/protecting-customers-and-evaluating-risk/\nhttps://blogs.technet.microsoft.com/filecab/2016/09/16/stop-using-smb1/\nhttps://us-cert.cisa.gov/ncas/current-activity/2017/01/16/SMB-Security-Best-Practices"
  },
  "80101": {
    "pluginName": "Password Hash Disclosure via IPMI v2.0",
    "description": "میزبان از IPMI v2.0 پشتیبانی می‌کند. پروتکل مدیریت هوشمند پلتفرم (IPMI) به دلیل استفاده از پروتکل احراز هویت RMCP+ و کلید مبادله تأیید شده (RAKP) دارای آسیب‌پذیری افشای اطلاعات است. مهاجم از راه دور می‌تواند هش‌های رمز عبور کاربران معتبر را از پاسخ پیام RAKP2 از BMC استخراج کند.",
    "solution": "برای این آسیب‌پذیری اصلاحی وجود ندارد - این مشکل در مشخصات IPMI v2.0 وجود دارد. کاهش اثرات شامل: غیرفعال کردن IPMI در صورت عدم استفاده، استفاده از رمزهای عبور قوی، محدود کردن دسترسی به واسط‌های مدیریت IPMI با استفاده از فهرست کنترل دسترسی یا شبکه‌های ایزوله.",
    "see_also": "http://fish2.com/ipmi/remote-pw-cracking.html"
  },
  "100464": {
    "pluginName": "Multiple Vulnerabilities in Microsoft Windows SMBv1",
    "description": "در میزبان ویندوز Microsoft SMBv1 فعال است که باعث ایجاد چندین آسیب‌پذیری شامل افشای اطلاعات، اجرای کد از راه دور و حملات DoS می‌شود (لیست CVE ها ذکر شده).",
    "solution": "وصله‌های امنیتی مایکروسافت را نصب کرده و SMBv1 را غیرفعال کنید.",
    "see_also": "https://support.microsoft.com/en-us/help/2696547/how-to-detect-enable-and-disable-smbv1-smbv2-and-smbv3-in-windows-and"
},

'129778':{
    'pluginName':'Information Disclosure Vulnerability in Cisco IOS HTTP Client',
    'description':'کلاینت HTTP در نسخه استفاده شده IOS دارای آسیب‌پذیری است که به مهاجم از راه دور بدون احراز هویت اجازه می‌دهد داده‌هایی را بخواند و تغییر دهد که معمولاً باید از طریق کانال رمزنگاری شده ارسال شوند. این آسیب‌پذیری مربوط به این است که اطلاعات پورت TCP هنگام تطبیق درخواست‌های جدید با اتصالات HTTP دائمی موجود در نظر گرفته نمی‌شود. مهاجم می‌تواند داده‌ها را خوانده و در حمله «مرد میانی» استفاده کند.',
    'solution':'Cisco IOS را به آخرین نسخه پایدار به‌روزرسانی کنید یا اصلاحات موجود در شناسه خطای Cisco CSCvf36258 را نصب کنید.',
    'see_also':'https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20190925-http-client\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvf36258'
},
'44135':{
    'pluginName':'Insufficient Input Filtering on Web Server',
    'description':'روی هاست از راه دور وب‌سروری اجرا می‌شود که رشته‌های درخواست را از کد مخرب JavaScript به درستی پاک‌سازی نمی‌کند. با سوءاستفاده از این مشکل، مهاجم می‌تواند کوکی‌های دلخواه تزریق کند. بسته به ساختار وب‌اپلیکیشن، می‌توان از این مکانیزم برای حمله «ثابت‌سازی جلسه» استفاده کرد.',
    'solution':'',
    'see_also':'http://projects.webappsec.org/w/page/13246960/Session%20Fixation\nhttps://owasp.org/www-community/attacks/Session_fixation'
},
'cisco_ikev1_benigncertain':{
    'pluginName':'Information Disclosure via Cisco IOS IKEv1',
    'severity':'3',
    'description':'سرویس IKE در دستگاه Cisco IOS از راه دور دارای آسیب‌پذیری افشای اطلاعات در IKEv1 است که به نام BENIGNCERTAIN شناخته می‌شود. این آسیب‌پذیری امکان افشای محتوای حافظه دستگاه را فراهم می‌کند.',
    'solution':'Cisco IOS را به نسخه پایدار به‌روزرسانی کنید.',
    'see_also':'https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20160916-ikev1\nhttps://www.riskbasedsecurity.com/2016/08/the-shadow-brokers-lifting-the-shadows-of-the-nsas-equation-group/\nhttps://blogs.cisco.com/security/shadow-brokers'
},
'42263':{
    'pluginName':'Use of Insecure Telnet Protocol',
    'description':'در سرور از راه دور پروتکل Telnet استفاده می‌شود که ترافیک را به صورت باز منتقل می‌کند. استفاده از Telnet روی کانال بدون رمزنگاری توصیه نمی‌شود زیرا نام‌کاربری، رمز عبور و فرمان‌ها به صورت باز ارسال می‌شوند. این موضوع به مهاجم اجازه حمله «مرد میانی» و شنود جلسه Telnet برای به دست آوردن اطلاعات حساب یا سایر اطلاعات محرمانه و/یا تغییر داده‌های تبادل شده بین کلاینت و سرور را می‌دهد.',
    'solution':'خدمت Telnet را غیرفعال کرده و به جای آن از SSH استفاده کنید. SSH نسبت به Telnet ارجح است زیرا اطلاعات حساب را از شنود محافظت کرده و می‌تواند جریان‌های داده اضافی مانند جلسه X11 را تونل کند.',
},
'88099':{
    'pluginName':'Information Disclosure via HTTP Header',
    'description':'هدرهای HTTP که توسط وب‌سرور ارسال می‌شوند اطلاعاتی درباره وب‌سرور (نسخه، زبان‌های برنامه‌نویسی استفاده شده و غیره) فاش می‌کنند. این می‌تواند به مهاجم در انجام حملات کمک کند.',
    'solution':'هدرهای HTTP سرور را تغییر دهید تا اطلاعات جزئی درباره وب‌سرور فاش نشود.',
},
'10595':{
    'pluginName':'Insecure DNS Configuration (AXFR Allowed)',
    'description':'سرور نام از راه دور اجازه انتقال زون DNS را می‌دهد. انتقال زون به مهاجم از راه دور امکان می‌دهد فهرست اهداف بالقوه را فوراً به دست آورد.',
    'solution':'توصیه می‌شود پورت 53 TCP را در فایروال برای درخواست‌های بیرونی مسدود کنید (باید ویژگی‌های زیرساخت برای تکثیر بین سایت‌های سازمان را در نظر گرفت)؛ انتقال زون DNS را فقط به سرورهایی که به اطلاعات نیاز دارند محدود کنید. توصیه‌های تنظیم DNS در سند SANS موجود است.',
    'see_also':'https://www.sans.org/reading-room/whitepapers/dns/securing-dns-zone-transfer-868'
},
'35450':{
    'pluginName':'DNS Server Can Be Used in Distributed Denial of Service (DDoS) Attack',
    'description':'سرور DNS به هر درخواستی پاسخ می‌دهد. می‌توان سرورهای نام (NS) منطقه ریشه (".") را درخواست داد و پاسخی بزرگ‌تر از درخواست اصلی دریافت کرد. با جعل آدرس IP منبع، مهاجم از راه دور می‌تواند از این «تقویت» برای راه‌اندازی حمله نوع «انکار سرویس» به هاست ثالثی که از DNS سرور استفاده می‌کند بهره ببرد.',
    'solution':'دسترسی به سرور DNS خود را از شبکه عمومی محدود کنید یا آن را طوری پیکربندی کنید که چنین درخواست‌هایی را رد کند.',
    'see_also':'https://isc.sans.edu/diary/DNS+queries+for+/5713'
},
'42256':{
    'pluginName':'NFS Shares Accessible to Everyone for Reading',
    'description':'روی هاست، منبع مشترک NFS بدون احراز هویت در دسترس است. این منبع می‌تواند توسط هر هاست از راه دور مونت شود. مهاجم می‌تواند از این برای خواندن (و احتمالاً نوشتن) فایل‌های هاست استفاده کند.',
    'solution':'NFS را روی هاست طوری تنظیم کنید که فقط هاست‌های مجاز بتوانند منابع مشترک را مونت کنند.',
    'see_also':'http://www.tldp.org/HOWTO/NFS-HOWTO/security.html'
},
'33850':{
    'pluginName':'Unsupported Unix OS Version',
    'description':'نسخه پشتیبانی نشده سیستم‌عامل Unix روی هاست‌ها نصب شده است. عدم پشتیبانی یعنی ارائه‌دهنده به‌روزرسانی‌های امنیتی جدید برای محصول ارائه نمی‌دهد. در نتیجه سیستم آسیب‌پذیری‌های امنیتی خواهد داشت.',
    'solution':'سیستم‌عامل Unix را به نسخه‌ای پشتیبانی شده به‌روزرسانی کنید.',
},
'26920':{
    'pluginName':'Microsoft Windows SMB Connection Without Authentication',
    'description':'اتصال به هاست از راه دور از طریق SMB با استفاده از جلسه بدون نام کاربری و رمز عبور (NULL session) ممکن است. این اجازه می‌دهد مهاجم اطلاعاتی درباره هاست از راه دور به دست آورد.',
    'solution':'تغییرات زیر را در رجیستری مطابق توصیه‌های Technet اعمال کنید: مقدار HKLM\\SYSTEM\\CurrentControlSet\\Control\\LSA\\RestrictAnonymous=1 و HKLM\\SYSTEM\\CurrentControlSet\\Services\\lanmanserver\\parameters\\restrictnullsessaccess=1 را تنظیم کنید. مقدار BROWSER را از HKLM\\SYSTEM\\CurrentControlSet\\Services\\lanmanserver\\parameters\\NullSessionPipes حذف کنید. پس از اعمال تغییرات، هاست را ریستارت کنید.',
    'see_also':'https://support.microsoft.com/en-us/help/143474/restricting-information-available-to-anonymous-logon-users\nhttps://support.microsoft.com/en-us/help/246261\nhttp://technet.microsoft.com/en-us/library/cc785969(WS.10).aspx'
},
'12218':{
    'pluginName':'Information Disclosure via mDNS Service',
    'description':'سرویس از راه دور پروتکل Bonjour (که به نام mDNS یا ZeroConf نیز شناخته می‌شود) را پشتیبانی می‌کند که به کاربر غیرمجاز از راه دور اجازه می‌دهد اطلاعاتی مانند نوع و نسخه سیستم‌عامل، نام هاست و فهرست سرویس‌های اجرا شده روی آن را به دست آورد.',
    'solution':'فیلتر ترافیک ورودی به پورت 5353/udp را تنظیم کنید.',
},
'10297':{
    'pluginName':'Web Applications Vulnerable to Directory Traversal Attacks',
    'description':'وب‌سرور دارای آسیب‌پذیری نوع «Directory Traversal» است که اجازه می‌دهد فایل‌های دلخواه روی هاست فراتر از دایرکتوری مستندات وب‌سرور با استفاده از URL خاص خوانده شوند. مهاجم بدون احراز هویت می‌تواند از این آسیب‌پذیری برای دسترسی به اطلاعات محرمانه استفاده کند.',
    'solution':'از تامین‌کننده برای به‌روزرسانی درخواست کنید، از محصول دیگری استفاده کنید یا سرویس را کاملاً غیرفعال کنید. اگر برنامه وب خود را استفاده می‌کنید، کد را برای یافتن این آسیب‌پذیری‌ها تحلیل و مطابق توصیه‌های OWASP اصلاح کنید.',
    'see_also':'https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html'
},
'11580':{
	'pluginName':'Firewall Bypass via UDP Packets through 53/UDP Port',
	'description':'می‌توان قوانین فایروال را دور زد با ارسال بسته‌های UDP با پورت مبدأ برابر با 53. مهاجم می‌تواند از این ضعف برای ارسال بسته‌های UDP به هاست‌های راه دور استفاده کند، حتی اگر فایروال وجود داشته باشد.',
	'solution':'با تامین‌کننده تماس بگیرید برای به‌روزرسانی یا تنظیمات قوانین فایروال را بررسی کنید.',
	'see_also':'https://seclists.org/fulldisclosure/2003/Apr/355\nhttps://www.broadcom.com/support/security-center'
},
'77026':{
	'pluginName':'Disclosure of Internal Microsoft Exchange IP Address',
	'description':'سرور Microsoft Exchange (CAS) در برابر آسیب‌پذیری افشای اطلاعات آسیب‌پذیر است. مهاجم راه دور که احراز هویت نشده می‌تواند از این آسیب‌پذیری برای دریافت آدرس IP داخلی سرور استفاده کند. مهاجم می‌تواند یک درخواست GET با هدر میزبان خالی به وب‌سرور ارسال کند که در پاسخ آدرس‌های IP داخلی سیستم پایه را ارائه می‌دهد.',
	'solution':'آخرین اصلاحات از تامین‌کننده را اعمال کنید.',
	'see_also':'http://foofus.net/?p=758\nhttps://docs.microsoft.com/ru-ru/archive/blogs/asiatech/why-private-ip-address-is-still-revealed-on-iis-server-even-after-applying-fix-834141'
},
'35372':{
	'pluginName':'Dynamic DNS Record Updates',
	'description':'بر روی سرور امکان افزودن رکورد به منطقه با استفاده از پروتکل به‌روزرسانی دینامیک DNS طبق RFC 2136 وجود دارد. این پروتکل می‌تواند توسط کلاینت‌های DHCP برای ثبت نام میزبان‌ها در DNS استفاده شود، اما می‌تواند توسط مهاجمان برای تغییر مسیر ترافیک شبکه سوءاستفاده شود. اگر آدرس اسکنر در محدوده آدرس‌هایی بود که اجازه به‌روزرسانی دارند، این هشدار را نادیده بگیرید.',
	'solution':'محدود کردن آدرس‌هایی که اجازه به‌روزرسانی دینامیک دارند (مثلاً با گزینه allow-update در BIND) یا استفاده از TSIG یا SIG(0).',
},
'79638':{
	'pluginName':'MS14-066: RCE in Schannel Could',
	'description':'هاست ویندوز از راه دور به دلیل پردازش نادرست بسته‌های امنیتی Secure Channel (Schannel) آسیب‌پذیری اجرای کد از راه دور دارد.',
	'solution':'مایکروسافت اصلاحاتی برای ویندوز 2003، ویستا، 2008، 7، 2008 R2، 8، 2012، 8.1 و 2012 R2 منتشر کرده است.',
	'see_also':'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2014/ms14-066'
},
'101025':{
	'pluginName':'Unrestricted Access to Elasticsearch',
	'description':'Elasticsearch که روی یک وب‌سرور راه دور اجرا می‌شود به دلیل عدم امکان محدود کردن منابع از طریق احراز هویت، آسیب‌پذیر به افشای اطلاعات است. مهاجم راه دور بدون احراز هویت می‌تواند از این ضعف برای استخراج اطلاعات حساس از پایگاه داده استفاده کند.',
	'solution':'احراز هویت محلی را فعال کنید یا آن را با سیستم مدیریت کاربران خارجی مانند LDAP و Active Directory یکپارچه نمایید.',
	'see_also':'https://threatpost.com/insecure-backend-databases-blamed-for-leaking-43tb-of-app-data/126021\nhttps://www.elastic.co/guide/en/x-pack/current/setting-up-authentication.html'
},
'88490':{
	'pluginName':'Information Disclosure via Web Application Error',
	'severity':'1',
	'description':'وب‌اپلیکیشنی که روی وب‌سرور راه دور قرار دارد هنگام بازگشت پیام خطا، اطلاعاتی از وب‌اپلیکیشن را افشا می‌کند. پیام‌های خطا یا هشدار می‌توانند اطلاعات حساس در مورد عملکرد داخلی اپلیکیشن را به مهاجم فاش کنند. پیام همچنین ممکن است محل فایل ایجادکننده خطا را نشان دهد.',
	'solution':'اپلیکیشن را به‌گونه‌ای تنظیم کنید که خطاها را در فایل ثبت کند به جای نمایش به کاربر. در برخی موارد کافی است حالت اشکال‌زدایی روی وب‌سرور غیرفعال شود.',
},
'130276':{
	'pluginName':'Multiple Vulnerabilities in PHP',
	'description':'نسخه استفاده شده PHP دارای آسیب‌پذیری‌هایی است که امکان اجرای کد از راه دور و حملات DoS را فراهم می‌کند.',
	'solution':'PHP را به آخرین نسخه پایدار به‌روزرسانی کنید.',
},
'103530':{
	'pluginName':'Multiple Vulnerabilities in HP System Management Homepage < 7.6.1',
	'description':'نسخه نصب شده HP System Management Homepage (SMH) کمتر از 7.6.1 است. این بدان معنی است که سرویس به چندین آسیب‌پذیری که اجازه اجرای کد دلخواه به صورت محلی و از راه دور را می‌دهد، مبتلاست.',
	'solution':'HP System Management Homepage (SMH) را به آخرین نسخه پایدار به‌روزرسانی کنید.',
	'see_also':'https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbmu03753en_us'
},
'73756':{
	'pluginName':'Unsupported Version of Microsoft SQL Server',
	'description':'نسخه نصب شده Microsoft SQL Server در هاست‌ها پشتیبانی نمی‌شود. عدم پشتیبانی به این معناست که تامین‌کننده دیگر اصلاحات جدیدی برای محصول ارائه نخواهد داد و در نتیجه محصول دارای آسیب‌پذیری‌های امنیتی خواهد بود.',
	'solution':'Microsoft SQL Server را به نسخه پشتیبانی شده به‌روزرسانی کنید.',
},
'50686':{
	'pluginName':'IP Forwarding Enabled',
	'description':'در هاست قابلیت انتقال IP فعال است. مهاجم می‌تواند از این ویژگی برای مسیریابی بسته‌ها از طریق هاست و احتمالاً دور زدن برخی فایروال‌ها / روترها / فیلترینگ NAC استفاده کند. اگر هاست راهبر نیست، توصیه می‌شود انتقال IP غیرفعال شود.',
	'solution':'در لینوکس می‌توان انتقال IP را با اجرای دستور «echo 0 > /proc/sys/net/ipv4/ip_forward» غیرفعال کرد. در ویندوز مقدار کلید IPEnableRouter در رجیستری «HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters» را روی 0 قرار دهید. در Mac OS X با اجرای دستور «sysctl -w net.inet.ip.forwarding=0» می‌توان انتقال IP را غیرفعال کرد.',
	'see_also':'https://nvd.nist.gov/vuln/detail/CVE-1999-0511'
},
'esxi_vulns':{
	'pluginName':'Multiple vulnerabilities in ESXi',
	'severity':'3',
	'description':'در هاست، نسخه‌های VMware ESXi 6.0، 6.5 یا 6.7 نصب شده است که در برابر چندین آسیب‌پذیری قرار دارد که امکان انجام حملات DoS، اجرای کد دلخواه و دریافت اطلاعات حساس را فراهم می‌کند.',
	'solution':'لطفاً به‌روزرسانی‌ها را نصب کنید یا VMware ESXi را به آخرین نسخه پایدار ارتقا دهید.',
	'see_also':'https://www.vmware.com/security/advisories/VMSA-2019-0005.html\nhttps://www.vmware.com/security/advisories/VMSA-2019-0012.html\nhttps://www.vmware.com/security/advisories/VMSA-2019-0014.html'
},
'71783':{
	'pluginName':'DoS in Network Time Protocol via monlist command',
	'description':'در ntpd که روی هاست راه دور اجرا می‌شود، فرمان "monlist" فعال است. این فرمان لیستی از آخرین هاست‌هایی که به سرویس متصل شده‌اند را برمی‌گرداند. مهاجم می‌تواند از این ضعف برای انجام حملات منع سرویس توزیع‌شده (DDoS) استفاده کند.',
	'solution':'اگر از NTP پروژه Network Time Protocol استفاده می‌کنید، آن را به نسخه پایدار به‌روزرسانی کنید. یا «disable monitor» را در فایل پیکربندی ntp.conf اضافه کرده و سرویس را راه‌اندازی مجدد کنید. در غیر این صورت، دسترسی به سرویس آسیب‌پذیر را فقط به گره‌های مورد اعتماد محدود کنید یا از تامین‌کننده درخواست اصلاح کنید.',
	'see_also':'https://isc.sans.edu/diary/NTP+reflection+attack/17300\nhttp://bugs.ntp.org/show_bug.cgi?id=1532\nhttps://kb.juniper.net/InfoCenter/index?page=content&id=JSA10613'
},
'127907':{
	'pluginName':'Vulnerable nginx version 1.9.5 < 1.16.1 / 1.17.x < 1.17.3',
	'description':'نسخه استفاده شده از nginx در برابر آسیب‌پذیری‌هایی که امکان انجام حملات DoS را فراهم می‌کنند آسیب‌پذیر است (CVE-2019-9511، CVE-2019-9513، CVE-2019-9516).',
	'solution':'nginx را به آخرین نسخه پایدار به‌روزرسانی کنید.',
},
'10061':{
	'pluginName':'Echo service',
	'description':'سرویس "echo" روی هاست راه دور فعال است. این سرویس هر داده‌ای که دریافت کند را بازتاب می‌دهد. در حال حاضر این سرویس استفاده نمی‌شود و توصیه می‌شود آن را غیرفعال کنید، زیرا مهاجمان می‌توانند از آن برای انجام حملات منع سرویس استفاده کنند.',
	'solution':'نمونه‌هایی از نحوه غیرفعال کردن سرویس echo در برخی پلتفرم‌های رایج در ادامه آمده است. برای اطلاعات بیشتر به مستندات تامین‌کننده مراجعه کنید. در سیستم‌های یونیکس خط مربوط به "echo" را در /etc/inetd.conf کامنت کنید و فرایند inetd را ریستارت کنید. در سیستم‌های اوبونتو خط "echo" را در /etc/systemd/system.conf کامنت کنید و سرویس systemd را ریستارت کنید. در ویندوز، مقدار 0 را به کلیدهای رجیستری زیر اختصاص دهید: «HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableTcpEcho» و «HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableUdpEcho». سپس در cmd.exe دستورات net stop simptcp; net start simptcp را اجرا کنید تا سرویس ریستارت شود.',
},
'97996':{
	'pluginName':'Unsupported Microsoft Windows Vista OS version',
	'description':'هاست از نسخه پشتیبانی نشده سیستم عامل Windows Vista استفاده می‌کند. عدم پشتیبانی به این معنی است که تامین‌کننده دیگر به‌روزرسانی امنیتی منتشر نمی‌کند و این باعث وجود آسیب‌پذیری‌های امنیتی می‌شود. علاوه بر این، مایکروسافت گزارش‌های آسیب‌پذیری را بررسی یا قبول نخواهد کرد.',
	'solution':'سیستم عامل Windows را به نسخه‌ای پشتیبانی شده ارتقا دهید.',
	'see_also':'https://support.microsoft.com/en-us/windows/windows-vista-support-has-ended-3a58df35-ef06-8d37-f854-0f6db2d36534'
},
'48264':{
	'pluginName':'VxWorks WDB Debug service',
	'description':'سرویس "VxWorks WDB Debug" روی هاست فعال است. با استفاده از این سرویس می‌توان هر بخش از حافظه را خواند یا نوشت و کد دلخواهی را روی هاست اجرا کرد. مهاجم می‌تواند از این آسیب‌پذیری برای به دست آوردن کنترل کامل روی دستگاه آسیب‌پذیر استفاده کند.',
	'solution':'عامل دیباگ را غیرفعال کنید یا از تامین‌کننده دستگاه درخواست اصلاح کنید.',
	'see_also':'https://nvd.nist.gov/vuln/detail/CVE-2010-2965'
},
'121479':{
	'pluginName':'Information disclosure via web.config file',
	'description':'فایل web.config روی وب‌سرور برای خواندن در دسترس است که ممکن است حاوی اطلاعات حساس پیکربندی وب‌سرور باشد.',
	'solution':'دسترسی به فایل web.config را محدود کنید یا اگر استفاده نمی‌شود، آن را حذف کنید.',
},
'88561':{
	'pluginName':'Unsupported Microsoft Windows 8 OS version',
	'description':'هاست از نسخه پشتیبانی نشده سیستم عامل Windows 8 استفاده می‌کند. عدم پشتیبانی به این معنی است که تامین‌کننده دیگر به‌روزرسانی امنیتی منتشر نمی‌کند و این باعث وجود آسیب‌پذیری‌های امنیتی می‌شود. همچنین مایکروسافت گزارش‌های آسیب‌پذیری را بررسی یا قبول نخواهد کرد.',
	'solution':'سیستم عامل Windows را به نسخه‌ای پشتیبانی شده ارتقا دهید.',
	'see_also':'https://docs.microsoft.com/en-US/lifecycle/faq/windows'
},
'93650':{
	'pluginName':'Vulnerable Dropbear SSH Server version',
	'description':'نسخه نصب شده Dropbear SSH قبل از 2016.72 است. نسخه‌های پایین‌تر از 2016.72 در برابر آسیب‌پذیری‌هایی قرار دارند که امکان اجرای کد از راه دور با امتیازات root و همچنین افشای اطلاعات حساس را فراهم می‌کنند.',
	'solution':'Dropbear SSH Server را به آخرین نسخه پایدار به‌روزرسانی کنید.',
	'see_also':'https://matt.ucc.asn.au/dropbear/CHANGES'
},
'42880':{
    'pluginName':'Unsafe TLS/SSL Configuration in Service',
    'severity':'1',
    'description':'سرویس از راه دور اجازه می‌دهد تا اتصال TLS/SSL به صورت ناامن دوباره توافق شود. سرویس ترافیک را با TLS/SSL رمزنگاری می‌کند اما به مشتری اجازه می‌دهد اتصال را پس از دست دادن اولیه به صورت ناامن مجدداً توافق کند. یک مهاجم ناشناس از راه دور می‌تواند از این مشکل برای وارد کردن مقدار دلخواهی از متن باز به ابتدای جریان پروتکل برنامه استفاده کند، که ممکن است حملات مرد میانی را تسهیل کند اگر سرویس فرض کند جلسات قبل و بعد از توافق مجدد متعلق به همان «مشتری» است و آنها را در سطح برنامه ترکیب کند.',
    'solution':'با تامین‌کننده محصول تماس بگیرید تا اطلاعات مربوط به اصلاح را دریافت کنید.',
    'see_also':'https://mailarchive.ietf.org/arch/msg/tls/N7EcRpvK2ENs5IwWYv2p7nrUG8w\nhttps://www.g-sec.lu/practicaltls.pdf'
},
'134862':{
    'pluginName':'AJP Connector Apache Tomcat Injection (Ghostcat)',
    'description':'در AJP Connector یک آسیب‌پذیری خواندن فایل کشف شده است. مهاجم از راه دور بدون احراز هویت می‌تواند از این آسیب‌پذیری برای خواندن فایل‌های وب‌اپلیکیشن از سرور آسیب‌پذیر استفاده کند. در مواردی که سرور آسیب‌پذیر اجازه بارگذاری فایل‌ها را می‌دهد، مهاجم می‌تواند کد مخرب JavaServer Pages (JSP) را به فایل‌های مختلف بارگذاری کرده و اجرای کد از راه دور (RCE) را بدست آورد.',
    'solution':'احراز هویت در اتصال AJP را فعال کنید و/یا Apache Tomcat را به آخرین نسخه پایدار به‌روزرسانی کنید.',
    'see_also':'https://access.redhat.com/security/cve/CVE-2020-1745\nhttps://access.redhat.com/solutions/4851251'
},
'10815':{
    'pluginName':'XSS in Web Application',
    'description':'وب‌سروری در هاست راه‌اندازی شده که رشته‌های درخواست را از کد مخرب جاوااسکریپت به درستی پاک‌سازی نمی‌کند. این امکان انجام حملات XSS را می‌دهد. مهاجم از راه دور می‌تواند این مشکل را برای اجرای دلخواه کد HTML یا Javascript در مرورگر کاربر در زمینه سایت آسیب‌پذیر استفاده کند.',
    'solution':'کد منبع وب‌اپلیکیشن را بررسی کنید و اعتبارسنجی داده‌های ورودی کاربران را در سرور پیاده‌سازی کنید.',
    'see_also':'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html'
},
'10198':{
    'pluginName':'Quote of the Day (QOTD) Service',
    'description':'سرور به پورت UDP 17 گوش می‌دهد. هنگام دریافت دیتاگرام، پاسخ شامل یک نقل‌قول ارسال می‌شود (داده‌های دریافتی نادیده گرفته می‌شوند). یک حمله ساده «پینگ‌پنگ» است که در آن آدرس IP بین دو ماشین دارای QOTD جعل می‌شود و باعث ارسال بسته‌ها به یکدیگر می‌شود که باعث کندی ماشین‌ها و افزایش بار شبکه می‌گردد.',
    'solution':'در سیستم‌های Unix خط مربوط به «qotd» را در /etc/inetd.conf کامنت کنید و سرویس inetd را ری‌استارت کنید. در ویندوز مقدار 0 را به کلیدهای رجیستری «HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableTcpQotd» و «HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableUdpQotd» بدهید. سپس با اجرای cmd.exe دستورهای net stop simptcp; net start simptcp را برای ری‌استارت سرویس وارد کنید.',
},
'87733':{
    'pluginName':'Unsafe AMQP Configuration',
    'description':'سرویس پروتکل صف پیام پیشرفته (AMQP) از یک یا چند مکانیزم احراز هویت پشتیبانی می‌کند که اجازه ارسال اعتبارنامه‌ها به صورت متن باز را می‌دهد.',
    'solution':'مکانیزم‌های احراز هویت متن باز را در پیکربندی AMQP غیرفعال کنید.',
},
'102803':{
    'pluginName':'Vulnerabilities in HP iLO 4 <= 2.52',
    'description':'HP Integrated Lights-Out 4 (iLO 4) نسخه‌ای کمتر یا مساوی 2.52 روی هاست نصب است. نسخه‌های 2.52 و پایین‌تر در برابر آسیب‌پذیری‌هایی آسیب‌پذیر هستند که اجازه اجرای کد از راه دور و دور زدن احراز هویت را می‌دهند.',
    'solution':'HP iLO 4 را به آخرین نسخه پایدار به‌روزرسانی کنید.',
},
'122095':{
    'pluginName':'RCE in HP iLO 4 < 2.53',
    'description':'HP Integrated Lights-Out 4 (iLO 4) نسخه‌ای کمتر از 2.53 روی هاست نصب است. نسخه‌های پایین‌تر از 2.53 آسیب‌پذیری اجرای کد از راه دور دارند.',
    'solution':'HP iLO 4 را به آخرین نسخه پایدار به‌روزرسانی کنید.',
},
'56997':{
    'pluginName':'Unsupported VMware ESX / ESXi Version',
    'description':'نسخه‌ی پشتیبانی‌نشده VMware ESX / ESXi روی هاست نصب شده است. عدم پشتیبانی یعنی تامین‌کننده دیگر اصلاحات جدیدی ارائه نمی‌دهد و محصول شامل آسیب‌پذیری‌های امنیتی خواهد بود.',
    'solution':'VMware ESX / ESXi را به نسخه‌ی پشتیبانی‌شده ارتقا دهید.',
},
'58435':{
    'pluginName':'MS12-020: RCE in RDP Protocol',
    'description':'در پیاده‌سازی پروتکل دسکتاپ از راه دور (RDP) روی ویندوز، آسیب‌پذیری اجرای کد از راه دور وجود دارد. این آسیب‌پذیری به دلیل نحوه دسترسی RDP به شیء حافظه است که به درستی مقداردهی یا حذف نشده است. مهاجم می‌تواند با ارسال بسته‌های RDP خاص سیستم را وادار به اجرای کد دلخواه کند.',
    'solution':'بروزرسانی‌های ویندوز را نصب کنید. مایکروسافت اصلاحاتی برای ویندوز XP، 2003، Vista، 2008، 7 و 2008 R2 منتشر کرده است. برای ویندوز 2000 نیز نیاز به قرارداد پشتیبانی ویژه با مایکروسافت است.',
    'see_also':'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2012/ms12-020'
},
'69552':{
    'pluginName':'Unsafe Oracle TNS Configuration',
    'description':'Oracle TNS اجازه می‌دهد سرویس‌ها از هاست‌های راه دور ثبت شوند. مهاجم می‌تواند از این مسئله برای هدایت داده‌ها از سرور یا کلاینت پایگاه داده به سیستم دلخواه خود استفاده کند. این امکان به مهاجم اجازه می‌دهد نمونه‌های پایگاه داده را دستکاری کند و حملات Denial of Service انجام دهد.',
    'solution':'دستورالعمل‌های Oracle را اعمال کنید.',
    'see_also':'https://web.archive.org/web/20170224151815/https://blogs.oracle.com/security/entry/security_alert_for_cve_2012\nhttps://www.oracle.com/technetwork/topics/security/alert-cve-2012-1675-1608180.html\nhttps://seclists.org/fulldisclosure/2012/Apr/204'
},
'55786': {
    'pluginName': 'Oracle Database Unsupported Version Detection',
    'description': 'بر اساس نسخه گزارش شده، نسخه نصب شده Oracle Database روی میزبان مورد نظر دیگر پشتیبانی نمی‌شود. عدم پشتیبانی به این معنی است که هیچ وصله امنیتی جدیدی توسط فروشنده برای این محصول منتشر نخواهد شد و در نتیجه احتمال وجود آسیب‌پذیری‌های امنیتی در این نسخه بسیار بالا است.',
    'solution': 'سیستم را به نسخه‌ای از Oracle Database که در حال حاضر پشتیبانی می‌شود ارتقا دهید.',
    'severity': '4',
    'risk_factor': 'Critical',
    'cvss_base_score': '10.0',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:C/I:C/A:C',
    'plugin_output': 'منبع نسخه: TNSLSNR برای: نسخه 11.2.0.3.0\n'
                    'نسخه نصب شده: 11.2.0.3.0\n'
                    'نسخه‌های پشتیبانی شده: 19c / 21c',
    'see_also': 'http://www.nessus.org/u?ccd068d1',
    'plugin_type': 'combined',
    'unsupported_by_vendor': 'true'
},
'90022': {
    'pluginName': 'OpenSSH < 7.2 Untrusted X11 Forwarding Fallback Security Bypass',
    'description': 'بر اساس بنر شناسایی شده، نسخه OpenSSH در حال اجرا روی میزبان مورد نظر قدیمی‌تر از 7.2 است. این نسخه به دلیل یک آسیب‌پذیری در ssh(1) که هنگام بازگشت از انتقال غیرقابل اعتماد X11 به انتقال قابل اعتماد (وقتی افزونه SECURITY توسط سرور X غیرفعال شده باشد) رخ می‌دهد، آسیب‌پذیر است. این آسیب‌پذیری می‌تواند منجر به اتصالات X11 غیرقابل اعتماد شود که توسط مهاجم از راه دور قابل سوءاستفاده است.',
    'solution': 'سیستم را به OpenSSH نسخه 7.2 یا بالاتر ارتقا دهید.',
    'severity': '4',
    'risk_factor': 'High',
    'cve': 'CVE-2016-1908',
    'cvss3_base_score': '9.8',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    'cvss_base_score': '7.5',
    'plugin_output': 'منبع نسخه: SSH-2.0-OpenSSH_6.6\n'
                    'نسخه نصب شده: 6.6\n'
                    'نسخه اصلاح شده: 7.2',
    'see_also': 'http://www.openssh.com/txt/release-7.2',
    'vuln_publication_date': '2016/02/29',
    'patch_publication_date': '2016/02/29',
    'exploit_available': 'false',
    'exploitability_ease': 'No known exploits are available'
},
'176249': {
    'pluginName': 'ESXi < 7.0 Reflected Denial of Service',
    'description': 'میزبان VMware ESXi راه دور نسخه کمتر از 7.0 دارد و تحت تاثیر آسیب‌پذیری منع سرویس بازتابی است. پروتکل Service Location Protocol (SLP) به مهاجم غیرمجاز اجازه می‌دهد سرویس‌های دلخواه را ثبت کند که می‌تواند برای انجام حمله منع سرویس با فاکتور تقویت قابل توجه استفاده شود. توجه داشته باشید که Nessus صرفاً به نسخه گزارش شده توسط برنامه اتکا کرده است و تست مستقیمی انجام نداده است.',
    'solution': 'ESXi را به نسخه 7.0 U2c، ESXi 8.0 GA یا نسخه‌های جدیدتر ارتقا دهید یا پروتکل SLP را غیرفعال کنید.',
    'severity': '3',
    'risk_factor': 'High',
    'cvss_base_score': '7.8',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:N/A:C',
    'plugin_output': 'نسخه ESXi: 6.7\nنسخه اصلاح شده: 7.0',
    'see_also': 'http://www.nessus.org/u?117c4e79\nhttps://kb.vmware.com/s/article/76372',
    'plugin_type': 'remote',
    'exploit_available': 'true',
    'exploitability_ease': 'Exploits are available',
},
'176249': {
    'pluginName': 'ESXi < 7.0 Reflected Denial of Service',
    'description': 'میزبان VMware ESXi راه دور نسخه کمتر از 7.0 دارد و تحت تاثیر آسیب‌پذیری منع سرویس بازتابی است. پروتکل Service Location Protocol (SLP) به مهاجم غیرمجاز اجازه می‌دهد سرویس‌های دلخواه را ثبت کند که می‌تواند برای انجام حمله منع سرویس با فاکتور تقویت قابل توجه استفاده شود. توجه داشته باشید که Nessus صرفاً به نسخه گزارش شده توسط برنامه اتکا کرده است و تست مستقیمی انجام نداده است.',
    'solution': 'ESXi را به نسخه 7.0 U2c، ESXi 8.0 GA یا نسخه‌های جدیدتر ارتقا دهید یا پروتکل SLP را غیرفعال کنید.',
    'severity': '3',
    'risk_factor': 'High',
    'cvss_base_score': '7.8',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:N/A:C',
    'plugin_output': 'نسخه ESXi: 6.7\nنسخه اصلاح شده: 7.0',
    'see_also': 'http://www.nessus.org/u?117c4e79\nhttps://kb.vmware.com/s/article/76372',
    'plugin_type': 'remote',
    'exploit_available': 'true',
    'exploitability_ease': 'Exploits are available',
},
'192568': {
    'pluginName': 'VMware ESXi 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0016)',
    'description': 'نسخه VMware ESXi نصب شده روی میزبان راه دور، قبل از نسخه 6.7 P07 یا 7.x قبل از 7.0 Update 3e است و به چندین آسیب‌پذیری اشاره شده در هشدار VMSA-2022-0016 مبتلا است:\n'
                   '- پاکسازی ناقص بافرهای اشتراکی چند هسته‌ای در برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده اجازه دهد از طریق دسترسی محلی اطلاعاتی را افشا کند. (CVE-2022-21123)\n'
                   '- پاکسازی ناقص بافرهای پر معماری در برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده اجازه دهد از طریق دسترسی محلی اطلاعاتی را افشا کند. (CVE-2022-21125)\n'
                   '- پاکسازی ناقص در عملیات نوشتن به رجیسترهای ویژه برای برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده اجازه دهد از طریق دسترسی محلی اطلاعاتی را افشا کند. (CVE-2022-21166)\n'
                   'توجه داشته باشید که Nessus فقط به نسخه گزارش شده توسط برنامه اتکا کرده و تست مستقیمی انجام نداده است.',
    'solution': 'VMware ESXi را به نسخه 6.7 P07، یا 7.0 U3e یا بالاتر ارتقا دهید.',
    'severity': '2',
    'risk_factor': 'Low',
    'cvss_base_score': '2.1',
    'cvss_vector': 'CVSS2#AV:L/AC:L/Au:N/C:P/I:N/A:N',
    'plugin_output': 'نسخه ESXi: 6.7\nشماره ساخت نصب شده: 18828794\nشماره ساخت اصلاح شده: 6.7 P07 (19898906)',
    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0016.html',
    'plugin_type': 'remote',
    'exploit_available': 'false',
    'exploitability_ease': 'No known exploits are available',
},
'168828': {
    'pluginName': 'ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0030)',
    'description': 'میزبان VMware ESXi راه دور با نسخه 6.5، 6.7 یا 7.0 به چندین آسیب‌پذیری مبتلا است، به شرح زیر:\n'
                   '- یک مشکل خرابی حافظه که می‌تواند منجر به فرار از سندباکس ESXi شود. (CVE-2022-31696)\n'
                   '- آسیب‌پذیری سرریز هِیپ که می‌تواند برای افشای اطلاعات مورد سوء استفاده قرار گیرد. (CVE-2022-31699)\n'
                   'توجه داشته باشید که Nessus فقط به نسخه گزارش شده توسط برنامه اتکا کرده و تست مستقیمی انجام نداده است.',
    'solution': 'به‌روزرسانی یا رفع‌مشکل مناسب را طبق توصیه تولیدکننده اعمال کنید.',
    'severity': '3',
    'risk_factor': 'Medium',
    'cvss_base_score': '6.8',
    'cvss_vector': 'CVSS2#AV:L/AC:L/Au:S/C:C/I:C/A:C',
    'plugin_output': 'نسخه ESXi: 6.7\nشماره ساخت نصب شده: 18828794\nشماره ساخت اصلاح شده: 20497097',
    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0030.html',
    'plugin_type': 'remote',
    'exploit_available': 'false',
    'exploitability_ease': 'No known exploits are available',
    'vmsa': '2022-0030',
    'iava': '2022-A-0513',
},
'152102': {
    'pluginName': 'Microsoft Windows EFSRPC NTLM Reflection Elevation of Privilege (PetitPotam) (Remote)',
    'description': (
        'میزبان راه دور تحت تأثیر آسیب‌پذیری افزایش امتیاز NTLM Reflection شناخته شده به نام "PetitPotam" قرار دارد. '
        'یک مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال درخواست خاص EFSRPC، میزبان آسیب‌پذیر را مجبور به اتصال به سرور مخرب کند. '
        'سپس مهاجم می‌تواند از یک NTLM relay برای جعل هویت میزبان هدف و احراز هویت در سرویس‌های راه دور استفاده کند.\n\n'
        'یکی از سناریوهای حمله که در KB5005413 توضیح داده شده، استفاده از این آسیب‌پذیری برای شروع جلسه NTLM به عنوان حساب ماشین کنترل‌کننده دامنه است. '
        'این جلسه سپس به یک میزبان Active Directory Certificate Services (AD CS) منتقل می‌شود تا گواهی‌نامه دریافت شود. '
        'این گواهی‌نامه می‌تواند برای حرکت جانبی در محیط دامنه استفاده شود.'
    ),
    'solution': (
        'بروزرسانی‌های ارائه شده توسط تولیدکننده را اعمال کنید. '
        'اختیاری: به راهنمایی‌های مایکروسافت در KB5005413 برای کاهش ریسک مراجعه کنید. '
        'همچنین می‌توان فیلترهای RPC را برای مسدود کردن دسترسی از راه دور به UUID های رابط مورد نیاز برای این آسیب‌پذیری پیاده‌سازی کرد.'
    ),
    'severity': '3',
    'risk_factor': 'Medium',
    'cvss_base_score': '7.5',
    'cvss_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    'plugin_output': (
        'Nessus توانست آسیب‌پذیری انعکاس NTLM را با ارسال درخواست زیر بهره‌برداری کند:\n'
        '0x00:  20 00 00 00 00 00 00 00 20 00 00 00 5C 00 5C 00\n'
        '0x10:  31 00 37 00 32 00 2E 00 31 00 36 00 2E 00 38 00\n'
        '0x20:  2E 00 31 00 30 00 5C 00 74 00 65 00 73 00 74 00\n'
        '0x30:  5C 00 53 00 65 00 74 00 74 00 69 00 6E 00 67 00\n'
        '0x40:  73 00 2E 00 69 00 6E 00 69 00 00 00 00 00 00 00\n'
        '0x50:  00 00\n\n'
        'و پاسخ زیر را دریافت کرد:\n'
        '0x00:  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\n'
        '0x10:  00 00 00 00 35 00 00 00\n'
    ),
    'see_also': [
        'https://github.com/topotam/PetitPotam',
        'https://kb.cert.org/vuls/id/405600',
        'https://msrc.microsoft.com/update-guide/vulnerability/ADV210003',
        'http://www.nessus.org/u?d0ab9e93',
    ],
    'plugin_type': 'remote',
    'exploit_available': 'true',
    'exploitability_ease': 'Exploits are available',
    'exploited_by_malware': 'true',
    'exploited_by_nessus': 'true',
    'iava': '2021-A-0374-S',
},
'100464': {
    'pluginName': 'Microsoft Windows SMBv1 Multiple Vulnerabilities',
    'description': (
        'میزبان ویندوز راه دور دارای Microsoft Server Message Block 1.0 (SMBv1) فعال است و تحت تأثیر چندین آسیب‌پذیری قرار دارد:\n\n'
        '- چندین آسیب‌پذیری افشای اطلاعات در SMBv1 به دلیل مدیریت نادرست بسته‌های SMBv1 وجود دارد. '
        'یک مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال بسته SMBv1 ویژه، اطلاعات حساس را افشا کند. '
        '(CVE-2017-0267, CVE-2017-0268, CVE-2017-0270, CVE-2017-0271, CVE-2017-0274, CVE-2017-0275, CVE-2017-0276)\n\n'
        '- چندین آسیب‌پذیری عدم دسترسی (Denial of Service) در SMBv1 به دلیل مدیریت نادرست درخواست‌ها وجود دارد. '
        'یک مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال درخواست SMB ویژه باعث توقف پاسخگویی سیستم شود. '
        '(CVE-2017-0269, CVE-2017-0273, CVE-2017-0280)\n\n'
        '- چندین آسیب‌پذیری اجرای کد از راه دور در SMBv1 به دلیل مدیریت نادرست بسته‌های SMBv1 وجود دارد. '
        'یک مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال بسته SMBv1 ویژه کد دلخواه اجرا کند. '
        '(CVE-2017-0272, CVE-2017-0277, CVE-2017-0278, CVE-2017-0279)\n\n'
        'با توجه به پیکربندی سیاست امنیتی میزبان، این افزونه همیشه نمی‌تواند به درستی تعیین کند که آیا میزبان ویندوز آسیب‌پذیر است یا خیر، '
        'به خصوص اگر نسخه‌های ویندوز بالاتر (مانند ویندوز 8.1، 10، 2012 و ...) اجرا شود و دسترسی به نام لوله‌ها و اشتراک‌ها از راه دور و ناشناس مجاز باشد. '
        'توصیه نمی‌شود چنین پیکربندی‌ای داشته باشید و میزبان باید به صورت محلی با استفاده از افزونه‌های مناسب بررسی شود.'
    ),
    'solution': (
        'بروزرسانی امنیتی مناسب برای نسخه ویندوز خود را اعمال کنید:\n\n'
        '- Windows Server 2008     : KB4018466\n'
        '- Windows 7               : KB4019264\n'
        '- Windows Server 2008 R2  : KB4019264\n'
        '- Windows Server 2012     : KB4019216\n'
        '- Windows 8.1 / RT 8.1    : KB4019215\n'
        '- Windows Server 2012 R2  : KB4019215\n'
        '- Windows 10              : KB4019474\n'
        '- Windows 10 Version 1511 : KB4019473\n'
        '- Windows 10 Version 1607 : KB4019472\n'
        '- Windows 10 Version 1703 : KB4016871\n'
        '- Windows Server 2016     : KB4019472'
    ),
    'severity': '3',
    'risk_factor': 'High',
    'cvss_base_score': '8.1',
    'cvss_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
    'exploit_available': 'false',
    'exploitability_ease': 'No known exploits are available',
    'plugin_type': 'remote',
    'mskb': [
        '4016871', '4018466', '4019213', '4019214', '4019215',
        '4019216', '4019263', '4019264', '4019472', '4019473', '4019474',
    ],
    'see_also': [
        'http://www.nessus.org/u?c21268d4',
        'http://www.nessus.org/u?b9253982',
        'http://www.nessus.org/u?23802c83',
        'http://www.nessus.org/u?8313bb60',
        'http://www.nessus.org/u?7677c678',
        'http://www.nessus.org/u?36da236c',
        'http://www.nessus.org/u?0981b934',
        'http://www.nessus.org/u?c88efefa',
        'http://www.nessus.org/u?695bf5cc',
        'http://www.nessus.org/u?459a1e8c',
        'http://www.nessus.org/u?ea45bbc5',
        'http://www.nessus.org/u?4195776a',
        'http://www.nessus.org/u?fbf092cf',
        'http://www.nessus.org/u?8c0cc566',
    ],
    'plugin_publication_date': '2017/05/26',
    'plugin_modification_date': '2019/11/13',
    'synopsis': 'میزبان ویندوز راه دور تحت تأثیر چندین آسیب‌پذیری قرار دارد.',
    'vuln_publication_date': '2017/05/09',
},
'97833': {
    'pluginName': 'MS17-010: Security Update for Microsoft Windows SMB Server (4013389) (ETERNALBLUE) (ETERNALCHAMPION) (ETERNALROMANCE) (ETERNALSYNERGY) (WannaCry) (EternalRocks) (Petya) (uncredentialed check)',
    'description': (
        'میزبان ویندوز راه دور تحت تأثیر آسیب‌پذیری‌های زیر در پروتکل SMBv1 قرار دارد:\n\n'
        '- چندین آسیب‌پذیری اجرای کد از راه دور به دلیل مدیریت نادرست درخواست‌ها در Microsoft SMBv1 وجود دارد. '
        'مهاجم می‌تواند بدون احراز هویت و از راه دور با ارسال بسته‌های خاص، کد دلخواه را روی سیستم اجرا کند. '
        '(CVE-2017-0143, CVE-2017-0144, CVE-2017-0145, CVE-2017-0146, CVE-2017-0148)\n\n'
        '- یک آسیب‌پذیری افشای اطلاعات به دلیل مدیریت نادرست درخواست‌ها در SMBv1 وجود دارد که مهاجم از راه دور می‌تواند از آن برای افشای اطلاعات حساس استفاده کند. '
        '(CVE-2017-0147)\n\n'
        'چهار آسیب‌پذیری ETERNALBLUE، ETERNALCHAMPION، ETERNALROMANCE و ETERNALSYNERGY، توسط گروه Shadow Brokers در تاریخ 2017/04/14 افشا شدند. '
        'باج‌افزارهایی نظیر WannaCry و Petya از این آسیب‌پذیری‌ها بهره‌برداری کرده‌اند. EternalRocks نیز یک کرم اینترنتی است که از چندین آسیب‌پذیری گروه Equation Group استفاده می‌کند.'
    ),
    'solution': (
        'مایکروسافت مجموعه‌ای از وصله‌های امنیتی برای سیستم‌عامل‌های مختلف ویندوز منتشر کرده است، از جمله ویندوز XP، 2003 و 8 که پشتیبانی رسمی نمی‌شوند.\n\n'
        'برای سیستم‌عامل‌هایی که دیگر پشتیبانی نمی‌شوند، مایکروسافت توصیه می‌کند استفاده از SMBv1 را متوقف کرده و طبق KB2696547 آن را غیرفعال کنید.\n'
        'همچنین توصیه می‌شود پورت TCP 445 در تمام تجهیزات مرزی شبکه مسدود شود. برای SMB روی NetBIOS API نیز پورت‌های TCP 137 / 139 و UDP 137 / 138 مسدود شوند.'
    ),
    'severity': '3',
    'risk_factor': 'High',
    'cvss_base_score': '9.3',
    'cvss_vector': 'CVSS2#AV:N/AC:M/Au:N/C:C/I:C/A:C',
    'cvss3_base_score': '8.1',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
    'exploit_available': 'true',
    'exploitability_ease': 'Exploits are available',
    'exploit_framework_canvas': 'true',
    'exploit_framework_core': 'true',
    'exploit_framework_metasploit': 'true',
    'metasploit_name': 'SMB DOUBLEPULSAR Remote Code Execution',
    'plugin_type': 'remote',
    'mskb': [
        '4012212', '4012213', '4012214', '4012215', '4012216',
        '4012217', '4012606', '4013198', '4013429', '4012598'
    ],
    'see_also': [
        'http://www.nessus.org/u?68fc8eff',
        'http://www.nessus.org/u?321523eb',
        'http://www.nessus.org/u?065561d0',
        'http://www.nessus.org/u?d9f569cf',
        'https://blogs.technet.microsoft.com/filecab/2016/09/16/stop-using-smb1/',
        'http://www.nessus.org/u?b9d9ebf9',
        'http://www.nessus.org/u?8dcab5e4',
        'http://www.nessus.org/u?234f8ef8',
        'http://www.nessus.org/u?4c7e0cf3',
        'https://github.com/stamparm/EternalRocks/',
        'http://www.nessus.org/u?59db5b5b'
    ],
    'plugin_publication_date': '2017/03/20',
    'plugin_modification_date': '2022/05/25',
    'synopsis': 'میزبان ویندوز راه دور تحت تأثیر چندین آسیب‌پذیری قرار دارد.',
    'vuln_publication_date': '2017/03/14',
},
'26920': {
    'pluginName': 'SMB NULL Session Authentication',
    'description': (
        'میزبان راه دور پروتکل SMB را اجرا می‌کند و امکان ورود به برخی pipeهای سیستم '
        '(مانند browser یا spoolss) بدون ارائه نام کاربری یا گذرواژه (NULL session) وجود دارد.\n\n'
        'بسته به پیکربندی سیستم، ممکن است مهاجم راه دور و بدون احراز هویت بتواند از این آسیب‌پذیری '
        'برای دسترسی به اطلاعاتی درباره میزبان استفاده کند.'
    ),
    'solution': 'برای دریافت راه‌حل مناسب با پیکربندی فعلی، با فروشنده محصول تماس بگیرید.',
    'severity': '3',
    'risk_factor': 'High',
    'cvss_base_score': '7.5',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P',
    'cvss_temporal_score': '6.5',
    'cvss_temporal_vector': 'CVSS2#E:H/RL:OF/RC:C',
    'cvss3_base_score': '7.3',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L',
    'cvss3_temporal_score': '7.0',
    'cvss3_temporal_vector': 'CVSS:3.0/E:H/RL:O/RC:C',
    'exploit_available': 'true',
    'exploitability_ease': 'Exploits are available',
    'plugin_type': 'remote',
    'plugin_publication_date': '2007/10/04',
    'plugin_modification_date': '2022/10/07',
    'synopsis': 'امکان ورود بدون احراز هویت به میزبان راه دور از طریق نشست NULL وجود دارد.',
    'vuln_publication_date': '1999/07/14',
    'plugin_output': (
        'امکان اتصال به pipeهای زیر با استفاده از نشست NULL وجود دارد:\n'
        '  - browser'
    ),
    'cve': ['CVE-1999-0519', 'CVE-1999-0520', 'CVE-2002-1117'],
    'bid': ['494'],
    'cpe': ['cpe:/o:microsoft:windows', 'cpe:/a:samba:samba'],
    'see_also': [
        'http://www.nessus.org/u?e32d594f',
        'http://www.nessus.org/u?9182e66b',
        'http://www.nessus.org/u?a33fe205',
    ],
},
'42873': {
    'pluginName': 'SSL Medium Strength Cipher Suites Supported (SWEET32)',
    'description': (
        'میزبان راه دور از cipherهایی در SSL استفاده می‌کند که رمزنگاری با قدرت متوسط ارائه می‌دهند. '
        'از دید Nessus، رمزنگاری متوسط شامل الگوریتم‌هایی با طول کلید بین 64 بیت تا کمتر از 112 بیت، '
        'یا استفاده از مجموعه رمزنگاری 3DES است.\n\n'
        'اگر مهاجم در همان شبکه فیزیکی میزبان باشد، دور زدن رمزنگاری متوسط به‌طور قابل‌توجهی آسان‌تر است.'
    ),
    'solution': 'در صورت امکان، نرم‌افزار آسیب‌پذیر را طوری پیکربندی کنید که از cipherهای با قدرت متوسط استفاده نکند.',
    'severity': '3',
    'risk_factor': 'Medium',
    'cvss_base_score': '5.0',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:N',
    'cvss3_base_score': '7.5',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    'exploit_available': 'false',
    'exploitability_ease': 'No known exploits are available',
    'plugin_type': 'remote',
    'plugin_publication_date': '2009/11/23',
    'plugin_modification_date': '2021/02/03',
    'synopsis': 'سرویس راه دور از cipherهای با قدرت رمزنگاری متوسط در SSL پشتیبانی می‌کند.',
    'vuln_publication_date': '2016/08/24',
    'plugin_output': (
        'Cipherهای با قدرت متوسط (کلید بین ۶۴ تا کمتر از ۱۱۲ بیت یا 3DES):\n\n'
        '  نام                           کد               تبادل کلید   احراز هویت     رمزنگاری           MAC\n'
        '  ----------------------        ----------       -----------   ------------   ----------------   --------\n'
        '  DES-CBC3-SHA                  0x00, 0x0A       RSA           RSA            3DES-CBC(168)      SHA1\n\n'
        'فیلدهای بالا عبارت‌اند از:\n'
        '{نام cipher توسط Tenable}، {کد شناسایی cipher}، تبادل کلید (Kex)، احراز هویت (Auth)، '
        'روش رمزنگاری متقارن (Encrypt)، کد احراز پیام (MAC)'
    ),
    'cve': ['CVE-2016-2183'],
    'see_also': [
        'https://www.openssl.org/blog/blog/2016/08/24/sweet32/',
        'https://sweet32.info',
    ],
},
'84638': {
    'pluginName': 'OpenSSH < 6.9 Multiple Vulnerabilities',
    'description': (
        'طبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور قدیمی‌تر از 6.9 است. بنابراین آسیب‌پذیر به چندین مشکل امنیتی زیر است:\n\n'
        '- یک نقص در تابع x11_open_helper() در فایل channels.c وجود دارد که اجازه می‌دهد اتصالات حتی پس از انقضای ForwardX11Timeout برقرار شوند. مهاجم از راه دور می‌تواند این مشکل را برای دور زدن محدودیت‌های زمان‌بندی و XSECURITY بهره‌برداری کند. (CVE-2015-5352)\n\n'
        '- ضعف‌هایی در قفل‌گذاری عامل (agent locking) برطرف شده‌اند، از جمله افزایش تأخیر در شکست، ذخیره هش رمز عبور با salt، و استفاده از تابع مقایسه ایمن در برابر زمان‌بندی.\n\n'
        '- خطای خواندن خارج از محدوده هنگام پردازش الگوهای نادرست می‌تواند باعث افشای اطلاعات یا انکار سرویس شود.\n\n'
        '- خطای خواندن خارج از محدوده هنگام پردازش گزینه EscapeChar در پیکربندی.'
    ),
    'solution': 'OpenSSH را به نسخه 6.9 یا بالاتر ارتقاء دهید.',
    'severity': '3',
    'risk_factor': 'High',
    'cvss_base_score': '8.5',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:C',
    'cvss_temporal_score': '6.3',
    'cvss_temporal_vector': 'CVSS2#E:U/RL:OF/RC:C',
    'exploit_available': 'false',
    'exploitability_ease': 'No known exploits are available',
    'plugin_type': 'remote',
    'plugin_publication_date': '2015/07/09',
    'plugin_modification_date': '2024/03/27',
    'synopsis': 'سرور SSH نصب‌شده روی میزبان راه دور به چندین آسیب‌پذیری امنیتی دچار است.',
    'vuln_publication_date': '2015/07/01',
    'plugin_output': (
        '  منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'
        '  نسخه نصب‌شده     : 6.6\n'
        '  نسخه اصلاح‌شده   : 6.9'
    ),
    'cve': ['CVE-2015-5352'],
    'bid': ['75525'],
    'see_also': [
        'http://www.openssh.com/txt/release-6.9',
        'http://www.nessus.org/u?725c4682',
    ],
},
'106608': {
    'pluginName': 'OpenSSH 5.4 < 7.1p2 Multiple Vulnerabilities',
    'description': (
        'طبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور یکی از موارد زیر است:\n'
        '- نسخه‌های 5.x قبل از 5.4\n'
        '- نسخه‌های 6.x\n'
        '- نسخه‌های 7.x قبل از 7.1p2\n\n'
        'این نسخه‌ها دارای آسیب‌پذیری‌های زیر هستند:\n\n'
        '- یک آسیب‌پذیری بالقوه در افشای اطلاعات که ممکن است به سرورهای راه دور اجازه دهد با درخواست انتقال کل یک بافر، اطلاعات حساس را از حافظه پردازش استخراج کنند. (CVE-2016-0777)\n\n'
        '- یک آسیب‌پذیری انکار سرویس (DoS) به دلیل سرریز در حافظه heap در فایل roaming_common.c (CVE-2016-0778)\n\n'
        'توجه: Nessus این آسیب‌پذیری‌ها را مستقیماً تست نکرده و تنها به نسخه گزارش‌شده توسط خود نرم‌افزار استناد کرده است.'
    ),
    'solution': 'OpenSSH را به نسخه 7.1p2 یا بالاتر ارتقاء دهید.',
    'severity': '3',
    'risk_factor': 'Medium',
    'cvss_base_score': '4.6',
    'cvss_vector': 'CVSS2#AV:N/AC:H/Au:S/C:P/I:P/A:P',
    'cvss_temporal_score': '3.4',
    'cvss_temporal_vector': 'CVSS2#E:U/RL:OF/RC:C',
    'cvss3_base_score': '8.1',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
    'cvss3_temporal_score': '7.1',
    'cvss3_temporal_vector': 'CVSS:3.0/E:U/RL:O/RC:C',
    'exploit_available': 'false',
    'exploitability_ease': 'No known exploits are available',
    'plugin_type': 'remote',
    'plugin_publication_date': '2018/02/05',
    'plugin_modification_date': '2024/03/27',
    'synopsis': 'سرور SSH نصب‌شده روی میزبان راه دور دارای چندین آسیب‌پذیری امنیتی است.',
    'vuln_publication_date': '2016/01/14',
    'plugin_output': (
        '  منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'
        '  نسخه نصب‌شده     : 6.6\n'
        '  نسخه اصلاح‌شده   : 7.1p2 / 7.2'
    ),
    'cve': ['CVE-2016-0777', 'CVE-2016-0778'],
    'bid': ['80695', '80698'],
    'see_also': [
        'http://www.openssh.com/txt/release-7.1p2'
    ],
},
'93194': {
    'pluginName': 'OpenSSH < 7.3 Multiple Vulnerabilities',
    'description': (
        'طبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور قبل از 7.3 است.\n'
        'این نسخه دارای آسیب‌پذیری‌های متعددی است:\n\n'
        '- افزایش دسترسی محلی زمانی که قابلیت UseLogin فعال باشد و PAM به گونه‌ای پیکربندی شده باشد که فایل‌های .pam_environment را از دایرکتوری خانگی بخواند. (CVE-2015-8325)\n\n'
        '- وجود یک نقص که باعث می‌شود پاسخ‌دهی به درخواست‌های احراز هویت دارای رمز عبور طولانی برای کاربران نامعتبر سریع‌تر از کاربران معتبر باشد، که می‌تواند منجر به حمله زمان‌بندی (timing attack) برای شناسایی نام‌های کاربری معتبر شود. (CVE-2016-6210)\n\n'
        '- آسیب‌پذیری انکار سرویس (DoS) در تابع auth_password() به دلیل محدود نبودن طول رمز عبور در احراز هویت با رمز. مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال رشته‌ای طولانی، مصرف پردازنده را افزایش داده و موجب شرایط DoS شود. (CVE-2016-6515)\n\n'
        '- وجود نقص نامشخص در اقدامات مقابله با حملات CBC padding oracle که به مهاجم ناشناس اجازه می‌دهد حمله زمان‌بندی انجام دهد.\n\n'
        '- نقصی به دلیل ترتیب نادرست عملیات در بررسی MAC در حالت Encrypt-then-MAC (EtM) که باعث می‌شود قبل از رمزگشایی، MAC بررسی شود. این می‌تواند منجر به افشای اطلاعات حساس از طریق حمله زمان‌بندی شود.\n\n'
        'توجه: Nessus این آسیب‌پذیری‌ها را به صورت مستقیم تست نکرده و تنها به نسخه اعلام‌شده توسط برنامه استناد کرده است.'
    ),
    'solution': 'OpenSSH را به نسخه 7.3 یا بالاتر ارتقاء دهید.',
    'severity': '3',
    'risk_factor': 'High',
    'cvss_base_score': '7.2',
    'cvss_vector': 'CVSS2#AV:L/AC:L/Au:N/C:C/I:C/A:C',
    'cvss_temporal_score': '5.6',
    'cvss_temporal_vector': 'CVSS2#E:POC/RL:OF/RC:C',
    'cvss3_base_score': '7.8',
    'cvss3_vector': 'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    'cvss3_temporal_score': '7.0',
    'cvss3_temporal_vector': 'CVSS:3.0/E:P/RL:O/RC:C',
    'exploit_available': 'true',
    'exploitability_ease': 'Exploits are available',
    'plugin_type': 'remote',
    'plugin_publication_date': '2016/08/29',
    'plugin_modification_date': '2024/03/27',
    'synopsis': 'سرور SSH نصب‌شده روی میزبان راه دور دارای چندین آسیب‌پذیری امنیتی است.',
    'vuln_publication_date': '2016/08/01',
    'plugin_output': (
        '  منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'
        '  نسخه نصب‌شده     : 6.6\n'
        '  نسخه اصلاح‌شده   : 7.3'
    ),
    'cve': ['CVE-2015-8325', 'CVE-2016-6515', 'CVE-2016-6210'],
    'bid': ['86187', '92212'],
    'see_also': [
        'http://www.openssh.com/txt/release-7.3',
        'https://marc.info/?l=openbsd-announce&m=147005433429403'
    ],
},
'96151': {
    'pluginName': 'OpenSSH < 7.4 Multiple Vulnerabilities',
    'description': (
        'طبق بنر برنامه، نسخه OpenSSH که روی هاست راه دور اجرا می‌شود، قدیمی‌تر از 7.4 است و بنابراین به چندین آسیب‌پذیری مختلف دچار است:\n\n'
        '- یک آسیب‌پذیری در ssh-agent به دلیل بارگذاری ماژول‌های PKCS#11 از مسیرهایی خارج از لیست سفید معتبر وجود دارد. '
        'یک مهاجم محلی می‌تواند با ارسال درخواست ساختگی برای بارگذاری ماژول‌های مخرب از طریق فورواردینگ agent، کد دلخواه خود را اجرا کند. '
        'برای بهره‌برداری از این آسیب‌پذیری، مهاجم باید کنترل سوکت فوروارد شده agent (روی هاست اجرای سرور sshd) و توانایی نوشتن در سیستم فایل هاست اجرای ssh-agent را داشته باشد. (CVE-2016-10009)\n\n'
        '- یک آسیب‌پذیری در sshd به دلیل ایجاد سوکت‌های یونیکس فوروارد شده با امتیازات «root» زمانی که جداسازی امتیاز غیرفعال است وجود دارد. '
        'یک مهاجم محلی می‌تواند از این طریق امتیازات خود را افزایش دهد. (CVE-2016-10010)\n\n'
        '- یک آسیب‌پذیری افشای اطلاعات در sshd در عملکرد realloc() به دلیل نشت اطلاعات کلید به فرآیندهای فرزند جدا شده هنگام خواندن کلیدها وجود دارد. '
        'ممکن است مهاجم محلی بتواند از این طریق اطلاعات حساس کلید را افشا کند. توجه شود که این نشت برای کلیدهای معمولی در عمل دیده نشده و همچنین نشت به فرایندهای فرزند دسترسی مستقیم به کلیدها را برای کاربران غیرمجاز فراهم نمی‌کند. (CVE-2016-10011)\n\n'
        '- یک آسیب‌پذیری در sshd در مدیریت حافظه مشترک مربوط به پشتیبانی فشرده‌سازی قبل از احراز هویت وجود دارد که به دلیل حذف چک محدوده توسط برخی کامپایلرهای بهینه‌ساز و دسترسی نادرست به مدیر حافظه هنگام غیرفعال بودن فشرده‌سازی رخ می‌دهد. '
        'یک مهاجم محلی می‌تواند از این طریق امتیازات خود را افزایش دهد. (CVE-2016-10012)\n\n'
        '- آسیب‌پذیری محرومیت از سرویس (DoS) در sshd هنگام پردازش پیام‌های KEXINIT وجود دارد. یک مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال پیام‌های متعدد KEXINIT، تا ۱۲۸ مگابایت حافظه برای هر اتصال مصرف کند.\n\n'
        '- آسیب‌پذیری در sshd به دلیل اعتبارسنجی نادرست محدوده‌های آدرس توسط دستورات AllowUser و DenyUsers هنگام بارگذاری پیکربندی وجود دارد. '
        'یک مهاجم محلی می‌تواند با استفاده از یک محدوده CIDR نامعتبر به بخش‌های محدود دسترسی پیدا کند.\n\n'
        'توجه داشته باشید که Nessus این مشکلات را تست نکرده و صرفاً به نسخه اعلام‌شده توسط برنامه اکتفا کرده است.'
    ),
    'solution': 'نسخه OpenSSH را به 7.4 یا بالاتر ارتقا دهید.',
    'severity': '3',
    'risk_factor': 'High',
    'cvss_base_score': '7.5',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P',
    'cvss_temporal_score': '5.9',
    'cvss_temporal_vector': 'CVSS2#E:POC/RL:OF/RC:C',
    'cvss3_base_score': '7.3',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L',
    'cvss3_temporal_score': '6.6',
    'cvss3_temporal_vector': 'CVSS:3.0/E:P/RL:O/RC:C',
    'exploit_available': 'true',
    'exploitability_ease': 'Exploits are available',
    'plugin_type': 'remote',
    'plugin_publication_date': '2016/12/27',
    'plugin_modification_date': '2024/03/27',
    'synopsis': 'سرور SSH در هاست راه دور به چندین آسیب‌پذیری دچار است.',
    'vuln_publication_date': '2016/12/19',
    'plugin_output': (
        '  Version source    : SSH-2.0-OpenSSH_6.6\n'
        '  Installed version : 6.6\n'
        '  Fixed version     : 7.4'
    ),
    'cve': [
        'CVE-2016-10009',
        'CVE-2016-10010',
        'CVE-2016-10011',
        'CVE-2016-10012',
        'CVE-2016-10708'
    ],
    'bid': ['94968', '94972', '94975', '94977'],
    'see_also': [
        'http://www.openssh.com/txt/release-7.4'
    ],
},
'35291': {
    'pluginName': 'SSL Certificate Signed Using Weak Hashing Algorithm',
    'description': (
        'خدمت راه دور از یک زنجیره گواهینامه SSL استفاده می‌کند که با الگوریتم هش ضعیف (مانند MD2، MD4، MD5 یا SHA1) امضا شده است. '
        'این الگوریتم‌های امضا به حملات برخورد (collision attacks) آسیب‌پذیر هستند. '
        'یک مهاجم می‌تواند از این آسیب‌پذیری استفاده کرده و گواهینامه‌ای با همان امضای دیجیتال تولید کند و خود را به عنوان سرویس آسیب‌دیده جا بزند.\n\n'
        'توجه داشته باشید که این افزونه تمام زنجیره‌های گواهینامه SSL امضا شده با SHA-1 که بعد از 1 ژانویه 2017 منقضی می‌شوند را به عنوان آسیب‌پذیر گزارش می‌کند. '
        'این مطابق با روند حذف تدریجی الگوریتم هش SHA-1 توسط گوگل است.\n\n'
        'گواهینامه‌هایی که در پایگاه داده CA مربوط به Nessus (known_CA.inc) قرار دارند، نادیده گرفته شده‌اند.'
    ),
    'solution': 'با مرکز صدور گواهینامه تماس گرفته و درخواست صدور مجدد گواهینامه SSL با الگوریتم هش قوی‌تر کنید.',
    'severity': '3',
    'risk_factor': 'Medium',
    'cvss_base_score': '5.0',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N',
    'cvss_temporal_score': '3.9',
    'cvss_temporal_vector': 'CVSS2#E:POC/RL:OF/RC:C',
    'cvss3_base_score': '7.5',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    'cvss3_temporal_score': '6.7',
    'cvss3_temporal_vector': 'CVSS:3.0/E:P/RL:O/RC:C',
    'exploit_available': 'true',
    'exploitability_ease': 'Exploits are available',
    'plugin_type': 'remote',
    'plugin_publication_date': '2009/01/05',
    'plugin_modification_date': '2023/12/15',
    'synopsis': 'یک گواهینامه SSL در زنجیره گواهینامه با الگوریتم هش ضعیف امضا شده است.',
    'vuln_publication_date': '2004/08/18',
    'cve': ['CVE-2004-2761', 'CVE-2005-4900'],
    'bid': ['11849', '33065'],
    'cwe': '310',
    'see_also': [
        'https://tools.ietf.org/html/rfc3279',
        'http://www.nessus.org/u?9bb87bf2',
        'http://www.nessus.org/u?e120eea1',
        'http://www.nessus.org/u?5d894816',
        'http://www.nessus.org/u?51db68aa',
        'http://www.nessus.org/u?9dc7bfba'
    ],
    'plugin_output': (
        'گواهینامه‌های زیر بخشی از زنجیره گواهینامه ارسال شده توسط هاست راه دور بوده‌اند، اما حاوی هش‌هایی هستند که ضعیف محسوب می‌شوند.\n\n'
        'Subject             : CN=SSL_Self_Signed_Fallback\n'
        'Signature Algorithm : SHA-1 With RSA Encryption\n'
        'Valid From          : May 07 07:13:59 2025 GMT\n'
        'Valid To            : May 07 07:13:59 2055 GMT\n'
        'Raw PEM certificate : \n'
        '-----BEGIN CERTIFICATE-----\n'
        'MIIDADCCAeigAwIBAgIQP+kqXuZHf7FJJIl/Gt/jBzANBgkqhkiG9w0BAQUFADA7MTkwNwYDVQQDHjAAUwBTAEwAXwBTAGUAbABmAF8AUwBpAGcAbgBlAGQAXwBGAGEAbABsAGIAYQBjAGswIBcNMjUwNTA3MDcxMzU5WhgPMjA1NTA1MDcwNzEzNTlaMDsxOTA3BgNVBAMeMABTAFMATABfAFMAZQBsAGYAXwBTAGkAZwBuAGUAZABfAEYAYQBsAGwAYgBhAGMAazCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMUciNdyTC3ZPR2W7yKdnxGKoGUaIkpXU4xubw6XLQPm3X5C3bAvUaszm+jwR8AvJ2r2MH2xLsDZaMhczmDpWH6woH3yYrk0cbU66QqNfb6brK/WewKZdO4OvvSi9z2mqaagd6VctaM8HHGMMisccPGaL+8aJMOU1QKR67dFMgGgkXbAeTG68p1TWDRUdQb5IeBA8FSeX8iujQpB2MJWY48uDhCPD+2QWmihQWFqxjC7JYftK24oWxdtmI8RWOY0uHXtWp/yoaQLtX35Tnc3kwCyNlZBO1Up3H1dxMlPQb2sma1/RFgomYR6g2LnQjSx/GcC91POpWpgnODNlOwZzg0CAwEAATANBgkqhkiG9w0BAQUFAAOCAQEAp51716ym5YICIAf3z3DsV+WoFXmSnqtw4543yttQSUb60hdq4x2gn2WzOBXqeWrDhRieT2GcBNQfXf4OsIsoPa6z1H5rKLM2VGZ6W2x6xMx797Uys1BKyPS/8R+6Pg/nTbDB0xFzpUrxjvw8zSZJutdoI7nvJwEX12g5gwi24trvJYNtXn8s017xKsSYLMsvsCnVqu0oO1jN2XSILehb5NZuc5FV0vXCscaVVxsUCXa8ju2a1vug8FzjkKnm99xUy1TsPZ/HhIoQu5oLvHYIHqVPahmFFnmux1XI182TKb/V5r4rtvE+76/n3qE7emCvfoU0gWrxFmZL3R48M/gzBQ==\n'
        '-----END CERTIFICATE-----'
    ),
},
'12218': {
    'pluginName': 'mDNS Detection (Remote Network)',
    'description': (
        'سرویس راه دور پروتکل Bonjour (که به نام‌های ZeroConf یا mDNS نیز شناخته می‌شود) را پشتیبانی می‌کند. '
        'این پروتکل اجازه می‌دهد هر کسی بتواند اطلاعاتی مانند نوع و نسخه دقیق سیستم‌عامل، نام میزبان و فهرست سرویس‌های در حال اجرا روی میزبان را کشف کند.\n\n'
        'این افزونه تلاش می‌کند mDNS را که توسط میزبان‌هایی استفاده می‌شود که در همان بخش شبکه‌ای نیستند که Nessus در آن قرار دارد، کشف کند.'
    ),
    'solution': 'در صورت تمایل، ترافیک ورودی به پورت UDP 5353 را فیلتر کنید.',
    'severity': '2',
    'risk_factor': 'Medium',
    'cvss_base_score': '5.0',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:N',
    'plugin_type': 'remote',
    'plugin_publication_date': '2004/04/28',
    'plugin_modification_date': '2021/06/28',
    'synopsis': 'امکان دریافت اطلاعات درباره میزبان راه دور وجود دارد.',
    'plugin_output': (
        'Nessus توانست اطلاعات زیر را استخراج کند:\n\n'
        '  - نام میزبان mDNS       : shobdg.local.\n\n'
        '  - سرویس‌های تبلیغ شده :\n'
        '    o نام سرویس          : shobdg [00:50:56:bd:42:83]._workstation._tcp.local.\n'
        '      شماره پورت         : 9\n'
        '    o نام سرویس          : shobdg._ssh._tcp.local.\n'
        '      شماره پورت         : 22\n\n'
        '  - نوع پردازنده         : X86_64\n'
        '  - سیستم عامل          : LINUX'
    ),
},
'57582': {
    'pluginName': 'SSL Self-Signed Certificate',
    'description': (
        'زنجیره گواهی X.509 این سرویس توسط یک مرجع صدور گواهی معتبر امضا نشده است. '
        'اگر میزبان راه دور یک سرویس عمومی و در محیط تولید باشد، این موضوع باعث می‌شود استفاده از SSL بی‌فایده شود، '
        'چرا که هر کسی می‌تواند حمله مرد میانی (MITM) علیه میزبان راه دور انجام دهد.\n\n'
        'توجه داشته باشید که این پلاگین زنجیره‌هایی که به گواهی‌هایی ختم می‌شوند که خودامضا نیستند اما توسط یک مرجع صدور گواهی ناشناخته امضا شده‌اند را بررسی نمی‌کند.'
    ),
    'solution': 'یک گواهی SSL معتبر برای این سرویس خریداری یا تولید کنید.',
    'severity': '2',
    'risk_factor': 'Medium',
    'cvss_base_score': '6.4',
    'cvss_score_rationale': 'Score based on an analysis of the vulnerability by Tenable.',
    'cvss_score_source': 'manual',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:N',
    'cvss3_base_score': '6.5',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
    'plugin_type': 'remote',
    'plugin_publication_date': '2012/01/17',
    'plugin_modification_date': '2022/06/14',
    'synopsis': 'زنجیره گواهی SSL این سرویس با یک گواهی خودامضا و ناشناخته به پایان می‌رسد.',
    'plugin_output': (
        'گواهی زیر در رأس زنجیره گواهی ارسال‌شده توسط میزبان راه دور یافت شد، '
        'اما خودامضا است و در لیست مراجع صدور گواهی شناخته شده نیست:\n\n'
        '|-Subject : CN=CA/DC=VCWan/DC=Local/C=US/ST=California/O=VCWan.tamin.org/OU=VMware Engineering'
    ),
},
'51192': {
    'pluginName': 'SSL Certificate Cannot Be Trusted',
    'description': (
        'گواهی X.509 سرور قابل اعتماد نیست. این وضعیت ممکن است به سه صورت رخ دهد که زنجیره اعتماد در آنها شکسته می‌شود:\n\n'
        '- اول، رأس زنجیره گواهی ارسال شده توسط سرور ممکن است از یک مرجع صدور گواهی عمومی شناخته شده منشعب نشده باشد. '
        'این موضوع می‌تواند زمانی اتفاق بیفتد که رأس زنجیره یک گواهی خودامضا و ناشناخته باشد یا گواهی‌های واسطه‌ای که رأس زنجیره را به یک مرجع صدور گواهی شناخته شده متصل کنند، وجود نداشته باشند.\n\n'
        '- دوم، زنجیره گواهی ممکن است حاوی گواهی باشد که در زمان اسکن معتبر نباشد؛ یعنی یا قبل از تاریخ شروع اعتبار (notBefore) باشد یا بعد از تاریخ پایان اعتبار (notAfter).\n\n'
        '- سوم، زنجیره گواهی ممکن است شامل امضایی باشد که با اطلاعات گواهی مطابقت ندارد یا قابل تأیید نیست. '
        'امضاهای نادرست با گرفتن گواهی مجدداً امضا شده توسط صادرکننده قابل اصلاح هستند. '
        'امضاهایی که قابل تأیید نیستند به دلیل استفاده صادرکننده از الگوریتم امضایی است که Nessus آن را پشتیبانی یا شناسایی نمی‌کند.\n\n'
        'اگر میزبان راه دور یک میزبان عمومی در محیط تولید باشد، هرگونه شکستی در زنجیره، تأیید اصالت و هویت سرور وب توسط کاربران را دشوارتر می‌کند و احتمال حملات مرد میانی را افزایش می‌دهد.'
    ),
    'solution': 'یک گواهی SSL معتبر برای این سرویس خریداری یا تولید کنید.',
    'severity': '2',
    'risk_factor': 'Medium',
    'cvss_base_score': '6.4',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:N',
    'cvss3_base_score': '6.5',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
    'plugin_type': 'remote',
    'plugin_publication_date': '2010/12/15',
    'plugin_modification_date': '2020/04/27',
    'synopsis': 'گواهی SSL این سرویس قابل اعتماد نیست.',
    'plugin_output': (
        'گواهی زیر در رأس زنجیره گواهی ارسال‌شده توسط میزبان راه دور یافت شد، '
        'اما توسط یک مرجع صدور گواهی ناشناس امضا شده است:\n\n'
        '|-Subject : C=US/ST=California/L=Palo Alto/O=VMware/OU=VMware Engineering/CN=esx2.shroudehen.org/E=vmca@vmware.com\n'
        '|-Issuer  : CN=CA/DC=VCWan/DC=Local/C=US/ST=California/O=VCWan.tamin.org/OU=VMware Engineering'
    ),
},
'192568': {
    'pluginName': 'VMware ESXi 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0016)',
    'description': (
        'نسخه VMware ESXi نصب شده روی میزبان راه دور قبل از 6.7 P07 یا 7.x قبل از 7.0 Update 3e است. '
        'بنابراین تحت تأثیر چندین آسیب‌پذیری است که در توصیه‌نامه VMSA-2022-0016 ذکر شده‌اند:\n\n'
        '- پاک‌سازی ناقص بافرهای مشترک چند هسته‌ای در برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده '
        'اجازه دهد از طریق دسترسی محلی افشای اطلاعات انجام دهد. (CVE-2022-21123)\n\n'
        '- پاک‌سازی ناقص بافرهای میکرومعماری روی برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده '
        'اجازه دهد از طریق دسترسی محلی افشای اطلاعات انجام دهد. (CVE-2022-21125)\n\n'
        '- پاک‌سازی ناقص در عملیات نوشتن در رجیسترهای خاص روی برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده '
        'اجازه دهد از طریق دسترسی محلی افشای اطلاعات انجام دهد. (CVE-2022-21166)\n\n'
        'توجه داشته باشید Nessus این موارد را تست نکرده و صرفاً به نسخه اعلام شده توسط برنامه اعتماد کرده است.'
    ),
    'solution': 'به VMware ESXi نسخه 6.7 P07 یا 7.0 U3e یا نسخه‌های بالاتر ارتقاء دهید.',
    'severity': '2',
    'risk_factor': 'Low',
    'cvss_base_score': '2.1',
    'cvss_vector': 'CVSS2#AV:L/AC:L/Au:N/C:P/I:N/A:N',
    'cvss3_base_score': '5.5',
    'cvss3_vector': 'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    'plugin_type': 'remote',
    'plugin_publication_date': '2024/03/26',
    'plugin_modification_date': '2024/05/20',
    'synopsis': 'میزبان راه دور VMware ESXi تحت تأثیر چندین آسیب‌پذیری است.',
    'plugin_output': (
        'ESXi version    : 6.7\n'
        'Installed build : 18828794\n'
        'Fixed build     : 6.7 P07 (19898906)'
    ),
    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0016.html',
    'exploit_available': 'false',
    'exploitability_ease': 'No known exploits are available',
},
'192466': {
    'pluginName': 'VMware ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0020)',
    'description': (
        'میزبان راه دور VMware ESXi نسخه 6.5، 6.7 یا 7.0 است و تحت تأثیر چندین آسیب‌پذیری قرار دارد، به شرح زیر:\n\n'
        '- نسل‌های 6 تا 8 پردازنده‌های Intel تحت تأثیر نوع جدیدی از آسیب‌پذیری Spectre هستند که می‌تواند تدابیر retpoline '
        'در کرنل را دور زده و داده‌های دلخواه را افشا کند. مهاجم با دسترسی کاربر غیرمجاز می‌تواند دستورهای بازگشت را ربوده و '
        'اجرای کد حدس‌زده دلخواه را در شرایط خاص وابسته به ریزمعماری انجام دهد. (CVE-2022-29901)\n\n'
        '- اشتراک‌گذاری غیرشفاف اهداف شاخص بازگشت بین کانتکست‌ها در برخی پردازنده‌های Intel(R) ممکن است به کاربر مجاز اجازه دهد '
        'از طریق دسترسی محلی افشای اطلاعات انجام دهد. (CVE-2022-26373)\n\n'
        '- مستعارها در پیش‌بینی شاخه ممکن است باعث شود برخی پردازنده‌های AMD شاخه اشتباهی را پیش‌بینی کنند که ممکن است به افشای اطلاعات منجر شود. (CVE-2022-23825)\n\n'
        'توجه داشته باشید Nessus این موارد را تست نکرده و صرفاً به نسخه اعلام شده توسط برنامه اعتماد کرده است.'
    ),
    'solution': 'پچ یا راه‌حل مناسب ارائه شده در توصیه‌نامه فروشنده را اعمال کنید.',
    'severity': '2',
    'risk_factor': 'Medium',
    'cvss_base_score': '6.8',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:S/C:C/I:N/A:N',
    'cvss3_base_score': '6.5',
    'cvss3_vector': 'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',
    'plugin_type': 'remote',
    'plugin_publication_date': '2024/03/22',
    'plugin_modification_date': '2024/03/25',
    'synopsis': 'میزبان راه دور VMware ESXi تحت تأثیر چندین آسیب‌پذیری است.',
    'plugin_output': (
        'ESXi version    : 6.7\n'
        'Installed build : 18828794\n'
        'Fixed build     : 19997733'
    ),
    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0020.html',
    'exploit_available': 'false',
    'exploitability_ease': 'No known exploits are available',
    'vmsa': '2022-0020',
    'cea-id': 'CEA-2022-0026',
    'vuln_publication_date': '2022/07/12',
    'xref': ['VMSA:2022-0020', 'CEA-ID:CEA-2022-0026'],
},
'11138': {
    'pluginName': 'Citrix Published Applications Remote Enumeration',
    'description': (
        'امکان دارد یک مهاجم از راه دور بتواند برنامه‌های منتشر شده که روی سرور Citrix آسیب‌پذیر مجاز هستند را فهرست کند.'
    ),
    'solution': 'برای نکات امنیتی مرتبط با این سرویس، به توصیه‌نامه‌های مرجع شده مراجعه کنید.',
    'severity': '2',
    'risk_factor': 'Medium',
    'cvss_base_score': '5.0',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:N',
    'cvss_temporal_score': '3.7',
    'cvss_temporal_vector': 'CVSS2#E:U/RL:OF/RC:C',
    'plugin_type': 'remote',
    'plugin_publication_date': '2002/10/09',
    'plugin_modification_date': '2020/12/22',
    'synopsis': 'سرویس راه دور Citrix تحت تأثیر آسیب‌پذیری افشای اطلاعات است.',
    'exploit_available': 'true',
    'exploitability_ease': 'No exploit is required',
    'script_version': '1.26',
    'see_also': (
        'https://packetstormsecurity.com/files/29932/hackingcitrix.txt.html\n'
        'https://seclists.org/bugtraq/2002/Sep/292'
    ),
},

'162529': {
    'pluginName': 'SMB NULL Session Authentication (Domain Controller)',
    'description': (
        'میزبان راه دور در حال اجرای پروتکل SMB است. امکان ورود به pipe های netlogon، lsarpc یا samr با استفاده از '
        'جلسه NULL (بدون نام کاربری یا رمز عبور) وجود دارد.\n\n'
        'با توجه به پیکربندی، ممکن است مهاجم از راه دور و بدون احراز هویت بتواند از این آسیب‌پذیری برای کسب اطلاعات '
        'در مورد میزبان راه دور استفاده کند.'
    ),
    'solution': 'لطفاً با فروشنده محصول تماس بگیرید تا راه‌حل‌های پیشنهادی را دریافت کنید.',
    'severity': '0',
    'risk_factor': 'None',
    'plugin_type': 'remote',
    'plugin_publication_date': '2022/06/24',
    'plugin_modification_date': '2022/06/24',
    'synopsis': 'امکان ورود به میزبان ویندوز راه دور با استفاده از جلسه NULL وجود دارد.',
    'plugin_output': (
        'امکان اتصال به pipeهای زیر وجود داشت:\n'
        '  - netlogon\n'
        '  - lsarpc\n'
        '  - samr\n'
    ),
},
'104743': {
    'pluginName': 'TLS Version 1.0 Protocol Detection',
    'description': (
        'سرویس راه دور اتصالات رمزنگاری شده با استفاده از TLS نسخه 1.0 را می‌پذیرد. TLS 1.0 دارای تعدادی اشکال '
        'رمزنگاری است. پیاده‌سازی‌های مدرن TLS 1.0 برخی از این مشکلات را کاهش داده‌اند، اما نسخه‌های جدیدتر TLS مانند 1.2 و 1.3 '
        'برای مقابله با این اشکالات طراحی شده‌اند و باید هر زمان ممکن استفاده شوند.\n\n'
        'از 31 مارس 2020، نقاط پایانی که TLS 1.2 یا بالاتر را فعال نکرده‌اند، دیگر به‌درستی با مرورگرهای اصلی و فروشندگان بزرگ '
        'کار نخواهند کرد.\n\n'
        'استاندارد PCI DSS نسخه 3.2 الزامی می‌کند که TLS 1.0 به طور کامل تا 30 ژوئن 2018 غیرفعال شود، به جز ترمینال‌های POS POI '
        '(و نقاط پایان SSL/TLS که به آن‌ها متصل می‌شوند) که بتوان تأیید کرد در برابر هیچ آسیب‌پذیری شناخته‌شده‌ای آسیب‌پذیر نیستند.'
    ),
    'solution': 'پشتیبانی از TLS 1.2 و 1.3 را فعال کنید و پشتیبانی از TLS 1.0 را غیرفعال نمایید.',
    'severity': '2',
    'risk_factor': 'Medium',
    'cvss_base_score': '6.1',
    'cvss_vector': 'CVSS2#AV:N/AC:H/Au:N/C:C/I:P/A:N',
    'cvss3_base_score': '6.5',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N',
    'plugin_type': 'remote',
    'plugin_publication_date': '2017/11/22',
    'plugin_modification_date': '2023/04/19',
    'synopsis': 'سرویس راه دور ترافیک را با استفاده از نسخه قدیمی TLS رمزنگاری می‌کند.',
    'plugin_output': 'TLSv1 فعال است و سرور حداقل یک الگوریتم رمزنگاری پشتیبانی می‌کند.',
    'script_version': '1.10',
    'see_also': 'https://tools.ietf.org/html/draft-ietf-tls-oldversions-deprecate-00',
    'xref': 'CWE:327',
},
'157288': {
    'pluginName': 'TLS Version 1.1 Deprecated Protocol',
    'description': (
        'سرویس راه دور اتصالات رمزنگاری شده با استفاده از TLS 1.1 را می‌پذیرد. TLS 1.1 از الگوریتم‌های رمزنگاری '
        'جدید و توصیه‌شده پشتیبانی نمی‌کند. الگوریتم‌هایی که رمزنگاری را پیش از محاسبه MAC انجام می‌دهند و حالت‌های '
        'رمزنگاری احراز هویت‌شده مانند GCM با TLS 1.1 قابل استفاده نیستند.\n\n'
        'از تاریخ 31 مارس 2020، نقاط پایانی که از TLS 1.2 یا بالاتر پشتیبانی نمی‌کنند، دیگر به‌درستی با مرورگرها '
        'و فروشندگان بزرگ کار نخواهند کرد.'
    ),
    'solution': 'پشتیبانی از TLS 1.2 و/یا 1.3 را فعال و پشتیبانی از TLS 1.1 را غیرفعال نمایید.',
    'severity': '2',
    'risk_factor': 'Medium',
    'cvss_base_score': '6.1',
    'cvss_vector': 'CVSS2#AV:N/AC:H/Au:N/C:C/I:P/A:N',
    'cvss3_base_score': '6.5',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N',
    'plugin_type': 'remote',
    'plugin_publication_date': '2022/04/04',
    'plugin_modification_date': '2024/05/14',
    'synopsis': 'سرویس راه دور ترافیک را با استفاده از نسخه قدیمی TLS رمزنگاری می‌کند.',
    'plugin_output': 'TLSv1.1 فعال است و سرور حداقل یک الگوریتم رمزنگاری را پشتیبانی می‌کند.',
    'script_version': '1.4',
    'see_also': 'https://datatracker.ietf.org/doc/html/rfc8996, http://www.nessus.org/u?c8ae820d',
    'xref': 'CWE:327',
},
'45411': {
    'pluginName': 'SSL Certificate with Wrong Hostname',
    'description': (
        'فیلد commonName (CN) در گواهی SSL ارائه‌شده برای این سرویس مربوط به ماشین دیگری است.'
    ),
    'solution': 'یک گواهی SSL معتبر برای این سرویس تهیه یا ایجاد کنید که hostname صحیح را شامل شود.',
    'severity': '2',
    'risk_factor': 'Medium',
    'cvss_base_score': '5.0',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N',
    'cvss3_base_score': '5.3',
    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
    'plugin_type': 'remote',
    'plugin_publication_date': '2010/04/03',
    'plugin_modification_date': '2020/04/27',
    'synopsis': 'گواهی SSL برای این سرویس متعلق به یک hostname متفاوت است.',
    'plugin_output': (
        'شناسه‌هایی که Nessus شناسایی کرده:\n\n'
        '  182.16.142.9\n'
        '  182.16.142.9\n\n'
        'Common Name در گواهی:\n\n'
        '  ShobAD1.ShRoudehen.org'
    ),
    'script_version': '1.20',
},
'10539': {
    'pluginName': 'DNS Server Recursive Query Cache Poisoning Weakness',
    'description': (
        'امکان دارد سرور DNS راه دور، به درخواست‌هایی برای نام‌های دامنهٔ شخص ثالث پاسخ دهد.\n\n'
        'اگر این سرور DNS داخلی شما باشد، مسیر حمله ممکن است فقط به کارکنان یا مهمانان (در صورت داشتن دسترسی) محدود شود.\n\n'
        'اگر این سرور DNS عمومی باشد، امکان استفاده از آن برای resolve کردن دامنه‌هایی نظیر www.nessus.org برای هر کاربری وجود دارد.\n'
        'این موضوع اجازه می‌دهد مهاجمین حملات cache poisoning را علیه این سرور DNS انجام دهند.\n\n'
        'در صورت پشتیبانی این میزبان از recursive query از طریق UDP، ممکن است از آن برای حملات منع سرویس (DoS) به عنوان واسطه استفاده شود.'
    ),
    'solution': (
        'محدودسازی پرس‌وجوهای بازگشتی فقط به میزبان‌هایی که باید از این سرور DNS استفاده کنند (مانند میزبان‌های LAN).\n\n'
        'در BIND 8 می‌توانید از دستور `allow-recursion` در بخش `options` فایل named.conf استفاده کنید.\n'
        'در BIND 9، ابتدا یک گروه از آدرس‌های داخلی را با `acl` تعریف کرده و سپس در بلوک options بنویسید:\n'
        '`allow-recursion { hosts_defined_in_acl };`\n\n'
        'اگر از نرم‌افزار DNS دیگری استفاده می‌کنید، به مستندات آن مراجعه کنید.'
    ),
    'severity': '2',
    'risk_factor': 'Medium',
    'cvss_base_score': '5.0',
    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N',
    'cvss_temporal_score': '3.7',
    'cvss_temporal_vector': 'CVSS2#E:U/RL:OF/RC:C',
    'plugin_type': 'remote',
    'plugin_publication_date': '2000/10/27',
    'plugin_modification_date': '2018/06/27',
    'vuln_publication_date': '1997/08/01',
    'synopsis': 'سرور DNS راه دور اجازه اجرای query بازگشتی از سمت میزبان اسکن را می‌دهد.',
    'plugin_output': '',
    'script_version': '1.48',
    'see_also': 'http://www.nessus.org/u?c4dcf24a',
    'xref': 'CERT-CC:CA-1997-22',
    'cve': 'CVE-1999-0024',
    'bid': ['136', '678'],
    'cpe': 'cpe:/a:isc:bind',
},
'idididid1':{
    'pluginName':'',
    'description':'',
    'solution':'',
    'see_also':''
},
}
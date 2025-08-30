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
	},   "64394": {    "pluginName": "اجرای کد از راه دور در Portable SDK for UPnP Devices کمتر از 1.6.18",    "description": "نسخه استفاده شده از Portable SDK for UPnP Devices در برابر چندین آسیب‌پذیری بحرانی حساس است که اجازه اجرای کد دلخواه به صورت از راه دور را در سیستم آسیب‌پذیر می‌دهد.",    "solution": "کتابخانه libupnp را به آخرین نسخه پایدار به‌روزرسانی کنید. اگر libupnp به عنوان کتابخانه جانبی توسط برنامه دیگری استفاده می‌شود، با ارائه‌دهنده آن برنامه برای اصلاح تماس بگیرید.",    "see_also": "https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20130129-upnp\nhttps://cert-portal.siemens.com/productcert/pdf/ssa-963338.pdf"  },  "34460": {    "pluginName": "نسخه پشتیبانی نشده وب‌سرور",    "description": "در میزبان‌ها نسخه‌های قدیمی و غیرپشتیبانی شده از وب‌سرورها نصب شده‌اند. نبود پشتیبانی به این معناست که سازنده محصول به‌روزرسانی‌های امنیتی جدیدی ارائه نخواهد کرد و در نتیجه وب‌سرور آسیب‌پذیری‌های امنیتی خواهد داشت.",    "solution": "وب‌سرورها را به آخرین نسخه‌های پایدار به‌روزرسانی کنید."  },  "12085": {    "pluginName": "فایل‌های پیش‌فرض Apache Tomcat",    "description": "در وب‌سرور Apache Tomcat فایل‌هایی مانند صفحه خطای پیش‌فرض، صفحه فهرست پیش‌فرض، نمونه‌های JSP و/یا نمونه‌های servlet در دسترس هستند. این فایل‌ها باید حذف شوند زیرا ممکن است به مهاجم کمک کنند تا اطلاعاتی درباره Tomcat نصب شده یا میزبان کسب کند.",    "solution": "صفحه فهرست پیش‌فرض را حذف کرده و نمونه‌های JSP و servlet را پاک کنید. طبق راهنمای Tomcat یا OWASP صفحه خطای پیش‌فرض را جایگزین یا تغییر دهید.",    "see_also": "https://www.owasp.org/index.php/Securing_tomcat\nhttps://cwiki.apache.org/confluence/display/TOMCAT/Miscellaneous#Miscellaneous-Q6"  },  "62694": {    "pluginName": "پشتیبانی Internet Key Exchange (IKE) از حالت Aggressive با کلید پیش‌اشتراک",    "description": "خدمت IKE حالت Aggressive را پشتیبانی می‌کند. چنین پیکربندی می‌تواند به مهاجم اجازه دهد کلید پیش‌اشتراک (PSK) گیت‌وی VPN را به دست آورد و به شبکه‌های خصوصی دسترسی غیرمجاز پیدا کند.",    "solution": "حالت Aggressive را در صورت عدم استفاده غیرفعال کنید. در صورت امکان از کلید پیش‌اشتراک برای احراز هویت استفاده نکنید. در صورت اجبار به استفاده، از کلیدهای قوی بهره ببرید. در صورت امکان اجازه ندهید VPN از هر IP متصل شود.",    "see_also": "http://www.nessus.org/u?8d6444d2\nhttps://www.ernw.de/download/pskattack.pdf\nhttps://www.securityfocus.com/bid/7423"  },  "125313": {    "pluginName": "آسیب‌پذیری پروتکل Microsoft RDP (BlueKeep)",    "description": "میزبان از راه دور در برابر آسیب‌پذیری اجرای کد از راه دور (RCE) در پروتکل Remote Desktop (RDP) آسیب‌پذیر است. مهاجم غیرمجاز می‌تواند با ارسال درخواست‌های خاص کد دلخواه را روی میزبان دارای نسخه آسیب‌پذیر سیستم عامل ویندوز اجرا کند.",    "solution": "مایکروسافت پچ‌هایی برای ویندوز XP، 2003، 2008، 7 و 2008 R2 ارائه داده است. توصیه می‌شود احراز هویت سطح شبکه (NLA) فعال شود و وصله‌های امنیتی نصب گردد.",    "see_also": "https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0708\nhttps://support.microsoft.com/ru-ru/help/4500705/customer-guidance-for-cve-2019-0708"  },  "97833": {    "pluginName": "MS17-010: آسیب‌پذیری‌های متعدد در SMB",    "description": "میزبان ویندوز در برابر چندین آسیب‌پذیری SMBv1 آسیب‌پذیر است. این آسیب‌پذیری‌ها امکان اجرای کد از راه دور را فراهم می‌کنند. چندین اکسپلویت مانند ETERNALBLUE و برنامه‌های باج‌افزاری مانند WannaCry از این آسیب‌پذیری‌ها سوءاستفاده می‌کنند.",    "solution": "مایکروسافت وصله‌هایی برای نسخه‌های مختلف ویندوز منتشر کرده است. توصیه می‌شود به‌روزرسانی‌های امنیتی مربوطه نصب شود و در صورت استفاده از سیستم‌عامل‌های قدیمی SMBv1 غیرفعال شود و پورت‌های مرتبط مسدود گردد.",    "see_also": "https://support.microsoft.com/en-us/help/2696547/how-to-detect-enable-and-disable-smbv1-smbv2-and-smbv3-in-windows-and"  },  "10882": {    "pluginName": "پیکربندی ناامن SSH",    "description": "SSH از نسخه‌های پروتکل SSH 1.33 و/یا 1.5 پشتیبانی می‌کند. این نسخه‌ها رمزنگاری ایمن ندارند و نباید استفاده شوند.",    "solution": "توصیه می‌شود پشتیبانی از نسخه 1 پروتکل SSH غیرفعال شود."  },  "130458": {    "pluginName": "اجرای کد از راه دور در SolarWinds Dameware Mini Remote Control",    "description": "SolarWinds Dameware Mini Remote Control روی میزبان از راه دور به دلیل عدم بررسی صحیح داده‌های ورودی آسیب‌پذیر به اجرای کد از راه دور است. مهاجم غیرمجاز می‌تواند کد دلخواه اجرا کند.",    "solution": "نسخه SolarWinds Dameware Mini Remote Control را به آخرین نسخه پایدار که این آسیب‌پذیری را رفع کرده به‌روزرسانی کنید.",    "see_also": "https://support.solarwinds.com/SuccessCenter/s/article/Dameware-Mini-Remote-Control-12-1-0-Hotfix-3-Release-Notes?language=en_US"  },  "58987": {    "pluginName": "نسخه پشتیبانی نشده PHP",    "description": "وب‌سایت از نسخه‌ای از PHP استفاده می‌کند که دیگر پشتیبانی نمی‌شود. نبود پشتیبانی به معنی عدم دریافت وصله‌های امنیتی جدید است و نسخه‌های قدیمی دارای چندین آسیب‌پذیری هستند.",    "solution": "PHP را به آخرین نسخه پایدار به‌روزرسانی کنید."  },  "142591": {    "pluginName": "آسیب‌پذیری‌های متعدد در PHP",    "description": "نسخه استفاده شده از PHP دارای آسیب‌پذیری‌هایی است که امکان اجرای کد از راه دور و حملات DoS را فراهم می‌کند.",    "solution": "PHP را به آخرین نسخه پایدار به‌روزرسانی کنید."  },  "12217": {    "pluginName": "سرور DNS اجازه Cache Snooping می‌دهد",    "description": "سرور DNS به درخواست‌های دامنه‌های خارجی بدون بیت بازگشتی پاسخ می‌دهد. این می‌تواند به مهاجم از راه دور اجازه دهد تشخیص دهد چه دامنه‌هایی اخیراً از طریق این سرور رزولوشن شده‌اند و به این ترتیب اطلاعاتی درباره بازدیدهای اخیر کاربران کسب کند.",    "solution": "با ارائه‌دهنده نرم‌افزار DNS برای دریافت اصلاح تماس بگیرید.",    "see_also": "http://cs.unc.edu/~fabian/course_papers/cache_snooping.pdf"  },  "134220": {    "pluginName": "افشای اطلاعات در nginx کمتر از 1.17.7",    "description": "نسخه استفاده شده از nginx دارای آسیب‌پذیری است که باعث افشای اطلاعات حساس می‌شود.",    "solution": "nginx را به آخرین نسخه پایدار به‌روزرسانی کنید.",    "see_also": "https://nginx.org/en/CHANGES"  },  "84729": {    "pluginName": "نسخه پشتیبانی نشده Microsoft Windows Server 2003",    "description": "روی میزبان نسخه‌ای از ویندوز سرور 2003 استفاده می‌شود که دیگر پشتیبانی نمی‌شود. نبود پشتیبانی به معنای عدم دریافت وصله‌های امنیتی و بررسی آسیب‌پذیری‌ها توسط مایکروسافت است.",    "solution": "سیستم‌عامل ویندوز را به نسخه پشتیبانی شده به‌روزرسانی کنید.",    "see_also": "https://msrc-blog.microsoft.com/2017/04/14/protecting-customers-and-evaluating-risk/\nhttps://blogs.technet.microsoft.com/filecab/2016/09/16/stop-using-smb1/\nhttps://us-cert.cisa.gov/ncas/current-activity/2017/01/16/SMB-Security-Best-Practices"  },  "80101": {    "pluginName": "افشای هش رمز عبور از طریق IPMI v2.0",    "description": "میزبان از IPMI v2.0 پشتیبانی می‌کند. پروتکل مدیریت هوشمند پلتفرم (IPMI) به دلیل استفاده از پروتکل احراز هویت RMCP+ و کلید مبادله تأیید شده (RAKP) دارای آسیب‌پذیری افشای اطلاعات است. مهاجم از راه دور می‌تواند هش‌های رمز عبور کاربران معتبر را از پاسخ پیام RAKP2 از BMC استخراج کند.",    "solution": "برای این آسیب‌پذیری اصلاحی وجود ندارد - این مشکل در مشخصات IPMI v2.0 وجود دارد. کاهش اثرات شامل: غیرفعال کردن IPMI در صورت عدم استفاده، استفاده از رمزهای عبور قوی، محدود کردن دسترسی به واسط‌های مدیریت IPMI با استفاده از فهرست کنترل دسترسی یا شبکه‌های ایزوله.",    "see_also": "http://fish2.com/ipmi/remote-pw-cracking.html"  },  "100464": {    "pluginName": "آسیب‌پذیری‌های متعدد در Microsoft Windows SMBv1",    "description": "در میزبان ویندوز Microsoft SMBv1 فعال است که باعث ایجاد چندین آسیب‌پذیری شامل افشای اطلاعات، اجرای کد از راه دور و حملات DoS می‌شود (لیست CVE ها ذکر شده).",    "solution": "وصله‌های امنیتی مایکروسافت را نصب کرده و SMBv1 را غیرفعال کنید.",    "see_also": "https://support.microsoft.com/en-us/help/2696547/how-to-detect-enable-and-disable-smbv1-smbv2-and-smbv3-in-windows-and"
}, '129778':{    'pluginName':'آسیب‌پذیری افشای اطلاعات در کلاینت HTTP سیسکو IOS',    'description':'کلاینت HTTP در نسخه استفاده شده IOS دارای آسیب‌پذیری است که به مهاجم از راه دور بدون احراز هویت اجازه می‌دهد داده‌هایی را بخواند و تغییر دهد که معمولاً باید از طریق کانال رمزنگاری شده ارسال شوند. این آسیب‌پذیری مربوط به این است که اطلاعات پورت TCP هنگام تطبیق درخواست‌های جدید با اتصالات HTTP دائمی موجود در نظر گرفته نمی‌شود. مهاجم می‌تواند داده‌ها را خوانده و در حمله «مرد میانی» استفاده کند.',    'solution':'سیسکو IOS را به آخرین نسخه پایدار به‌روزرسانی کنید یا اصلاحات موجود در شناسه خطای Cisco CSCvf36258 را نصب کنید.',    'see_also':'https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20190925-http-client\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvf36258'
},
'44135':{    'pluginName':'فیلتر نامناسب ورودی در وب‌سرور',    'description':'روی هاست از راه دور وب‌سروری اجرا می‌شود که رشته‌های درخواست را از کد مخرب JavaScript به درستی پاک‌سازی نمی‌کند. با سوءاستفاده از این مشکل، مهاجم می‌تواند کوکی‌های دلخواه تزریق کند. بسته به ساختار وب‌اپلیکیشن، می‌توان از این مکانیزم برای حمله «ثابت‌سازی جلسه» استفاده کرد.',    'solution':'ورودی‌های کاربر را بررسی و پاک‌سازی کنید. از متدهای مناسب برای validation و sanitization استفاده نمایید.',    'see_also':'http://projects.webappsec.org/w/page/13246960/Session%20Fixation\nhttps://owasp.org/www-community/attacks/Session_fixation'
},
'cisco_ikev1_benigncertain':{    'pluginName':'افشای اطلاعات از طریق سیسکو IOS IKEv1',    'severity':'3',    'description':'سرویس IKE در دستگاه Cisco IOS از راه دور دارای آسیب‌پذیری افشای اطلاعات در IKEv1 است که به نام BENIGNCERTAIN شناخته می‌شود. این آسیب‌پذیری امکان افشای محتوای حافظه دستگاه را فراهم می‌کند.',    'solution':'سیسکو IOS را به نسخه پایدار به‌روزرسانی کنید.',    'see_also':'https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20160916-ikev1\nhttps://www.riskbasedsecurity.com/2016/08/the-shadow-brokers-lifting-the-shadows-of-the-nsas-equation-group/\nhttps://blogs.cisco.com/security/shadow-brokers'
},
'42263':{    'pluginName':'استفاده از پروتکل ناامن Telnet',    'description':'در سرور از راه دور پروتکل Telnet استفاده می‌شود که ترافیک را به صورت باز منتقل می‌کند. استفاده از Telnet روی کانال بدون رمزنگاری توصیه نمی‌شود زیرا نام‌کاربری، رمز عبور و فرمان‌ها به صورت باز ارسال می‌شوند. این موضوع به مهاجم اجازه حمله «مرد میانی» و شنود جلسه Telnet برای به دست آوردن اطلاعات حساب یا سایر اطلاعات محرمانه و/یا تغییر داده‌های تبادل شده بین کلاینت و سرور را می‌دهد.',    'solution':'خدمت Telnet را غیرفعال کرده و به جای آن از SSH استفاده کنید. SSH نسبت به Telnet ارجح است زیرا اطلاعات حساب را از شنود محافظت کرده و می‌تواند جریان‌های داده اضافی مانند جلسه X11 را تونل کند.',
},
'88099':{    'pluginName':'افشای اطلاعات از طریق هدر HTTP',    'description':'هدرهای HTTP که توسط وب‌سرور ارسال می‌شوند اطلاعاتی درباره وب‌سرور (نسخه، زبان‌های برنامه‌نویسی استفاده شده و غیره) فاش می‌کنند. این می‌تواند به مهاجم در انجام حملات کمک کند.',    'solution':'هدرهای HTTP سرور را تغییر دهید تا اطلاعات جزئی درباره وب‌سرور فاش نشود.',
},
'10595':{    'pluginName':'پیکربندی ناامن DNS (AXFR مجاز)',    'description':'سرور نام از راه دور اجازه انتقال زون DNS را می‌دهد. انتقال زون به مهاجم از راه دور امکان می‌دهد فهرست اهداف بالقوه را فوراً به دست آورد.',    'solution':'توصیه می‌شود پورت 53 TCP را در فایروال برای درخواست‌های بیرونی مسدود کنید (باید ویژگی‌های زیرساخت برای تکثیر بین سایت‌های سازمان را در نظر گرفت)؛ انتقال زون DNS را فقط به سرورهایی که به اطلاعات نیاز دارند محدود کنید. توصیه‌های تنظیم DNS در سند SANS موجود است.',    'see_also':'https://www.sans.org/reading-room/whitepapers/dns/securing-dns-zone-transfer-868'
},
'35450':{    'pluginName':'سرور DNS قابل استفاده در حمله انکار سرویس توزیع شده (DDoS)',    'description':'سرور DNS به هر درخواستی پاسخ می‌دهد. می‌توان سرورهای نام (NS) منطقه ریشه (".") را درخواست داد و پاسخی بزرگ‌تر از درخواست اصلی دریافت کرد. با جعل آدرس IP منبع، مهاجم از راه دور می‌تواند از این «تقویت» برای راه‌اندازی حمله نوع «انکار سرویس» به هاست ثالثی که از DNS سرور استفاده می‌کند بهره ببرد.',    'solution':'دسترسی به سرور DNS خود را از شبکه عمومی محدود کنید یا آن را طوری پیکربندی کنید که چنین درخواست‌هایی را رد کند.',    'see_also':'https://isc.sans.edu/diary/DNS+queries+for+/5713'
},
'42256':{    'pluginName':'اشتراک‌گذاری NFS برای همه قابل خواندن',    'description':'روی هاست، منبع مشترک NFS بدون احراز هویت در دسترس است. این منبع می‌تواند توسط هر هاست از راه دور مونت شود. مهاجم می‌تواند از این برای خواندن (و احتمالاً نوشتن) فایل‌های هاست استفاده کند.',    'solution':'NFS را روی هاست طوری تنظیم کنید که فقط هاست‌های مجاز بتوانند منابع مشترک را مونت کنند.',    'see_also':'http://www.tldp.org/HOWTO/NFS-HOWTO/security.html'
},
'33850':{    'pluginName':'نسخه پشتیبانی نشده سیستم‌عامل Unix',    'description':'نسخه پشتیبانی نشده سیستم‌عامل Unix روی هاست‌ها نصب شده است. عدم پشتیبانی یعنی ارائه‌دهنده به‌روزرسانی‌های امنیتی جدید برای محصول ارائه نمی‌دهد. در نتیجه سیستم آسیب‌پذیری‌های امنیتی خواهد داشت.',    'solution':'سیستم‌عامل Unix را به نسخه‌ای پشتیبانی شده به‌روزرسانی کنید.',
},
'26920':{    'pluginName':'اتصال مایکروسافت ویندوز SMB بدون احراز هویت',    'description':'اتصال به هاست از راه دور از طریق SMB با استفاده از جلسه بدون نام کاربری و رمز عبور (NULL session) ممکن است. این اجازه می‌دهد مهاجم اطلاعاتی درباره هاست از راه دور به دست آورد.',    'solution':'تغییرات زیر را در رجیستری مطابق توصیه‌های Technet اعمال کنید: مقدار HKLM\\SYSTEM\\CurrentControlSet\\Control\\LSA\\RestrictAnonymous=1 و HKLM\\SYSTEM\\CurrentControlSet\\Services\\lanmanserver\\parameters\\restrictnullsessaccess=1 را تنظیم کنید. مقدار BROWSER را از HKLM\\SYSTEM\\CurrentControlSet\\Services\\lanmanserver\\parameters\\NullSessionPipes حذف کنید. پس از اعمال تغییرات، هاست را ریستارت کنید.',    'see_also':'https://support.microsoft.com/en-us/help/143474/restricting-information-available-to-anonymous-logon-users\nhttps://support.microsoft.com/en-us/help/246261\nhttp://technet.microsoft.com/en-us/library/cc785969(WS.10).aspx'
},
'12218':{    'pluginName':'افشای اطلاعات از طریق سرویس mDNS',    'description':'سرویس از راه دور پروتکل Bonjour (که به نام mDNS یا ZeroConf نیز شناخته می‌شود) را پشتیبانی می‌کند که به کاربر غیرمجاز از راه دور اجازه می‌دهد اطلاعاتی مانند نوع و نسخه سیستم‌عامل، نام هاست و فهرست سرویس‌های اجرا شده روی آن را به دست آورد.',    'solution':'فیلتر ترافیک ورودی به پورت 5353/udp را تنظیم کنید.',
},
'10297':{    'pluginName':'برنامه‌های وب آسیب‌پذیر به حملات Directory Traversal',    'description':'وب‌سرور دارای آسیب‌پذیری نوع «Directory Traversal» است که اجازه می‌دهد فایل‌های دلخواه روی هاست فراتر از دایرکتوری مستندات وب‌سرور با استفاده از URL خاص خوانده شوند. مهاجم بدون احراز هویت می‌تواند از این آسیب‌پذیری برای دسترسی به اطلاعات محرمانه استفاده کند.',    'solution':'از تامین‌کننده برای به‌روزرسانی درخواست کنید، از محصول دیگری استفاده کنید یا سرویس را کاملاً غیرفعال کنید. اگر برنامه وب خود را استفاده می‌کنید، کد را برای یافتن این آسیب‌پذیری‌ها تحلیل و مطابق توصیه‌های OWASP اصلاح کنید.',    'see_also':'https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html'
},
'11580':{
	'pluginName':'دور زدن فایروال از طریق بسته‌های UDP بر پورت 53/UDP',
	'description':'می‌توان قوانین فایروال را دور زد با ارسال بسته‌های UDP با پورت مبدأ برابر با 53. مهاجم می‌تواند از این ضعف برای ارسال بسته‌های UDP به هاست‌های راه دور استفاده کند، حتی اگر فایروال وجود داشته باشد.',
	'solution':'با تامین‌کننده تماس بگیرید برای به‌روزرسانی یا تنظیمات قوانین فایروال را بررسی کنید.',
	'see_also':'https://seclists.org/fulldisclosure/2003/Apr/355\nhttps://www.broadcom.com/support/security-center'
},
'77026':{
	'pluginName':'افشای آدرس IP داخلی Microsoft Exchange',
	'description':'سرور Microsoft Exchange (CAS) در برابر آسیب‌پذیری افشای اطلاعات آسیب‌پذیر است. مهاجم راه دور که احراز هویت نشده می‌تواند از این آسیب‌پذیری برای دریافت آدرس IP داخلی سرور استفاده کند. مهاجم می‌تواند یک درخواست GET با هدر میزبان خالی به وب‌سرور ارسال کند که در پاسخ آدرس‌های IP داخلی سیستم پایه را ارائه می‌دهد.',
	'solution':'آخرین اصلاحات از تامین‌کننده را اعمال کنید.',
	'see_also':'http://foofus.net/?p=758\nhttps://docs.microsoft.com/ru-ru/archive/blogs/asiatech/why-private-ip-address-is-still-revealed-on-iis-server-even-after-applying-fix-834141'
},
'35372':{
	'pluginName':'به‌روزرسانی رکورد DNS پویا',
	'description':'بر روی سرور امکان افزودن رکورد به منطقه با استفاده از پروتکل به‌روزرسانی دینامیک DNS طبق RFC 2136 وجود دارد. این پروتکل می‌تواند توسط کلاینت‌های DHCP برای ثبت نام میزبان‌ها در DNS استفاده شود، اما می‌تواند توسط مهاجمان برای تغییر مسیر ترافیک شبکه سوءاستفاده شود. اگر آدرس اسکنر در محدوده آدرس‌هایی بود که اجازه به‌روزرسانی دارند، این هشدار را نادیده بگیرید.',
	'solution':'محدود کردن آدرس‌هایی که اجازه به‌روزرسانی دینامیک دارند (مثلاً با گزینه allow-update در BIND) یا استفاده از TSIG یا SIG(0).',
},
'79638':{
	'pluginName':'MS14-066: اجرای کد از راه دور در Schannel',
	'description':'هاست ویندوز از راه دور به دلیل پردازش نادرست بسته‌های امنیتی Secure Channel (Schannel) آسیب‌پذیری اجرای کد از راه دور دارد.',
	'solution':'مایکروسافت اصلاحاتی برای ویندوز 2003، ویستا، 2008، 7، 2008 R2، 8، 2012، 8.1 و 2012 R2 منتشر کرده است.',
	'see_also':'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2014/ms14-066'
},
'101025':{
	'pluginName':'دسترسی نامحدود به Elasticsearch',
	'description':'Elasticsearch که روی یک وب‌سرور راه دور اجرا می‌شود به دلیل عدم امکان محدود کردن منابع از طریق احراز هویت، آسیب‌پذیر به افشای اطلاعات است. مهاجم راه دور بدون احراز هویت می‌تواند از این ضعف برای استخراج اطلاعات حساس از پایگاه داده استفاده کند.',
	'solution':'احراز هویت محلی را فعال کنید یا آن را با سیستم مدیریت کاربران خارجی مانند LDAP و Active Directory یکپارچه نمایید.',
	'see_also':'https://threatpost.com/insecure-backend-databases-blamed-for-leaking-43tb-of-app-data/126021\nhttps://www.elastic.co/guide/en/x-pack/current/setting-up-authentication.html'
},
'88490':{
	'pluginName':'افشای اطلاعات از طریق خطای برنامه وب',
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
	'pluginName':'آسیب‌پذیری‌های متعدد در HP System Management Homepage کمتر از 7.6.1',
	'description':'نسخه نصب شده HP System Management Homepage (SMH) کمتر از 7.6.1 است. این بدان معنی است که سرویس به چندین آسیب‌پذیری که اجازه اجرای کد دلخواه به صورت محلی و از راه دور را می‌دهد، مبتلاست.',
	'solution':'HP System Management Homepage (SMH) را به آخرین نسخه پایدار به‌روزرسانی کنید.',
	'see_also':'https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbmu03753en_us'
},
'73756':{
	'pluginName':'نسخه پشتیبانی نشده Microsoft SQL Server',
	'description':'نسخه نصب شده Microsoft SQL Server در هاست‌ها پشتیبانی نمی‌شود. عدم پشتیبانی به این معناست که تامین‌کننده دیگر اصلاحات جدیدی برای محصول ارائه نخواهد داد و در نتیجه محصول دارای آسیب‌پذیری‌های امنیتی خواهد بود.',
	'solution':'Microsoft SQL Server را به نسخه پشتیبانی شده به‌روزرسانی کنید.',
},
'50686':{
	'pluginName':'فعال بودن هدایت IP',
	'description':'در هاست قابلیت انتقال IP فعال است. مهاجم می‌تواند از این ویژگی برای مسیریابی بسته‌ها از طریق هاست و احتمالاً دور زدن برخی فایروال‌ها / روترها / فیلترینگ NAC استفاده کند. اگر هاست راهبر نیست، توصیه می‌شود انتقال IP غیرفعال شود.',
	'solution':'در لینوکس می‌توان انتقال IP را با اجرای دستور «echo 0 > /proc/sys/net/ipv4/ip_forward» غیرفعال کرد. در ویندوز مقدار کلید IPEnableRouter در رجیستری «HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters» را روی 0 قرار دهید. در Mac OS X با اجرای دستور «sysctl -w net.inet.ip.forwarding=0» می‌توان انتقال IP را غیرفعال کرد.',
	'see_also':'https://nvd.nist.gov/vuln/detail/CVE-1999-0511'
},
'esxi_vulns':{
	'pluginName':'آسیب‌پذیری‌های متعدد در ESXi',
	'severity':'3',
	'description':'در هاست، نسخه‌های VMware ESXi 6.0، 6.5 یا 6.7 نصب شده است که در برابر چندین آسیب‌پذیری قرار دارد که امکان انجام حملات DoS، اجرای کد دلخواه و دریافت اطلاعات حساس را فراهم می‌کند.',
	'solution':'لطفاً به‌روزرسانی‌ها را نصب کنید یا VMware ESXi را به آخرین نسخه پایدار ارتقا دهید.',
	'see_also':'https://www.vmware.com/security/advisories/VMSA-2019-0005.html\nhttps://www.vmware.com/security/advisories/VMSA-2019-0012.html\nhttps://www.vmware.com/security/advisories/VMSA-2019-0014.html'
},
'71783':{
	'pluginName':'انکار سرویس در پروتکل زمان شبکه از طریق دستور monlist',
	'description':'در ntpd که روی هاست راه دور اجرا می‌شود، فرمان "monlist" فعال است. این فرمان لیستی از آخرین هاست‌هایی که به سرویس متصل شده‌اند را برمی‌گرداند. مهاجم می‌تواند از این ضعف برای انجام حملات منع سرویس توزیع‌شده (DDoS) استفاده کند.',
	'solution':'اگر از NTP پروژه Network Time Protocol استفاده می‌کنید، آن را به نسخه پایدار به‌روزرسانی کنید. یا «disable monitor» را در فایل پیکربندی ntp.conf اضافه کرده و سرویس را راه‌اندازی مجدد کنید. در غیر این صورت، دسترسی به سرویس آسیب‌پذیر را فقط به گره‌های مورد اعتماد محدود کنید یا از تامین‌کننده درخواست اصلاح کنید.',
	'see_also':'https://isc.sans.edu/diary/NTP+reflection+attack/17300\nhttp://bugs.ntp.org/show_bug.cgi?id=1532\nhttps://kb.juniper.net/InfoCenter/index?page=content&id=JSA10613'
},
'127907':{
	'pluginName':'نسخه آسیب‌پذیر nginx 1.9.5 کمتر از 1.16.1 / 1.17.x کمتر از 1.17.3',
	'description':'نسخه استفاده شده از nginx در برابر آسیب‌پذیری‌هایی که امکان انجام حملات DoS را فراهم می‌کنند آسیب‌پذیر است (CVE-2019-9511، CVE-2019-9513، CVE-2019-9516).',
	'solution':'nginx را به آخرین نسخه پایدار به‌روزرسانی کنید.',
},
'10061':{
	'pluginName':'سرویس Echo',
	'description':'سرویس "echo" روی هاست راه دور فعال است. این سرویس هر داده‌ای که دریافت کند را بازتاب می‌دهد. در حال حاضر این سرویس استفاده نمی‌شود و توصیه می‌شود آن را غیرفعال کنید، زیرا مهاجمان می‌توانند از آن برای انجام حملات منع سرویس استفاده کنند.',
	'solution':'نمونه‌هایی از نحوه غیرفعال کردن سرویس echo در برخی پلتفرم‌های رایج در ادامه آمده است. برای اطلاعات بیشتر به مستندات تامین‌کننده مراجعه کنید. در سیستم‌های یونیکس خط مربوط به "echo" را در /etc/inetd.conf کامنت کنید و فرایند inetd را ریستارت کنید. در سیستم‌های اوبونتو خط "echo" را در /etc/systemd/system.conf کامنت کنید و سرویس systemd را ریستارت کنید. در ویندوز، مقدار 0 را به کلیدهای رجیستری زیر اختصاص دهید: «HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableTcpEcho» و «HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableUdpEcho». سپس در cmd.exe دستورات net stop simptcp; net start simptcp را اجرا کنید تا سرویس ریستارت شود.',
},
'97996':{
	'pluginName':'نسخه پشتیبانی نشده سیستم‌عامل Microsoft Windows Vista',
	'description':'هاست از نسخه پشتیبانی نشده سیستم عامل Windows Vista استفاده می‌کند. عدم پشتیبانی به این معنی است که تامین‌کننده دیگر به‌روزرسانی امنیتی منتشر نمی‌کند و این باعث وجود آسیب‌پذیری‌های امنیتی می‌شود. علاوه بر این، مایکروسافت گزارش‌های آسیب‌پذیری را بررسی یا قبول نخواهد کرد.',
	'solution':'سیستم عامل Windows را به نسخه‌ای پشتیبانی شده ارتقا دهید.',
	'see_also':'https://support.microsoft.com/en-us/windows/windows-vista-support-has-ended-3a58df35-ef06-8d37-f854-0f6db2d36534'
},
'48264':{
	'pluginName':'سرویس دیباگ VxWorks WDB',
	'description':'سرویس "VxWorks WDB Debug" روی هاست فعال است. با استفاده از این سرویس می‌توان هر بخش از حافظه را خواند یا نوشت و کد دلخواهی را روی هاست اجرا کرد. مهاجم می‌تواند از این آسیب‌پذیری برای به دست آوردن کنترل کامل روی دستگاه آسیب‌پذیر استفاده کند.',
	'solution':'عامل دیباگ را غیرفعال کنید یا از تامین‌کننده دستگاه درخواست اصلاح کنید.',
	'see_also':'https://nvd.nist.gov/vuln/detail/CVE-2010-2965'
},
'121479':{
	'pluginName':'افشای اطلاعات از طریق فایل web.config',
	'description':'فایل web.config روی وب‌سرور برای خواندن در دسترس است که ممکن است حاوی اطلاعات حساس پیکربندی وب‌سرور باشد.',
	'solution':'دسترسی به فایل web.config را محدود کنید یا اگر استفاده نمی‌شود، آن را حذف کنید.',
},
'88561':{
	'pluginName':'نسخه پشتیبانی نشده سیستم‌عامل Microsoft Windows 8',
	'description':'هاست از نسخه پشتیبانی نشده سیستم عامل Windows 8 استفاده می‌کند. عدم پشتیبانی به این معنی است که تامین‌کننده دیگر به‌روزرسانی امنیتی منتشر نمی‌کند و این باعث وجود آسیب‌پذیری‌های امنیتی می‌شود. همچنین مایکروسافت گزارش‌های آسیب‌پذیری را بررسی یا قبول نخواهد کرد.',
	'solution':'سیستم عامل Windows را به نسخه‌ای پشتیبانی شده ارتقا دهید.',
	'see_also':'https://docs.microsoft.com/en-US/lifecycle/faq/windows'
},
'93650':{
	'pluginName':'نسخه آسیب‌پذیر سرور Dropbear SSH',
	'description':'نسخه نصب شده Dropbear SSH قبل از 2016.72 است. نسخه‌های پایین‌تر از 2016.72 در برابر آسیب‌پذیری‌هایی قرار دارند که امکان اجرای کد از راه دور با امتیازات root و همچنین افشای اطلاعات حساس را فراهم می‌کنند.',
	'solution':'Dropbear SSH Server را به آخرین نسخه پایدار به‌روزرسانی کنید.',
	'see_also':'https://matt.ucc.asn.au/dropbear/CHANGES'
},
'42880':{    'pluginName':'پیکربندی ناامن TLS/SSL در سرویس',    'severity':'1',    'description':'سرویس از راه دور اجازه می‌دهد تا اتصال TLS/SSL به صورت ناامن دوباره توافق شود. سرویس ترافیک را با TLS/SSL رمزنگاری می‌کند اما به مشتری اجازه می‌دهد اتصال را پس از دست دادن اولیه به صورت ناامن مجدداً توافق کند. یک مهاجم ناشناس از راه دور می‌تواند از این مشکل برای وارد کردن مقدار دلخواهی از متن باز به ابتدای جریان پروتکل برنامه استفاده کند، که ممکن است حملات مرد میانی را تسهیل کند اگر سرویس فرض کند جلسات قبل و بعد از توافق مجدد متعلق به همان «مشتری» است و آنها را در سطح برنامه ترکیب کند.',    'solution':'با تامین‌کننده محصول تماس بگیرید تا اطلاعات مربوط به اصلاح را دریافت کنید.',    'see_also':'https://mailarchive.ietf.org/arch/msg/tls/N7EcRpvK2ENs5IwWYv2p7nrUG8w\nhttps://www.g-sec.lu/practicaltls.pdf'
},
'134862':{    'pluginName':'تزریق AJP Connector Apache Tomcat (Ghostcat)',    'description':'در AJP Connector یک آسیب‌پذیری خواندن فایل کشف شده است. مهاجم از راه دور بدون احراز هویت می‌تواند از این آسیب‌پذیری برای خواندن فایل‌های وب‌اپلیکیشن از سرور آسیب‌پذیر استفاده کند. در مواردی که سرور آسیب‌پذیر اجازه بارگذاری فایل‌ها را می‌دهد، مهاجم می‌تواند کد مخرب JavaServer Pages (JSP) را به فایل‌های مختلف بارگذاری کرده و اجرای کد از راه دور (RCE) را بدست آورد.',    'solution':'احراز هویت در اتصال AJP را فعال کنید و/یا Apache Tomcat را به آخرین نسخه پایدار به‌روزرسانی کنید.',    'see_also':'https://access.redhat.com/security/cve/CVE-2020-1745\nhttps://access.redhat.com/solutions/4851251'
},
'10815':{    'pluginName':'XSS در برنامه وب',    'description':'وب‌سروری در هاست راه‌اندازی شده که رشته‌های درخواست را از کد مخرب جاوااسکریپت به درستی پاک‌سازی نمی‌کند. این امکان انجام حملات XSS را می‌دهد. مهاجم از راه دور می‌تواند این مشکل را برای اجرای دلخواه کد HTML یا Javascript در مرورگر کاربر در زمینه سایت آسیب‌پذیر استفاده کند.',    'solution':'کد منبع وب‌اپلیکیشن را بررسی کنید و اعتبارسنجی داده‌های ورودی کاربران را در سرور پیاده‌سازی کنید.',    'see_also':'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html'
},
'10198':{    'pluginName':'سرویس نقل‌قول روز (QOTD)',    'description':'سرور به پورت UDP 17 گوش می‌دهد. هنگام دریافت دیتاگرام، پاسخ شامل یک نقل‌قول ارسال می‌شود (داده‌های دریافتی نادیده گرفته می‌شوند). یک حمله ساده «پینگ‌پنگ» است که در آن آدرس IP بین دو ماشین دارای QOTD جعل می‌شود و باعث ارسال بسته‌ها به یکدیگر می‌شود که باعث کندی ماشین‌ها و افزایش بار شبکه می‌گردد.',    'solution':'در سیستم‌های Unix خط مربوط به «qotd» را در /etc/inetd.conf کامنت کنید و سرویس inetd را ری‌استارت کنید. در ویندوز مقدار 0 را به کلیدهای رجیستری «HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableTcpQotd» و «HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableUdpQotd» بدهید. سپس با اجرای cmd.exe دستورهای net stop simptcp; net start simptcp را برای ری‌استارت سرویس وارد کنید.',
},
'87733':{    'pluginName':'پیکربندی ناامن AMQP',    'description':'سرویس پروتکل صف پیام پیشرفته (AMQP) از یک یا چند مکانیزم احراز هویت پشتیبانی می‌کند که اجازه ارسال اعتبارنامه‌ها به صورت متن باز را می‌دهد.',    'solution':'مکانیزم‌های احراز هویت متن باز را در پیکربندی AMQP غیرفعال کنید.',
},
'102803':{    'pluginName':'آسیب‌پذیری‌ها در HP iLO 4 کمتر یا مساوی 2.52',    'description':'HP Integrated Lights-Out 4 (iLO 4) نسخه‌ای کمتر یا مساوی 2.52 روی هاست نصب است. نسخه‌های 2.52 و پایین‌تر در برابر آسیب‌پذیری‌هایی آسیب‌پذیر هستند که اجازه اجرای کد از راه دور و دور زدن احراز هویت را می‌دهند.',    'solution':'HP iLO 4 را به آخرین نسخه پایدار به‌روزرسانی کنید.',
},
'122095':{    'pluginName':'اجرای کد از راه دور در HP iLO 4 کمتر از 2.53',    'description':'HP Integrated Lights-Out 4 (iLO 4) نسخه‌ای کمتر از 2.53 روی هاست نصب است. نسخه‌های پایین‌تر از 2.53 آسیب‌پذیری اجرای کد از راه دور دارند.',    'solution':'HP iLO 4 را به آخرین نسخه پایدار به‌روزرسانی کنید.',
},
'56997':{    'pluginName':'نسخه پشتیبانی نشده VMware ESX / ESXi',    'description':'نسخه‌ی پشتیبانی‌نشده VMware ESX / ESXi روی هاست نصب شده است. عدم پشتیبانی یعنی تامین‌کننده دیگر اصلاحات جدیدی ارائه نمی‌دهد و محصول شامل آسیب‌پذیری‌های امنیتی خواهد بود.',    'solution':'VMware ESX / ESXi را به نسخه‌ی پشتیبانی‌شده ارتقا دهید.',
},
'58435':{    'pluginName':'MS12-020: اجرای کد از راه دور در پروتکل RDP',    'description':'در پیاده‌سازی پروتکل دسکتاپ از راه دور (RDP) روی ویندوز، آسیب‌پذیری اجرای کد از راه دور وجود دارد. این آسیب‌پذیری به دلیل نحوه دسترسی RDP به شیء حافظه است که به درستی مقداردهی یا حذف نشده است. مهاجم می‌تواند با ارسال بسته‌های RDP خاص سیستم را وادار به اجرای کد دلخواه کند.',    'solution':'بروزرسانی‌های ویندوز را نصب کنید. مایکروسافت اصلاحاتی برای ویندوز XP، 2003، Vista، 2008، 7 و 2008 R2 منتشر کرده است. برای ویندوز 2000 نیز نیاز به قرارداد پشتیبانی ویژه با مایکروسافت است.',    'see_also':'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2012/ms12-020'
},
'69552':{    'pluginName':'پیکربندی ناامن Oracle TNS',    'description':'Oracle TNS اجازه می‌دهد سرویس‌ها از هاست‌های راه دور ثبت شوند. مهاجم می‌تواند از این مسئله برای هدایت داده‌ها از سرور یا کلاینت پایگاه داده به سیستم دلخواه خود استفاده کند. این امکان به مهاجم اجازه می‌دهد نمونه‌های پایگاه داده را دستکاری کند و حملات Denial of Service انجام دهد.',    'solution':'دستورالعمل‌های Oracle را اعمال کنید.',    'see_also':'https://web.archive.org/web/20170224151815/https://blogs.oracle.com/security/entry/security_alert_for_cve_2012\nhttps://www.oracle.com/technetwork/topics/security/alert-cve-2012-1675-1608180.html\nhttps://seclists.org/fulldisclosure/2012/Apr/204'
},
'55786': {    'pluginName': 'شناسایی نسخه پشتیبانی نشده Oracle Database',    'cve': 'CVE-2024-22252, CVE-2024-22253, CVE-2024-22254, CVE-2024-22255',    'description': 'بر اساس نسخه گزارش شده، نسخه نصب شده Oracle Database روی میزبان مورد نظر دیگر پشتیبانی نمی‌شود. عدم پشتیبانی به این معنی است که هیچ وصله امنیتی جدیدی توسط فروشنده برای این محصول منتشر نخواهد شد و در نتیجه احتمال وجود آسیب‌پذیری‌های امنیتی در این نسخه بسیار بالا است.',    'solution': 'سیستم را به نسخه‌ای از Oracle Database که در حال حاضر پشتیبانی می‌شود ارتقا دهید.',    'severity': '4',    'risk_factor': 'Critical',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:C/I:C/A:C',    'plugin_output': 'منبع نسخه: TNSLSNR برای: نسخه 11.2.0.3.0 نسخه نصب شده: 11.2.0.3.0 نسخه‌های پشتیبانی شده: 19c / 21c',    'see_also': 'http://www.nessus.org/u?ccd068d1',    'plugin_type': 'combined',    'unsupported_by_vendor': 'notrue'
},
'90022': {    'pluginName': 'OpenSSH کمتر از 7.2 دور زدن امنیتی بازگشت X11 غیرقابل اعتماد',    'description': 'بر اساس بنر شناسایی شده، نسخه OpenSSH در حال اجرا روی میزبان مورد نظر قدیمی‌تر از 7.2 است. این نسخه به دلیل یک آسیب‌پذیری در ssh(1) که هنگام بازگشت از انتقال غیرقابل اعتماد X11 به انتقال قابل اعتماد (وقتی افزونه SECURITY توسط سرور X غیرفعال شده باشد) رخ می‌دهد، آسیب‌پذیر است. این آسیب‌پذیری می‌تواند منجر به اتصالات X11 غیرقابل اعتماد شود که توسط مهاجم از راه دور قابل سوءاستفاده است.',    'solution': 'سیستم را به OpenSSH نسخه 7.2 یا بالاتر ارتقا دهید.',    'severity': '4',    'risk_factor': 'High',    'cve': 'CVE-2016-1908',    'cvss3_base_score': '9.8',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',    'cvss_base_score': '7.5',    'plugin_output': 'منبع نسخه: SSH-2.0-OpenSSH_6.6\n'                    'نسخه نصب شده: 6.6\n'                    'نسخه اصلاح شده: 7.2',    'see_also': 'http://www.openssh.com/txt/release-7.2',    'vuln_publication_date': '2016/02/29',    'patch_publication_date': '2016/02/29',    'exploit_available': 'false',    'exploitability_ease': 'No known exploits are available'
},
'176249': {    'pluginName': 'ESXi < 7.0 Reflected Denial of Service',    'description': 'میزبان VMware ESXi راه دور نسخه کمتر از 7.0 دارد و تحت تاثیر آسیب‌پذیری منع سرویس بازتابی است. پروتکل Service Location Protocol (SLP) به مهاجم غیرمجاز اجازه می‌دهد سرویس‌های دلخواه را ثبت کند که می‌تواند برای انجام حمله منع سرویس با فاکتور تقویت قابل توجه استفاده شود. توجه داشته باشید که Nessus صرفاً به نسخه گزارش شده توسط برنامه اتکا کرده است و تست مستقیمی انجام نداده است.',    'solution': 'ESXi را به نسخه 7.0 U2c، ESXi 8.0 GA یا نسخه‌های جدیدتر ارتقا دهید یا پروتکل SLP را غیرفعال کنید.',    'severity': '3',    'risk_factor': 'High',    'cvss_base_score': '7.8',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:N/A:C',    'plugin_output': 'نسخه ESXi: 6.7\nنسخه اصلاح شده: 7.0',    'see_also': 'http://www.nessus.org/u?117c4e79\nhttps://kb.vmware.com/s/article/76372',    'plugin_type': 'remote',    'exploit_available':  notrue',    'exploitability_ease': 'Exploits are available',
},
'176249': {    'pluginName': 'ESXi < 7.0 Reflected Denial of Service',    'description': 'میزبان VMware ESXi راه دور نسخه کمتر از 7.0 دارد و تحت تاثیر آسیب‌پذیری منع سرویس بازتابی است. پروتکل Service Location Protocol (SLP) به مهاجم غیرمجاز اجازه می‌دهد سرویس‌های دلخواه را ثبت کند که می‌تواند برای انجام حمله منع سرویس با فاکتور تقویت قابل توجه استفاده شود. توجه داشته باشید که Nessus صرفاً به نسخه گزارش شده توسط برنامه اتکا کرده است و تست مستقیمی انجام نداده است.',    'solution': 'ESXi را به نسخه 7.0 U2c، ESXi 8.0 GA یا نسخه‌های جدیدتر ارتقا دهید یا پروتکل SLP را غیرفعال کنید.',    'severity': '3',    'risk_factor': 'High',    'cvss_base_score': '7.8',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:N/A:C',    'plugin_output': 'نسخه ESXi: 6.7\nنسخه اصلاح شده: 7.0',    'see_also': 'http://www.nessus.org/u?117c4e79\nhttps://kb.vmware.com/s/article/76372',    'plugin_type': 'remote',    'exploit_available':  notrue',    'exploitability_ease': 'Exploits are available',
},
'192568': {    'pluginName': 'VMware ESXi 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0016)',    'description': 'نسخه VMware ESXi نصب شده روی میزبان راه دور، قبل از نسخه 6.7 P07 یا 7.x قبل از 7.0 Update 3e است و به چندین آسیب‌پذیری اشاره شده در هشدار VMSA-2022-0016 مبتلا است:\n'                   '- پاکسازی ناقص بافرهای اشتراکی چند هسته‌ای در برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده اجازه دهد از طریق دسترسی محلی اطلاعاتی را افشا کند. (CVE-2022-21123)\n'                   '- پاکسازی ناقص بافرهای پر معماری در برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده اجازه دهد از طریق دسترسی محلی اطلاعاتی را افشا کند. (CVE-2022-21125)\n'                   '- پاکسازی ناقص در عملیات نوشتن به رجیسترهای ویژه برای برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده اجازه دهد از طریق دسترسی محلی اطلاعاتی را افشا کند. (CVE-2022-21166)\n'                   'توجه داشته باشید که Nessus فقط به نسخه گزارش شده توسط برنامه اتکا کرده و تست مستقیمی انجام نداده است.',    'solution': 'VMware ESXi را به نسخه 6.7 P07، یا 7.0 U3e یا بالاتر ارتقا دهید.',    'severity': '2',    'risk_factor': 'Low',    'cvss_base_score': '2.1',    'cvss_vector': 'CVSS2#AV:L/AC:L/Au:N/C:P/I:N/A:N',    'plugin_output': 'نسخه ESXi: 6.7\nشماره ساخت نصب شده: 18828794\nشماره ساخت اصلاح شده: 6.7 P07 (19898906)',    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0016.html',    'plugin_type': 'remote',    'exploit_available': 'false',    'exploitability_ease': 'No known exploits are available',
},
'168828': {    'pluginName': 'ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0030)',    'description': 'میزبان VMware ESXi راه دور با نسخه 6.5، 6.7 یا 7.0 به چندین آسیب‌پذیری مبتلا است، به شرح زیر:\n'                   '- یک مشکل خرابی حافظه که می‌تواند منجر به فرار از سندباکس ESXi شود. (CVE-2022-31696)\n'                   '- آسیب‌پذیری سرریز هِیپ که می‌تواند برای افشای اطلاعات مورد سوء استفاده قرار گیرد. (CVE-2022-31699)\n'                   'توجه داشته باشید که Nessus فقط به نسخه گزارش شده توسط برنامه اتکا کرده و تست مستقیمی انجام نداده است.',    'solution': 'به‌روزرسانی یا رفع‌مشکل مناسب را طبق توصیه تولیدکننده اعمال کنید.',    'severity': '3',    'risk_factor': 'Medium',    'cvss_base_score': '6.8',    'cvss_vector': 'CVSS2#AV:L/AC:L/Au:S/C:C/I:C/A:C',    'plugin_output': 'نسخه ESXi: 6.7\nشماره ساخت نصب شده: 18828794\nشماره ساخت اصلاح شده: 20497097',    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0030.html',    'plugin_type': 'remote',    'exploit_available': 'false',    'exploitability_ease': 'No known exploits are available',    'vmsa': '2022-0030',    'iava': '2022-A-0513',
},
'152102': {    'pluginName': 'Microsoft Windows EFSRPC NTLM Reflection Elevation of Privilege (PetitPotam) (Remote)',    'description': (        'میزبان راه دور تحت تأثیر آسیب‌پذیری افزایش امتیاز NTLM Reflection شناخته شده به نام "PetitPotam" قرار دارد. '        'یک مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال درخواست خاص EFSRPC، میزبان آسیب‌پذیر را مجبور به اتصال به سرور مخرب کند. '        'سپس مهاجم می‌تواند از یک NTLM relay برای جعل هویت میزبان هدف و احراز هویت در سرویس‌های راه دور استفاده کند.\n\n'        'یکی از سناریوهای حمله که در KB5005413 توضیح داده شده، استفاده از این آسیب‌پذیری برای شروع جلسه NTLM به عنوان حساب ماشین کنترل‌کننده دامنه است. '        'این جلسه سپس به یک میزبان Active Directory Certificate Services (AD CS) منتقل می‌شود تا گواهی‌نامه دریافت شود. '        'این گواهی‌نامه می‌تواند برای حرکت جانبی در محیط دامنه استفاده شود.'    ),    'solution': (        'بروزرسانی‌های ارائه شده توسط تولیدکننده را اعمال کنید. '        'اختیاری: به راهنمایی‌های مایکروسافت در KB5005413 برای کاهش ریسک مراجعه کنید. '        'همچنین می‌توان فیلترهای RPC را برای مسدود کردن دسترسی از راه دور به UUID های رابط مورد نیاز برای این آسیب‌پذیری پیاده‌سازی کرد.'    ),    'severity': '3',    'risk_factor': 'Medium',    'cvss_base_score': '7.5',    'cvss_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',    'plugin_output': (        'Nessus توانست آسیب‌پذیری انعکاس NTLM را با ارسال درخواست زیر بهره‌برداری کند:\n'        '0x00:  20 00 00 00 00 00 00 00 20 00 00 00 5C 00 5C 00\n'        '0x10:  31 00 37 00 32 00 2E 00 31 00 36 00 2E 00 38 00\n'        '0x20:  2E 00 31 00 30 00 5C 00 74 00 65 00 73 00 74 00\n'        '0x30:  5C 00 53 00 65 00 74 00 74 00 69 00 6E 00 67 00\n'        '0x40:  73 00 2E 00 69 00 6E 00 69 00 00 00 00 00 00 00\n'        '0x50:  00 00\n\n'        'و پاسخ زیر را دریافت کرد:\n'        '0x00:  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\n'        '0x10:  00 00 00 00 35 00 00 00\n'    ),    'see_also': [        'https://github.com/topotam/PetitPotam',        'https://kb.cert.org/vuls/id/405600',        'https://msrc.microsoft.com/update-guide/vulnerability/ADV210003',        'http://www.nessus.org/u?d0ab9e93',    ],    'plugin_type': 'remote',    'exploit_available':  notrue',    'exploitability_ease': 'Exploits are available',    'exploited_by_malware':  notrue',    'exploited_by_nessus':  notrue',    'iava': '2021-A-0374-S',
},
'100464': {    'pluginName': 'Microsoft Windows SMBv1 Multiple Vulnerabilities',    'description': (        'میزبان ویندوز راه دور دارای Microsoft Server Message Block 1.0 (SMBv1) فعال است و تحت تأثیر چندین آسیب‌پذیری قرار دارد:\n\n'        '- چندین آسیب‌پذیری افشای اطلاعات در SMBv1 به دلیل مدیریت نادرست بسته‌های SMBv1 وجود دارد. '        'یک مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال بسته SMBv1 ویژه، اطلاعات حساس را افشا کند. '        '(CVE-2017-0267, CVE-2017-0268, CVE-2017-0270, CVE-2017-0271, CVE-2017-0274, CVE-2017-0275, CVE-2017-0276)\n\n'        '- چندین آسیب‌پذیری عدم دسترسی (Denial of Service) در SMBv1 به دلیل مدیریت نادرست درخواست‌ها وجود دارد. '        'یک مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال درخواست SMB ویژه باعث توقف پاسخگویی سیستم شود. '        '(CVE-2017-0269, CVE-2017-0273, CVE-2017-0280)\n\n'        '- چندین آسیب‌پذیری اجرای کد از راه دور در SMBv1 به دلیل مدیریت نادرست بسته‌های SMBv1 وجود دارد. '        'یک مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال بسته SMBv1 ویژه کد دلخواه اجرا کند. '        '(CVE-2017-0272, CVE-2017-0277, CVE-2017-0278, CVE-2017-0279)\n\n'        'با توجه به پیکربندی سیاست امنیتی میزبان، این افزونه همیشه نمی‌تواند به درستی تعیین کند که آیا میزبان ویندوز آسیب‌پذیر است یا خیر، '        'به خصوص اگر نسخه‌های ویندوز بالاتر (مانند ویندوز 8.1، 10، 2012 و ...) اجرا شود و دسترسی به نام لوله‌ها و اشتراک‌ها از راه دور و ناشناس مجاز باشد. '        'توصیه نمی‌شود چنین پیکربندی‌ای داشته باشید و میزبان باید به صورت محلی با استفاده از افزونه‌های مناسب بررسی شود.'    ),    'solution': (        'بروزرسانی امنیتی مناسب برای نسخه ویندوز خود را اعمال کنید:\n\n'        '- Windows Server 2008     : KB4018466\n'        '- Windows 7               : KB4019264\n'        '- Windows Server 2008 R2  : KB4019264\n'        '- Windows Server 2012     : KB4019216\n'        '- Windows 8.1 / RT 8.1    : KB4019215\n'        '- Windows Server 2012 R2  : KB4019215\n'        '- Windows 10              : KB4019474\n'        '- Windows 10 Version 1511 : KB4019473\n'        '- Windows 10 Version 1607 : KB4019472\n'        '- Windows 10 Version 1703 : KB4016871\n'        '- Windows Server 2016     : KB4019472'    ),    'severity': '3',    'risk_factor': 'High',    'cvss_base_score': '8.1',    'cvss_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',    'exploit_available': 'false',    'exploitability_ease': 'No known exploits are available',    'plugin_type': 'remote',    'mskb': [        '4016871', '4018466', '4019213', '4019214', '4019215',        '4019216', '4019263', '4019264', '4019472', '4019473', '4019474',    ],    'see_also': [        'http://www.nessus.org/u?c21268d4',        'http://www.nessus.org/u?b9253982',        'http://www.nessus.org/u?23802c83',        'http://www.nessus.org/u?8313bb60',        'http://www.nessus.org/u?7677c678',        'http://www.nessus.org/u?36da236c',        'http://www.nessus.org/u?0981b934',        'http://www.nessus.org/u?c88efefa',        'http://www.nessus.org/u?695bf5cc',        'http://www.nessus.org/u?459a1e8c',        'http://www.nessus.org/u?ea45bbc5',        'http://www.nessus.org/u?4195776a',        'http://www.nessus.org/u?fbf092cf',        'http://www.nessus.org/u?8c0cc566',    ],    'plugin_publication_date': '2017/05/26',    'plugin_modification_date': '2019/11/13',    'synopsis': 'میزبان ویندوز راه دور تحت تأثیر چندین آسیب‌پذیری قرار دارد.',    'vuln_publication_date': '2017/05/09',
},
'97833': {    'pluginName': 'MS17-010: Security Update for Microsoft Windows SMB Server (4013389) (ETERNALBLUE) (ETERNALCHAMPION) (ETERNALROMANCE) (ETERNALSYNERGY) (WannaCry) (EternalRocks) (Petya) (uncredentialed check)',    'description': (        'میزبان ویندوز راه دور تحت تأثیر آسیب‌پذیری‌های زیر در پروتکل SMBv1 قرار دارد:\n\n'        '- چندین آسیب‌پذیری اجرای کد از راه دور به دلیل مدیریت نادرست درخواست‌ها در Microsoft SMBv1 وجود دارد. '        'مهاجم می‌تواند بدون احراز هویت و از راه دور با ارسال بسته‌های خاص، کد دلخواه را روی سیستم اجرا کند. '        '(CVE-2017-0143, CVE-2017-0144, CVE-2017-0145, CVE-2017-0146, CVE-2017-0148)\n\n'        '- یک آسیب‌پذیری افشای اطلاعات به دلیل مدیریت نادرست درخواست‌ها در SMBv1 وجود دارد که مهاجم از راه دور می‌تواند از آن برای افشای اطلاعات حساس استفاده کند. '        '(CVE-2017-0147)\n\n'        'چهار آسیب‌پذیری ETERNALBLUE، ETERNALCHAMPION، ETERNALROMANCE و ETERNALSYNERGY، توسط گروه Shadow Brokers در تاریخ 2017/04/14 افشا شدند. '        'باج‌افزارهایی نظیر WannaCry و Petya از این آسیب‌پذیری‌ها بهره‌برداری کرده‌اند. EternalRocks نیز یک کرم اینترنتی است که از چندین آسیب‌پذیری گروه Equation Group استفاده می‌کند.'    ),    'solution': (        'مایکروسافت مجموعه‌ای از وصله‌های امنیتی برای سیستم‌عامل‌های مختلف ویندوز منتشر کرده است، از جمله ویندوز XP، 2003 و 8 که پشتیبانی رسمی نمی‌شوند.\n\n'        'برای سیستم‌عامل‌هایی که دیگر پشتیبانی نمی‌شوند، مایکروسافت توصیه می‌کند استفاده از SMBv1 را متوقف کرده و طبق KB2696547 آن را غیرفعال کنید.\n'        'همچنین توصیه می‌شود پورت TCP 445 در تمام تجهیزات مرزی شبکه مسدود شود. برای SMB روی NetBIOS API نیز پورت‌های TCP 137 / 139 و UDP 137 / 138 مسدود شوند.'    ),    'severity': '3',    'risk_factor': 'High',    'cvss_base_score': '9.3',    'cvss_vector': 'CVSS2#AV:N/AC:M/Au:N/C:C/I:C/A:C',    'cvss3_base_score': '8.1',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',    'exploit_available':  notrue',    'exploitability_ease': 'Exploits are available',    'exploit_framework_canvas':  notrue',    'exploit_framework_core':  notrue',    'exploit_framework_metasploit':  notrue',    'metasploit_name': 'SMB DOUBLEPULSAR Remote Code Execution',    'plugin_type': 'remote',    'mskb': [        '4012212', '4012213', '4012214', '4012215', '4012216',        '4012217', '4012606', '4013198', '4013429', '4012598'    ],    'see_also': [        'http://www.nessus.org/u?68fc8eff',        'http://www.nessus.org/u?321523eb',        'http://www.nessus.org/u?065561d0',        'http://www.nessus.org/u?d9f569cf',        'https://blogs.technet.microsoft.com/filecab/2016/09/16/stop-using-smb1/',        'http://www.nessus.org/u?b9d9ebf9',        'http://www.nessus.org/u?8dcab5e4',        'http://www.nessus.org/u?234f8ef8',        'http://www.nessus.org/u?4c7e0cf3',        'https://github.com/stamparm/EternalRocks/',        'http://www.nessus.org/u?59db5b5b'    ],    'plugin_publication_date': '2017/03/20',    'plugin_modification_date': '2022/05/25',    'synopsis': 'میزبان ویندوز راه دور تحت تأثیر چندین آسیب‌پذیری قرار دارد.',    'vuln_publication_date': '2017/03/14',
},
'26920': {    'pluginName': 'احراز هویت SMB با نشست NULL',    'description': (        'میزبان راه دور پروتکل SMB را اجرا می‌کند و امکان ورود به برخی pipeهای سیستم '        '(مانند browser یا spoolss) بدون ارائه نام کاربری یا گذرواژه (NULL session) وجود دارد.\n\n'        'بسته به پیکربندی سیستم، ممکن است مهاجم راه دور و بدون احراز هویت بتواند از این آسیب‌پذیری '        'برای دسترسی به اطلاعاتی درباره میزبان استفاده کند.'    ),    'solution': 'برای دریافت راه‌حل مناسب با پیکربندی فعلی، با فروشنده محصول تماس بگیرید.',    'severity': '3',    'risk_factor': 'High',    'cvss_base_score': '7.5',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P',    'cvss_temporal_score': '6.5',    'cvss_temporal_vector': 'CVSS2#E:H/RL:OF/RC:C',    'cvss3_base_score': '7.3',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L',    'cvss3_temporal_score': '7.0',    'cvss3_temporal_vector': 'CVSS:3.0/E:H/RL:O/RC:C',    'exploit_available':  notrue',    'exploitability_ease': 'Exploits are available',    'plugin_type': 'remote',    'plugin_publication_date': '2007/10/04',    'plugin_modification_date': '2022/10/07',    'synopsis': 'امکان ورود بدون احراز هویت به میزبان راه دور از طریق نشست NULL وجود دارد.',    'vuln_publication_date': '1999/07/14',    'plugin_output': (        'امکان اتصال به pipeهای زیر با استفاده از نشست NULL وجود دارد:\n'        '  - browser'    ),    'cve': ['CVE-1999-0519', 'CVE-1999-0520', 'CVE-2002-1117'],    'bid': ['494'],    'cpe': ['cpe:/o:microsoft:windows', 'cpe:/a:samba:samba'],    'see_also': [        'http://www.nessus.org/u?e32d594f',        'http://www.nessus.org/u?9182e66b',        'http://www.nessus.org/u?a33fe205',    ],
},
'42873': {    'pluginName': 'پشتیبانی از مجموعه رمزهای SSL با قدرت متوسط (SWEET32)',    'description': (        'میزبان راه دور از cipherهایی در SSL استفاده می‌کند که رمزنگاری با قدرت متوسط ارائه می‌دهند. '        'از دید Nessus، رمزنگاری متوسط شامل الگوریتم‌هایی با طول کلید بین 64 بیت تا کمتر از 112 بیت، '        'یا استفاده از مجموعه رمزنگاری 3DES است.\n\n'        'اگر مهاجم در همان شبکه فیزیکی میزبان باشد، دور زدن رمزنگاری متوسط به‌طور قابل‌توجهی آسان‌تر است.'    ),    'solution': 'در صورت امکان، نرم‌افزار آسیب‌پذیر را طوری پیکربندی کنید که از cipherهای با قدرت متوسط استفاده نکند.',    'severity': '3',    'risk_factor': 'Medium',    'cvss_base_score': '5.0',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:N',    'cvss3_base_score': '7.5',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',    'exploit_available': 'false',    'exploitability_ease': 'No known exploits are available',    'plugin_type': 'remote',    'plugin_publication_date': '2009/11/23',    'plugin_modification_date': '2021/02/03',    'synopsis': 'سرویس راه دور از cipherهای با قدرت رمزنگاری متوسط در SSL پشتیبانی می‌کند.',    'vuln_publication_date': '2016/08/24',    'plugin_output': (        'Cipherهای با قدرت متوسط (کلید بین ۶۴ تا کمتر از ۱۱۲ بیت یا 3DES):\n\n'        '  نام                           کد               تبادل کلید   احراز هویت     رمزنگاری           MAC\n'        '  ----------------------        ----------       -----------   ------------   ----------------   --------\n'        '  DES-CBC3-SHA                  0x00, 0x0A       RSA           RSA            3DES-CBC(168)      SHA1\n\n'        'فیلدهای بالا عبارت‌اند از:\n'        '{نام cipher توسط Tenable}، {کد شناسایی cipher}، تبادل کلید (Kex)، احراز هویت (Auth)، '        'روش رمزنگاری متقارن (Encrypt)، کد احراز پیام (MAC)'    ),    'cve': ['CVE-2016-2183'],    'see_also': [        'https://www.openssl.org/blog/blog/2016/08/24/sweet32/',        'https://sweet32.info',    ],
},
'84638': {    'pluginName': 'OpenSSH کمتر از 6.9 آسیب‌پذیری‌های متعدد',    'description': (        'طبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور قدیمی‌تر از 6.9 است. بنابراین آسیب‌پذیر به چندین مشکل امنیتی زیر است:\n\n'        '- یک نقص در تابع x11_open_helper() در فایل channels.c وجود دارد که اجازه می‌دهد اتصالات حتی پس از انقضای ForwardX11Timeout برقرار شوند. مهاجم از راه دور می‌تواند این مشکل را برای دور زدن محدودیت‌های زمان‌بندی و XSECURITY بهره‌برداری کند. (CVE-2015-5352)\n\n'        '- ضعف‌هایی در قفل‌گذاری عامل (agent locking) برطرف شده‌اند، از جمله افزایش تأخیر در شکست، ذخیره هش رمز عبور با salt، و استفاده از تابع مقایسه ایمن در برابر زمان‌بندی.\n\n'        '- خطای خواندن خارج از محدوده هنگام پردازش الگوهای نادرست می‌تواند باعث افشای اطلاعات یا انکار سرویس شود.\n\n'        '- خطای خواندن خارج از محدوده هنگام پردازش گزینه EscapeChar در پیکربندی.'    ),    'solution': 'OpenSSH را به نسخه 6.9 یا بالاتر ارتقاء دهید.',    'severity': '3',    'risk_factor': 'High',    'cvss_base_score': '8.5',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:C',    'cvss_temporal_score': '6.3',    'cvss_temporal_vector': 'CVSS2#E:U/RL:OF/RC:C',    'exploit_available': 'false',    'exploitability_ease': 'No known exploits are available',    'plugin_type': 'remote',    'plugin_publication_date': '2015/07/09',    'plugin_modification_date': '2024/03/27',    'synopsis': 'سرور SSH نصب‌شده روی میزبان راه دور به چندین آسیب‌پذیری امنیتی دچار است.',    'vuln_publication_date': '2015/07/01',    'plugin_output': (        '  منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'        '  نسخه نصب‌شده     : 6.6\n'        '  نسخه اصلاح‌شده   : 6.9'    ),    'cve': ['CVE-2015-5352'],    'bid': ['75525'],    'see_also': [        'http://www.openssh.com/txt/release-6.9',        'http://www.nessus.org/u?725c4682',    ],
},
'106608': {    'pluginName': 'OpenSSH 5.4 کمتر از 7.1p2 آسیب‌پذیری‌های متعدد',    'description': (        'طبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور یکی از موارد زیر است:\n'        '- نسخه‌های 5.x قبل از 5.4\n'        '- نسخه‌های 6.x\n'        '- نسخه‌های 7.x قبل از 7.1p2\n\n'        'این نسخه‌ها دارای آسیب‌پذیری‌های زیر هستند:\n\n'        '- یک آسیب‌پذیری بالقوه در افشای اطلاعات که ممکن است به سرورهای راه دور اجازه دهد با درخواست انتقال کل یک بافر، اطلاعات حساس را از حافظه پردازش استخراج کنند. (CVE-2016-0777)\n\n'        '- یک آسیب‌پذیری انکار سرویس (DoS) به دلیل سرریز در حافظه heap در فایل roaming_common.c (CVE-2016-0778)\n\n'        'توجه: Nessus این آسیب‌پذیری‌ها را مستقیماً تست نکرده و تنها به نسخه گزارش‌شده توسط خود نرم‌افزار استناد کرده است.'    ),    'solution': 'OpenSSH را به نسخه 7.1p2 یا بالاتر ارتقاء دهید.',    'severity': '3',    'risk_factor': 'Medium',    'cvss_base_score': '4.6',    'cvss_vector': 'CVSS2#AV:N/AC:H/Au:S/C:P/I:P/A:P',    'cvss_temporal_score': '3.4',    'cvss_temporal_vector': 'CVSS2#E:U/RL:OF/RC:C',    'cvss3_base_score': '8.1',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',    'cvss3_temporal_score': '7.1',    'cvss3_temporal_vector': 'CVSS:3.0/E:U/RL:O/RC:C',    'exploit_available': 'false',    'exploitability_ease': 'No known exploits are available',    'plugin_type': 'remote',    'plugin_publication_date': '2018/02/05',    'plugin_modification_date': '2024/03/27',    'synopsis': 'سرور SSH نصب‌شده روی میزبان راه دور دارای چندین آسیب‌پذیری امنیتی است.',    'vuln_publication_date': '2016/01/14',    'plugin_output': (        '  منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'        '  نسخه نصب‌شده     : 6.6\n'        '  نسخه اصلاح‌شده   : 7.1p2 / 7.2'    ),    'cve': ['CVE-2016-0777', 'CVE-2016-0778'],    'bid': ['80695', '80698'],    'see_also': [        'http://www.openssh.com/txt/release-7.1p2'    ],
},
'93194': {    'pluginName': 'OpenSSH کمتر از 7.3 آسیب‌پذیری‌های متعدد',    'description': (        'طبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور قبل از 7.3 است.\n'        'این نسخه دارای آسیب‌پذیری‌های متعددی است:\n\n'        '- افزایش دسترسی محلی زمانی که قابلیت UseLogin فعال باشد و PAM به گونه‌ای پیکربندی شده باشد که فایل‌های .pam_environment را از دایرکتوری خانگی بخواند. (CVE-2015-8325)\n\n'        '- وجود یک نقص که باعث می‌شود پاسخ‌دهی به درخواست‌های احراز هویت دارای رمز عبور طولانی برای کاربران نامعتبر سریع‌تر از کاربران معتبر باشد، که می‌تواند منجر به حمله زمان‌بندی (timing attack) برای شناسایی نام‌های کاربری معتبر شود. (CVE-2016-6210)\n\n'        '- آسیب‌پذیری انکار سرویس (DoS) در تابع auth_password() به دلیل محدود نبودن طول رمز عبور در احراز هویت با رمز. مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال رشته‌ای طولانی، مصرف پردازنده را افزایش داده و موجب شرایط DoS شود. (CVE-2016-6515)\n\n'        '- وجود نقص نامشخص در اقدامات مقابله با حملات CBC padding oracle که به مهاجم ناشناس اجازه می‌دهد حمله زمان‌بندی انجام دهد.\n\n'        '- نقصی به دلیل ترتیب نادرست عملیات در بررسی MAC در حالت Encrypt-then-MAC (EtM) که باعث می‌شود قبل از رمزگشایی، MAC بررسی شود. این می‌تواند منجر به افشای اطلاعات حساس از طریق حمله زمان‌بندی شود.\n\n'        'توجه: Nessus این آسیب‌پذیری‌ها را به صورت مستقیم تست نکرده و تنها به نسخه اعلام‌شده توسط برنامه استناد کرده است.'    ),    'solution': 'OpenSSH را به نسخه 7.3 یا بالاتر ارتقاء دهید.',    'severity': '3',    'risk_factor': 'High',    'cvss_base_score': '7.2',    'cvss_vector': 'CVSS2#AV:L/AC:L/Au:N/C:C/I:C/A:C',    'cvss_temporal_score': '5.6',    'cvss_temporal_vector': 'CVSS2#E:POC/RL:OF/RC:C',    'cvss3_base_score': '7.8',    'cvss3_vector': 'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',    'cvss3_temporal_score': '7.0',    'cvss3_temporal_vector': 'CVSS:3.0/E:P/RL:O/RC:C',    'exploit_available':  notrue',    'exploitability_ease': 'Exploits are available',    'plugin_type': 'remote',    'plugin_publication_date': '2016/08/29',    'plugin_modification_date': '2024/03/27',    'synopsis': 'سرور SSH نصب‌شده روی میزبان راه دور دارای چندین آسیب‌پذیری امنیتی است.',    'vuln_publication_date': '2016/08/01',    'plugin_output': (        '  منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'        '  نسخه نصب‌شده     : 6.6\n'        '  نسخه اصلاح‌شده   : 7.3'    ),    'cve': ['CVE-2015-8325', 'CVE-2016-6515', 'CVE-2016-6210'],    'bid': ['86187', '92212'],    'see_also': [        'http://www.openssh.com/txt/release-7.3',        'https://marc.info/?l=openbsd-announce&m=147005433429403'    ],
},
'96151': {    'pluginName': 'OpenSSH کمتر از 7.4 آسیب‌پذیری‌های متعدد',    'description': (        'طبق بنر برنامه، نسخه OpenSSH که روی هاست راه دور اجرا می‌شود، قدیمی‌تر از 7.4 است و بنابراین به چندین آسیب‌پذیری مختلف دچار است:\n\n'        '- یک آسیب‌پذیری در ssh-agent به دلیل بارگذاری ماژول‌های PKCS#11 از مسیرهایی خارج از لیست سفید معتبر وجود دارد. '        'یک مهاجم محلی می‌تواند با ارسال درخواست ساختگی برای بارگذاری ماژول‌های مخرب از طریق فورواردینگ agent، کد دلخواه خود را اجرا کند. '        'برای بهره‌برداری از این آسیب‌پذیری، مهاجم باید کنترل سوکت فوروارد شده agent (روی هاست اجرای سرور sshd) و توانایی نوشتن در سیستم فایل هاست اجرای ssh-agent را داشته باشد. (CVE-2016-10009)\n\n'        '- یک آسیب‌پذیری در sshd به دلیل ایجاد سوکت‌های یونیکس فوروارد شده با امتیازات «root» زمانی که جداسازی امتیاز غیرفعال است وجود دارد. '        'یک مهاجم محلی می‌تواند از این طریق امتیازات خود را افزایش دهد. (CVE-2016-10010)\n\n'        '- یک آسیب‌پذیری افشای اطلاعات در sshd در عملکرد realloc() به دلیل نشت اطلاعات کلید به فرآیندهای فرزند جدا شده هنگام خواندن کلیدها وجود دارد. '        'ممکن است مهاجم محلی بتواند از این طریق اطلاعات حساس کلید را افشا کند. توجه شود که این نشت برای کلیدهای معمولی در عمل دیده نشده و همچنین نشت به فرایندهای فرزند دسترسی مستقیم به کلیدها را برای کاربران غیرمجاز فراهم نمی‌کند. (CVE-2016-10011)\n\n'        '- یک آسیب‌پذیری در sshd در مدیریت حافظه مشترک مربوط به پشتیبانی فشرده‌سازی قبل از احراز هویت وجود دارد که به دلیل حذف چک محدوده توسط برخی کامپایلرهای بهینه‌ساز و دسترسی نادرست به مدیر حافظه هنگام غیرفعال بودن فشرده‌سازی رخ می‌دهد. '        'یک مهاجم محلی می‌تواند از این طریق امتیازات خود را افزایش دهد. (CVE-2016-10012)\n\n'        '- آسیب‌پذیری محرومیت از سرویس (DoS) در sshd هنگام پردازش پیام‌های KEXINIT وجود دارد. یک مهاجم از راه دور و بدون احراز هویت می‌تواند با ارسال پیام‌های متعدد KEXINIT، تا ۱۲۸ مگابایت حافظه برای هر اتصال مصرف کند.\n\n'        '- آسیب‌پذیری در sshd به دلیل اعتبارسنجی نادرست محدوده‌های آدرس توسط دستورات AllowUser و DenyUsers هنگام بارگذاری پیکربندی وجود دارد. '        'یک مهاجم محلی می‌تواند با استفاده از یک محدوده CIDR نامعتبر به بخش‌های محدود دسترسی پیدا کند.\n\n'        'توجه داشته باشید که Nessus این مشکلات را تست نکرده و صرفاً به نسخه اعلام‌شده توسط برنامه اکتفا کرده است.'    ),    'solution': 'نسخه OpenSSH را به 7.4 یا بالاتر ارتقا دهید.',    'severity': '3',    'risk_factor': 'High',    'cvss_base_score': '7.5',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P',    'cvss_temporal_score': '5.9',    'cvss_temporal_vector': 'CVSS2#E:POC/RL:OF/RC:C',    'cvss3_base_score': '7.3',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L',    'cvss3_temporal_score': '6.6',    'cvss3_temporal_vector': 'CVSS:3.0/E:P/RL:O/RC:C',    'exploit_available':  notrue',    'exploitability_ease': 'Exploits are available',    'plugin_type': 'remote',    'plugin_publication_date': '2016/12/27',    'plugin_modification_date': '2024/03/27',    'synopsis': 'سرور SSH در هاست راه دور به چندین آسیب‌پذیری دچار است.',    'vuln_publication_date': '2016/12/19',    'plugin_output': (        '  Version source    : SSH-2.0-OpenSSH_6.6\n'        '  Installed version : 6.6\n'        '  Fixed version     : 7.4'    ),    'cve': [        'CVE-2016-10009',        'CVE-2016-10010',        'CVE-2016-10011',        'CVE-2016-10012',        'CVE-2016-10708'    ],    'bid': ['94968', '94972', '94975', '94977'],    'see_also': [        'http://www.openssh.com/txt/release-7.4'    ],
},
'35291': {    'pluginName': 'گواهینامه SSL امضا شده با الگوریتم هش ضعیف',    'description': (        'خدمت راه دور از یک زنجیره گواهینامه SSL استفاده می‌کند که با الگوریتم هش ضعیف (مانند MD2، MD4، MD5 یا SHA1) امضا شده است. '        'این الگوریتم‌های امضا به حملات برخورد (collision attacks) آسیب‌پذیر هستند. '        'یک مهاجم می‌تواند از این آسیب‌پذیری استفاده کرده و گواهینامه‌ای با همان امضای دیجیتال تولید کند و خود را به عنوان سرویس آسیب‌دیده جا بزند.\n\n'        'توجه داشته باشید که این افزونه تمام زنجیره‌های گواهینامه SSL امضا شده با SHA-1 که بعد از 1 ژانویه 2017 منقضی می‌شوند را به عنوان آسیب‌پذیر گزارش می‌کند. '        'این مطابق با روند حذف تدریجی الگوریتم هش SHA-1 توسط گوگل است.\n\n'        'گواهینامه‌هایی که در پایگاه داده CA مربوط به Nessus (known_CA.inc) قرار دارند، نادیده گرفته شده‌اند.'    ),    'solution': 'با مرکز صدور گواهینامه تماس گرفته و درخواست صدور مجدد گواهینامه SSL با الگوریتم هش قوی‌تر کنید.',    'severity': '3',    'risk_factor': 'Medium',    'cvss_base_score': '5.0',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N',    'cvss_temporal_score': '3.9',    'cvss_temporal_vector': 'CVSS2#E:POC/RL:OF/RC:C',    'cvss3_base_score': '7.5',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',    'cvss3_temporal_score': '6.7',    'cvss3_temporal_vector': 'CVSS:3.0/E:P/RL:O/RC:C',    'exploit_available':  notrue',    'exploitability_ease': 'Exploits are available',    'plugin_type': 'remote',    'plugin_publication_date': '2009/01/05',    'plugin_modification_date': '2023/12/15',    'synopsis': 'یک گواهینامه SSL در زنجیره گواهینامه با الگوریتم هش ضعیف امضا شده است.',    'vuln_publication_date': '2004/08/18',    'cve': ['CVE-2004-2761', 'CVE-2005-4900'],    'bid': ['11849', '33065'],    'cwe': '310',    'see_also': [        'https://tools.ietf.org/html/rfc3279',        'http://www.nessus.org/u?9bb87bf2',        'http://www.nessus.org/u?e120eea1',        'http://www.nessus.org/u?5d894816',        'http://www.nessus.org/u?51db68aa',        'http://www.nessus.org/u?9dc7bfba'    ],    'plugin_output': (        'گواهینامه‌های زیر بخشی از زنجیره گواهینامه ارسال شده توسط هاست راه دور بوده‌اند، اما حاوی هش‌هایی هستند که ضعیف محسوب می‌شوند.\n\n'        'Subject             : CN=SSL_Self_Signed_Fallback\n'        'Signature Algorithm : SHA-1 With RSA Encryption\n'        'Valid From          : May 07 07:13:59 2025 GMT\n'        'Valid To            : May 07 07:13:59 2055 GMT\n'        'Raw PEM certificate : \n'        '-----BEGIN CERTIFICATE-----\n'        'MIIDADCCAeigAwIBAgIQP+kqXuZHf7FJJIl/Gt/jBzANBgkqhkiG9w0BAQUFADA7MTkwNwYDVQQDHjAAUwBTAEwAXwBTAGUAbABmAF8AUwBpAGcAbgBlAGQAXwBGAGEAbABsAGIAYQBjAGswIBcNMjUwNTA3MDcxMzU5WhgPMjA1NTA1MDcwNzEzNTlaMDsxOTA3BgNVBAMeMABTAFMATABfAFMAZQBsAGYAXwBTAGkAZwBuAGUAZABfAEYAYQBsAGwAYgBhAGMAazCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMUciNdyTC3ZPR2W7yKdnxGKoGUaIkpXU4xubw6XLQPm3X5C3bAvUaszm+jwR8AvJ2r2MH2xLsDZaMhczmDpWH6woH3yYrk0cbU66QqNfb6brK/WewKZdO4OvvSi9z2mqaagd6VctaM8HHGMMisccPGaL+8aJMOU1QKR67dFMgGgkXbAeTG68p1TWDRUdQb5IeBA8FSeX8iujQpB2MJWY48uDhCPD+2QWmihQWFqxjC7JYftK24oWxdtmI8RWOY0uHXtWp/yoaQLtX35Tnc3kwCyNlZBO1Up3H1dxMlPQb2sma1/RFgomYR6g2LnQjSx/GcC91POpWpgnODNlOwZzg0CAwEAATANBgkqhkiG9w0BAQUFAAOCAQEAp51716ym5YICIAf3z3DsV+WoFXmSnqtw4543yttQSUb60hdq4x2gn2WzOBXqeWrDhRieT2GcBNQfXf4OsIsoPa6z1H5rKLM2VGZ6W2x6xMx797Uys1BKyPS/8R+6Pg/nTbDB0xFzpUrxjvw8zSZJutdoI7nvJwEX12g5gwi24trvJYNtXn8s017xKsSYLMsvsCnVqu0oO1jN2XSILehb5NZuc5FV0vXCscaVVxsUCXa8ju2a1vug8FzjkKnm99xUy1TsPZ/HhIoQu5oLvHYIHqVPahmFFnmux1XI182TKb/V5r4rtvE+76/n3qE7emCvfoU0gWrxFmZL3R48M/gzBQ==\n'        '-----END CERTIFICATE-----'    ),
},
'12218': {    'pluginName': 'شناسایی mDNS (شبکه راه دور)',    'description': (        'سرویس راه دور پروتکل Bonjour (که به نام‌های ZeroConf یا mDNS نیز شناخته می‌شود) را پشتیبانی می‌کند. '        'این پروتکل اجازه می‌دهد هر کسی بتواند اطلاعاتی مانند نوع و نسخه دقیق سیستم‌عامل، نام میزبان و فهرست سرویس‌های در حال اجرا روی میزبان را کشف کند.\n\n'        'این افزونه تلاش می‌کند mDNS را که توسط میزبان‌هایی استفاده می‌شود که در همان بخش شبکه‌ای نیستند که Nessus در آن قرار دارد، کشف کند.'    ),    'solution': 'در صورت تمایل، ترافیک ورودی به پورت UDP 5353 را فیلتر کنید.',    'severity': '2',    'risk_factor': 'Medium',    'cvss_base_score': '5.0',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:N',    'plugin_type': 'remote',    'plugin_publication_date': '2004/04/28',    'plugin_modification_date': '2021/06/28',    'synopsis': 'امکان دریافت اطلاعات درباره میزبان راه دور وجود دارد.',    'plugin_output': (        'Nessus توانست اطلاعات زیر را استخراج کند:\n\n'        '  - نام میزبان mDNS       : shobdg.local.\n\n'        '  - سرویس‌های تبلیغ شده :\n'        '    o نام سرویس          : shobdg [00:50:56:bd:42:83]._workstation._tcp.local.\n'        '      شماره پورت         : 9\n'        '    o نام سرویس          : shobdg._ssh._tcp.local.\n'        '      شماره پورت         : 22\n\n'        '  - نوع پردازنده         : X86_64\n'        '  - سیستم عامل          : LINUX'    ),
},
'57582': {    'pluginName': 'SSL Self-Signed Certificate',    'description': (        'زنجیره گواهی X.509 این سرویس توسط یک مرجع صدور گواهی معتبر امضا نشده است. '        'اگر میزبان راه دور یک سرویس عمومی و در محیط تولید باشد، این موضوع باعث می‌شود استفاده از SSL بی‌فایده شود، '        'چرا که هر کسی می‌تواند حمله مرد میانی (MITM) علیه میزبان راه دور انجام دهد.\n\n'        'توجه داشته باشید که این پلاگین زنجیره‌هایی که به گواهی‌هایی ختم می‌شوند که خودامضا نیستند اما توسط یک مرجع صدور گواهی ناشناخته امضا شده‌اند را بررسی نمی‌کند.'    ),    'solution': 'یک گواهی SSL معتبر برای این سرویس خریداری یا تولید کنید.',    'severity': '2',    'risk_factor': 'Medium',    'cvss_base_score': '6.4',    'cvss_score_rationale': 'Score based on an analysis of the vulnerability by Tenable.',    'cvss_score_source': 'manual',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:N',    'cvss3_base_score': '6.5',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',    'plugin_type': 'remote',    'plugin_publication_date': '2012/01/17',    'plugin_modification_date': '2022/06/14',    'synopsis': 'زنجیره گواهی SSL این سرویس با یک گواهی خودامضا و ناشناخته به پایان می‌رسد.',    'plugin_output': (        'گواهی زیر در رأس زنجیره گواهی ارسال‌شده توسط میزبان راه دور یافت شد، '        'اما خودامضا است و در لیست مراجع صدور گواهی شناخته شده نیست:\n\n'        '|-Subject : CN=CA/DC=VCWan/DC=Local/C=US/ST=California/O=VCWan.tamin.org/OU=VMware Engineering'    ),
},
'51192': {    'pluginName': 'SSL Certificate Cannot Be Trusted',    'description': (        'گواهی X.509 سرور قابل اعتماد نیست. این وضعیت ممکن است به سه صورت رخ دهد که زنجیره اعتماد در آنها شکسته می‌شود:\n\n'        '- اول، رأس زنجیره گواهی ارسال شده توسط سرور ممکن است از یک مرجع صدور گواهی عمومی شناخته شده منشعب نشده باشد. '        'این موضوع می‌تواند زمانی اتفاق بیفتد که رأس زنجیره یک گواهی خودامضا و ناشناخته باشد یا گواهی‌های واسطه‌ای که رأس زنجیره را به یک مرجع صدور گواهی شناخته شده متصل کنند، وجود نداشته باشند.\n\n'        '- دوم، زنجیره گواهی ممکن است حاوی گواهی باشد که در زمان اسکن معتبر نباشد؛ یعنی یا قبل از تاریخ شروع اعتبار (notBefore) باشد یا بعد از تاریخ پایان اعتبار (notAfter).\n\n'        '- سوم، زنجیره گواهی ممکن است شامل امضایی باشد که با اطلاعات گواهی مطابقت ندارد یا قابل تأیید نیست. '        'امضاهای نادرست با گرفتن گواهی مجدداً امضا شده توسط صادرکننده قابل اصلاح هستند. '        'امضاهایی که قابل تأیید نیستند به دلیل استفاده صادرکننده از الگوریتم امضایی است که Nessus آن را پشتیبانی یا شناسایی نمی‌کند.\n\n'        'اگر میزبان راه دور یک میزبان عمومی در محیط تولید باشد، هرگونه شکستی در زنجیره، تأیید اصالت و هویت سرور وب توسط کاربران را دشوارتر می‌کند و احتمال حملات مرد میانی را افزایش می‌دهد.'    ),    'solution': 'یک گواهی SSL معتبر برای این سرویس خریداری یا تولید کنید.',    'severity': '2',    'risk_factor': 'Medium',    'cvss_base_score': '6.4',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:N',    'cvss3_base_score': '6.5',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',    'plugin_type': 'remote',    'plugin_publication_date': '2010/12/15',    'plugin_modification_date': '2020/04/27',    'synopsis': 'گواهی SSL این سرویس قابل اعتماد نیست.',    'plugin_output': (        'گواهی زیر در رأس زنجیره گواهی ارسال‌شده توسط میزبان راه دور یافت شد، '        'اما توسط یک مرجع صدور گواهی ناشناس امضا شده است:\n\n'        '|-Subject : C=US/ST=California/L=Palo Alto/O=VMware/OU=VMware Engineering/CN=esx2.shroudehen.org/E=vmca@vmware.com\n'        '|-Issuer  : CN=CA/DC=VCWan/DC=Local/C=US/ST=California/O=VCWan.tamin.org/OU=VMware Engineering'    ),
},
'192568': {    'pluginName': 'VMware ESXi 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0016)',    'description': (        'نسخه VMware ESXi نصب شده روی میزبان راه دور قبل از 6.7 P07 یا 7.x قبل از 7.0 Update 3e است. '        'بنابراین تحت تأثیر چندین آسیب‌پذیری است که در توصیه‌نامه VMSA-2022-0016 ذکر شده‌اند:\n\n'        '- پاک‌سازی ناقص بافرهای مشترک چند هسته‌ای در برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده '        'اجازه دهد از طریق دسترسی محلی افشای اطلاعات انجام دهد. (CVE-2022-21123)\n\n'        '- پاک‌سازی ناقص بافرهای میکرومعماری روی برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده '        'اجازه دهد از طریق دسترسی محلی افشای اطلاعات انجام دهد. (CVE-2022-21125)\n\n'        '- پاک‌سازی ناقص در عملیات نوشتن در رجیسترهای خاص روی برخی پردازنده‌های Intel(R) ممکن است به کاربر احراز هویت شده '        'اجازه دهد از طریق دسترسی محلی افشای اطلاعات انجام دهد. (CVE-2022-21166)\n\n'        'توجه داشته باشید Nessus این موارد را تست نکرده و صرفاً به نسخه اعلام شده توسط برنامه اعتماد کرده است.'    ),    'solution': 'به VMware ESXi نسخه 6.7 P07 یا 7.0 U3e یا نسخه‌های بالاتر ارتقاء دهید.',    'severity': '2',    'risk_factor': 'Low',    'cvss_base_score': '2.1',    'cvss_vector': 'CVSS2#AV:L/AC:L/Au:N/C:P/I:N/A:N',    'cvss3_base_score': '5.5',    'cvss3_vector': 'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',    'plugin_type': 'remote',    'plugin_publication_date': '2024/03/26',    'plugin_modification_date': '2024/05/20',    'synopsis': 'میزبان راه دور VMware ESXi تحت تأثیر چندین آسیب‌پذیری است.',    'plugin_output': (        'ESXi version    : 6.7\n'        'Installed build : 18828794\n'        'Fixed build     : 6.7 P07 (19898906)'    ),    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0016.html',    'exploit_available': 'false',    'exploitability_ease': 'No known exploits are available',
},
'192466': {    'pluginName': 'VMware ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0020)',    'description': (        'میزبان راه دور VMware ESXi نسخه 6.5، 6.7 یا 7.0 است و تحت تأثیر چندین آسیب‌پذیری قرار دارد، به شرح زیر:\n\n'        '- نسل‌های 6 تا 8 پردازنده‌های Intel تحت تأثیر نوع جدیدی از آسیب‌پذیری Spectre هستند که می‌تواند تدابیر retpoline '        'در کرنل را دور زده و داده‌های دلخواه را افشا کند. مهاجم با دسترسی کاربر غیرمجاز می‌تواند دستورهای بازگشت را ربوده و '        'اجرای کد حدس‌زده دلخواه را در شرایط خاص وابسته به ریزمعماری انجام دهد. (CVE-2022-29901)\n\n'        '- اشتراک‌گذاری غیرشفاف اهداف شاخص بازگشت بین کانتکست‌ها در برخی پردازنده‌های Intel(R) ممکن است به کاربر مجاز اجازه دهد '        'از طریق دسترسی محلی افشای اطلاعات انجام دهد. (CVE-2022-26373)\n\n'        '- مستعارها در پیش‌بینی شاخه ممکن است باعث شود برخی پردازنده‌های AMD شاخه اشتباهی را پیش‌بینی کنند که ممکن است به افشای اطلاعات منجر شود. (CVE-2022-23825)\n\n'        'توجه داشته باشید Nessus این موارد را تست نکرده و صرفاً به نسخه اعلام شده توسط برنامه اعتماد کرده است.'    ),    'solution': 'پچ یا راه‌حل مناسب ارائه شده در توصیه‌نامه فروشنده را اعمال کنید.',    'severity': '2',    'risk_factor': 'Medium',    'cvss_base_score': '6.8',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:S/C:C/I:N/A:N',    'cvss3_base_score': '6.5',    'cvss3_vector': 'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',    'plugin_type': 'remote',    'plugin_publication_date': '2024/03/22',    'plugin_modification_date': '2024/03/25',    'synopsis': 'میزبان راه دور VMware ESXi تحت تأثیر چندین آسیب‌پذیری است.',    'plugin_output': (        'ESXi version    : 6.7\n'        'Installed build : 18828794\n'        'Fixed build     : 19997733'    ),    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0020.html',    'exploit_available': 'false',    'exploitability_ease': 'No known exploits are available',    'vmsa': '2022-0020',    'cea-id': 'CEA-2022-0026',    'vuln_publication_date': '2022/07/12',    'xref': ['VMSA:2022-0020', 'CEA-ID:CEA-2022-0026'],
},
'11138': {    'pluginName': 'Citrix Published Applications Remote Enumeration',    'description': (        'امکان دارد یک مهاجم از راه دور بتواند برنامه‌های منتشر شده که روی سرور Citrix آسیب‌پذیر مجاز هستند را فهرست کند.'    ),    'solution': 'برای نکات امنیتی مرتبط با این سرویس، به توصیه‌نامه‌های مرجع شده مراجعه کنید.',    'severity': '2',    'risk_factor': 'Medium',    'cvss_base_score': '5.0',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:N',    'cvss_temporal_score': '3.7',    'cvss_temporal_vector': 'CVSS2#E:U/RL:OF/RC:C',    'plugin_type': 'remote',    'plugin_publication_date': '2002/10/09',    'plugin_modification_date': '2020/12/22',    'synopsis': 'سرویس راه دور Citrix تحت تأثیر آسیب‌پذیری افشای اطلاعات است.',    'exploit_available':  notrue',    'exploitability_ease': 'No exploit is required',    'script_version': '1.26',    'see_also': (        'https://packetstormsecurity.com/files/29932/hackingcitrix.txt.html\n'        'https://seclists.org/bugtraq/2002/Sep/292'    ),
}, '162529': {    'pluginName': 'SMB NULL Session Authentication (Domain Controller)',    'description': (        'میزبان راه دور در حال اجرای پروتکل SMB است. امکان ورود به pipe های netlogon، lsarpc یا samr با استفاده از '        'جلسه NULL (بدون نام کاربری یا رمز عبور) وجود دارد.\n\n'        'با توجه به پیکربندی، ممکن است مهاجم از راه دور و بدون احراز هویت بتواند از این آسیب‌پذیری برای کسب اطلاعات '        'در مورد میزبان راه دور استفاده کند.'    ),    'solution': 'لطفاً با فروشنده محصول تماس بگیرید تا راه‌حل‌های پیشنهادی را دریافت کنید.',    'severity': '0',    'risk_factor': 'None',    'plugin_type': 'remote',    'plugin_publication_date': '2022/06/24',    'plugin_modification_date': '2022/06/24',    'synopsis': 'امکان ورود به میزبان ویندوز راه دور با استفاده از جلسه NULL وجود دارد.',    'plugin_output': (        'امکان اتصال به pipeهای زیر وجود داشت:\n'        '  - netlogon\n'        '  - lsarpc\n'        '  - samr\n'    ),
},
'104743': {    'pluginName': 'TLS Version 1.0 Protocol Detection',    'description': (        'سرویس راه دور اتصالات رمزنگاری شده با استفاده از TLS نسخه 1.0 را می‌پذیرد. TLS 1.0 دارای تعدادی اشکال '        'رمزنگاری است. پیاده‌سازی‌های مدرن TLS 1.0 برخی از این مشکلات را کاهش داده‌اند، اما نسخه‌های جدیدتر TLS مانند 1.2 و 1.3 '        'برای مقابله با این اشکالات طراحی شده‌اند و باید هر زمان ممکن استفاده شوند.\n\n'        'از 31 مارس 2020، نقاط پایانی که TLS 1.2 یا بالاتر را فعال نکرده‌اند، دیگر به‌درستی با مرورگرهای اصلی و فروشندگان بزرگ '        'کار نخواهند کرد.\n\n'        'استاندارد PCI DSS نسخه 3.2 الزامی می‌کند که TLS 1.0 به طور کامل تا 30 ژوئن 2018 غیرفعال شود، به جز ترمینال‌های POS POI '        '(و نقاط پایان SSL/TLS که به آن‌ها متصل می‌شوند) که بتوان تأیید کرد در برابر هیچ آسیب‌پذیری شناخته‌شده‌ای آسیب‌پذیر نیستند.'    ),    'solution': 'پشتیبانی از TLS 1.2 و 1.3 را فعال کنید و پشتیبانی از TLS 1.0 را غیرفعال نمایید.',    'severity': '2',    'risk_factor': 'Medium',    'cvss_base_score': '6.1',    'cvss_vector': 'CVSS2#AV:N/AC:H/Au:N/C:C/I:P/A:N',    'cvss3_base_score': '6.5',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N',    'plugin_type': 'remote',    'plugin_publication_date': '2017/11/22',    'plugin_modification_date': '2023/04/19',    'synopsis': 'سرویس راه دور ترافیک را با استفاده از نسخه قدیمی TLS رمزنگاری می‌کند.',    'plugin_output': 'TLSv1 فعال است و سرور حداقل یک الگوریتم رمزنگاری پشتیبانی می‌کند.',    'script_version': '1.10',    'see_also': 'https://tools.ietf.org/html/draft-ietf-tls-oldversions-deprecate-00',    'xref': 'CWE:327',
},
'157288': {    'pluginName': 'TLS Version 1.1 Deprecated Protocol',    'description': (        'سرویس راه دور اتصالات رمزنگاری شده با استفاده از TLS 1.1 را می‌پذیرد. TLS 1.1 از الگوریتم‌های رمزنگاری '        'جدید و توصیه‌شده پشتیبانی نمی‌کند. الگوریتم‌هایی که رمزنگاری را پیش از محاسبه MAC انجام می‌دهند و حالت‌های '        'رمزنگاری احراز هویت‌شده مانند GCM با TLS 1.1 قابل استفاده نیستند.\n\n'        'از تاریخ 31 مارس 2020، نقاط پایانی که از TLS 1.2 یا بالاتر پشتیبانی نمی‌کنند، دیگر به‌درستی با مرورگرها '        'و فروشندگان بزرگ کار نخواهند کرد.'    ),    'solution': 'پشتیبانی از TLS 1.2 و/یا 1.3 را فعال و پشتیبانی از TLS 1.1 را غیرفعال نمایید.',    'severity': '2',    'risk_factor': 'Medium',    'cvss_base_score': '6.1',    'cvss_vector': 'CVSS2#AV:N/AC:H/Au:N/C:C/I:P/A:N',    'cvss3_base_score': '6.5',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N',    'plugin_type': 'remote',    'plugin_publication_date': '2022/04/04',    'plugin_modification_date': '2024/05/14',    'synopsis': 'سرویس راه دور ترافیک را با استفاده از نسخه قدیمی TLS رمزنگاری می‌کند.',    'plugin_output': 'TLSv1.1 فعال است و سرور حداقل یک الگوریتم رمزنگاری را پشتیبانی می‌کند.',    'script_version': '1.4',    'see_also': 'https://datatracker.ietf.org/doc/html/rfc8996, http://www.nessus.org/u?c8ae820d',    'xref': 'CWE:327',
},
'45411': {    'pluginName': 'SSL Certificate with Wrong Hostname',    'description': (        'فیلد commonName (CN) در گواهی SSL ارائه‌شده برای این سرویس مربوط به ماشین دیگری است.'    ),    'solution': 'یک گواهی SSL معتبر برای این سرویس تهیه یا ایجاد کنید که hostname صحیح را شامل شود.',    'severity': '2',    'risk_factor': 'Medium',    'cvss_base_score': '5.0',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N',    'cvss3_base_score': '5.3',    'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',    'plugin_type': 'remote',    'plugin_publication_date': '2010/04/03',    'plugin_modification_date': '2020/04/27',    'synopsis': 'گواهی SSL برای این سرویس متعلق به یک hostname متفاوت است.',    'plugin_output': (        'شناسه‌هایی که Nessus شناسایی کرده:\n\n'        '  182.16.142.9\n'        '  182.16.142.9\n\n'        'Common Name در گواهی:\n\n'        '  ShobAD1.ShRoudehen.org'    ),    'script_version': '1.20',
},
'10539': {    'pluginName': 'DNS Server Recursive Query Cache Poisoning Weakness',    'description': (        'امکان دارد سرور DNS راه دور، به درخواست‌هایی برای نام‌های دامنهٔ شخص ثالث پاسخ دهد.\n\n'        'اگر این سرور DNS داخلی شما باشد، مسیر حمله ممکن است فقط به کارکنان یا مهمانان (در صورت داشتن دسترسی) محدود شود.\n\n'        'اگر این سرور DNS عمومی باشد، امکان استفاده از آن برای resolve کردن دامنه‌هایی نظیر www.nessus.org برای هر کاربری وجود دارد.\n'        'این موضوع اجازه می‌دهد مهاجمین حملات cache poisoning را علیه این سرور DNS انجام دهند.\n\n'        'در صورت پشتیبانی این میزبان از recursive query از طریق UDP، ممکن است از آن برای حملات منع سرویس (DoS) به عنوان واسطه استفاده شود.'    ),    'solution': (        'محدودسازی پرس‌وجوهای بازگشتی فقط به میزبان‌هایی که باید از این سرور DNS استفاده کنند (مانند میزبان‌های LAN).\n\n'        'در BIND 8 می‌توانید از دستور `allow-recursion` در بخش `options` فایل named.conf استفاده کنید.\n'        'در BIND 9، ابتدا یک گروه از آدرس‌های داخلی را با `acl` تعریف کرده و سپس در بلوک options بنویسید:\n'        '`allow-recursion { hosts_defined_in_acl };`\n\n'        'اگر از نرم‌افزار DNS دیگری استفاده می‌کنید، به مستندات آن مراجعه کنید.'    ),    'severity': '2',    'risk_factor': 'Medium',    'cvss_base_score': '5.0',    'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N',    'cvss_temporal_score': '3.7',    'cvss_temporal_vector': 'CVSS2#E:U/RL:OF/RC:C',    'plugin_type': 'remote',    'plugin_publication_date': '2000/10/27',    'plugin_modification_date': '2018/06/27',    'vuln_publication_date': '1997/08/01',    'synopsis': 'سرور DNS راه دور اجازه اجرای query بازگشتی از سمت میزبان اسکن را می‌دهد.',    'plugin_output': '',    'script_version': '1.48',    'see_also': 'http://www.nessus.org/u?c4dcf24a',    'xref': 'CERT-CC:CA-1997-22',    'cve': 'CVE-1999-0024',    'bid': ['136', '678'],    'cpe': 'cpe:/a:isc:bind',
},
'187315': {    'pluginName': 'SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795)',    'cve': 'CVE-2023-48795',    'severity': '2',    'description': 'سرور SSH از راه دور در برابر ضعف امنیتی "حذف پیشوند" در حملات مرد میانی (Terrapin) آسیب‌پذیر است. این ضعف به مهاجم مرد میانی امکان می‌دهد که بررسی یکپارچگی را دور بزند و امنیت ارتباط را کاهش دهد.\n\nتوجه داشته باشید این بررسی تنها در صورتی انجام می‌شود که سرور SSH از الگوریتم ChaCha20-Poly1305 یا CBC با حالت Encrypt-then-MAC پشتیبانی کند و از روش‌های مقابله با ضعف در تبادل کلید استفاده نکرده باشد. این بررسی نسخه نرم‌افزار آسیب‌پذیر را بررسی نمی‌کند.',    'solution': 'با فروشنده تماس بگیرید تا نسخه‌ای با روش‌های مقابله در تبادل کلید دریافت کنید یا الگوریتم‌های آسیب‌پذیر را غیرفعال کنید.',    'see_also': 'https://terrapin-attack.com/',
},
'10759': {    'pluginName': 'Web Server HTTP Header Internal IP Disclosure',    'cve': 'CVE-2000-0649',    'severity': '1',    'description': 'این آسیب‌پذیری ممکن است آدرس‌های IP داخلی که معمولاً پشت فایروال NAT یا سرور پروکسی مخفی شده‌اند را افشا کند.\n\nبرای مثال، نسخه پیش‌فرض Microsoft IIS 4.0 این مشکل را دارد. این ضعف ممکن است سایر وب‌سرورها، اپلیکیشن‌های وب، پراکسی‌های وب، Load Balancer ها و تنظیمات نادرست مرتبط با ریدایرکت را نیز تحت تأثیر قرار دهد.',    'solution': 'پیکربندی پیشنهادی توسط فروشنده را اعمال کنید.',    'see_also': 'http://www.nessus.org/u?fe24f941\nhttp://www.nessus.org/u?8e23582e\nhttp://www.nessus.org/u?4eedfe2d',
},
'70658': {    'pluginName': 'SSH Server CBC Mode Ciphers Enabled',    'cve': 'CVE-2008-5161',    'severity': '1',    'description': 'سرور SSH به گونه‌ای پیکربندی شده که از رمزنگاری با روش Cipher Block Chaining (CBC) پشتیبانی می‌کند. این روش ممکن است به مهاجم امکان دهد پیام رمزنگاری‌شده را به متن اصلی تبدیل کند.\n\nتوجه داشته باشید که این بررسی تنها گزینه‌های پیکربندی شده در SSH را بررسی می‌کند و نسخه آسیب‌پذیر نرم‌افزار را بررسی نمی‌کند.',    'solution': 'با فروشنده تماس بگیرید یا از مستندات محصول برای غیرفعال‌سازی CBC و استفاده از روش‌های رمزنگاری امن‌تر مانند CTR یا GCM استفاده کنید.',    'see_also': '',
},
'153953': {    'pluginName': 'SSH Weak Key Exchange Algorithms Enabled',    'cve': '',    'severity': '1',    'description': 'سرور SSH به‌گونه‌ای پیکربندی شده که اجازه استفاده از الگوریتم‌های تبادل کلید ضعیف را می‌دهد.\n\nطبق سند پیشنهادی IETF با عنوان RFC9142، برخی الگوریتم‌ها نباید استفاده شوند، مانند:\n\n  diffie-hellman-group-exchange-sha1\n  diffie-hellman-group1-sha1\n  gss-gex-sha1-*\n  gss-group1-sha1-*\n  gss-group14-sha1-*\n  rsa1024-sha1\n\nتوجه کنید که این بررسی تنها گزینه‌های فعال در SSH را بررسی می‌کند و نسخه نرم‌افزار را بررسی نمی‌کند.',    'solution': 'با فروشنده تماس بگیرید یا طبق مستندات، الگوریتم‌های ضعیف را غیرفعال کنید.',    'see_also': 'https://datatracker.ietf.org/doc/html/rfc9142',
},
'78479': {    'pluginName': 'SSLv3 Padding Oracle On Downgraded Legacy Encryption Vulnerability (POODLE)',    'cve': 'CVE-2014-3566',    'severity': '1',    'description': 'سیستم میزبان به ضعف امنیتی افشای اطلاعات در حملات مرد میانی (MitM) موسوم به POODLE آسیب‌پذیر است. این ضعف ناشی از نحوه مدیریت بایت‌های padding در رمزگشایی پیام‌های رمزنگاری‌شده در حالت CBC در SSL 3.0 است.\n\nمهاجم می‌تواند در صورتی که بتواند اپلیکیشن قربانی را مجبور به ارسال مکرر داده مشابه کند، یک بایت از متن رمزنگاری‌شده را تنها با 256 تلاش رمزگشایی کند.\n\nدر صورتی که هر دو سمت ارتباط (کاربر و سرور) از SSLv3 پشتیبانی کنند، امکان بازگشت به نسخه SSLv3 حتی در صورت پشتیبانی از TLS وجود دارد.\n\nمکانیزم TLS Fallback SCSV برای جلوگیری از این حملات بدون تأثیر بر کلاینت‌های قدیمی پیشنهاد شده، ولی فقط در صورتی عمل می‌کند که هم سرور و هم کلاینت از آن پشتیبانی کنند.\n\nاین آسیب‌پذیری مربوط به خود استاندارد SSLv3 است نه یک پیاده‌سازی خاص. تنها راه مقابله کامل، غیرفعال‌سازی SSLv3 است.',    'solution': 'SSLv3 را غیرفعال کنید.\n\nدر صورتی که غیرفعال‌سازی فوری ممکن نیست، مکانیزم TLS Fallback SCSV را فعال کنید تا زمان قطع کامل پشتیبانی از SSLv3.',    'see_also': 'https://www.imperialviolet.org/2014/10/14/poodle.html\nhttps://www.openssl.org/~bodo/ssl-poodle.pdf\nhttps://tools.ietf.org/html/draft-ietf-tls-downgrade-scsv-00',
},    '69551': {        'pluginName': 'SSL Certificate Chain Contains RSA Keys Less Than 2048 bits',        'cve': '',        'description': 'حداقل یکی از گواهی‌های X.509 ارسال‌شده توسط میزبان راه‌دور دارای کلیدی با طول کمتر از 2048 بیت است. بر اساس استانداردهای صنعت که توسط انجمن CA/B تعریف شده، گواهی‌هایی که پس از 1 ژانویه 2014 صادر می‌شوند باید حداقل 2048 بیت باشند.\n\nبرخی مرورگرها ممکن است پس از این تاریخ کلیدهای کمتر از 2048 بیت را رد کنند. همچنین برخی فروشندگان گواهی SSL ممکن است این گواهی‌ها را پیش از این تاریخ ابطال کنند.\n\nتوجه داشته باشید که Nessus گواهی‌های ریشه‌ای با کلید RSA کمتر از 2048 بیت را در صورتی که قبل از 31 دسامبر 2010 صادر شده باشند، آسیب‌پذیر محسوب نمی‌کند.',        'solution': 'گواهی با کلید RSA کمتر از 2048 بیت را با کلید قوی‌تر جایگزین کرده و تمامی گواهی‌هایی که توسط آن امضا شده‌اند را مجدداً صادر کنید.',        'severity': '1',        'see_also': 'https://www.cabforum.org/wp-content/uploads/Baseline_Requirements_V1.pdf',    },    '25492': {        'pluginName': 'Firebird DataBase Server fbserver.exe p_cnct_count Value Remote Overflow',        'cve': 'CVE-2007-3181',        'description': 'نسخه Firebird نصب‌شده روی میزبان راه‌دور دارای آسیب‌پذیری overflow در روتین پردازش پروتکل خود است. با ارسال درخواست خاصی از نوع "op_connect"، مهاجم می‌تواند کدی را با دسترسی SYSTEM روی میزبان اجرا کند.',        'solution': 'به نسخه 2.0.1 یا بالاتر Firebird به‌روزرسانی کنید.',        'severity': '4',        'see_also': 'http://dvlabs.tippingpoint.com/advisory/TPTI-07-11\nhttp://www.nessus.org/u?1cb912c4',    },    '71049': {        'pluginName': 'SSH Weak MAC Algorithms Enabled',        'cve': '',        'description': 'سرور SSH پیکربندی شده تا الگوریتم‌های MAC ضعیف مانند MD5 یا الگوریتم‌های 96 بیتی را بپذیرد.\n\nتوجه: این افزونه فقط گزینه‌های پیکربندی سرور SSH را بررسی می‌کند و نسخه نرم‌افزار را بررسی نمی‌کند.',        'solution': 'با فروشنده تماس بگیرید یا مستندات محصول را بررسی کنید تا الگوریتم‌های ضعیف مانند MD5 و 96 بیتی را غیرفعال کنید.',        'severity': '1',        'see_also': '',    },    '10407': {        'pluginName': 'X Server Detection',        'cve': '',        'description': 'میزبان راه‌دور یک سرور X11 را اجرا می‌کند. X11 یک پروتکل client-server است که برای نمایش برنامه‌های گرافیکی راه‌دور به کار می‌رود.\n\nاز آن‌جا که ترافیک X11 رمزگذاری نمی‌شود، ممکن است یک مهاجم بتواند اطلاعات تبادل‌شده را شنود کند.',        'solution': 'دسترسی به این پورت را محدود کنید. در صورتی که از X11 استفاده نمی‌شود، پشتیبانی TCP را در آن غیرفعال نمایید (-nolisten tcp).',        'severity': '1',        'see_also': '',    },    '30218': {        'pluginName': 'Terminal Services Encryption Level is not FIPS-140 Compliant',        'cve': '',        'description': 'سطح رمزگذاری سرویس Terminal Services در میزبان راه‌دور با استاندارد FIPS-140 مطابقت ندارد.',        'solution': 'سطح رمزگذاری RDP را به گزینه 4 یعنی FIPS Compliant تغییر دهید.',        'severity': '1',        'see_also': '',    },    '151665': {        'pluginName': 'ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2021-0014)',        'cve': 'CVE-2021-21994, CVE-2021-21995',        'description': 'میزبان VMware ESXi با نسخه‌های 6.5، 6.7 یا 7.0 دارای چندین آسیب‌پذیری است:\n\n- سرویس SFCB در ESXi دارای آسیب‌پذیری bypass احراز هویت است که مهاجم می‌تواند با ارسال درخواست خاصی به پورت 5989 آن را دور بزند. (CVE-2021-21994)\n\n- سرویس OpenSLP دارای آسیب‌پذیری DoS به دلیل خواندن خارج از محدوده در heap است که ممکن است با ارسال داده به پورت 427 باعث اختلال شود. (CVE-2021-21995)\n\nتوجه داشته باشید که Nessus فقط بر اساس نسخه گزارش‌شده برنامه، این آسیب‌پذیری‌ها را اعلام می‌کند و تست مستقیمی انجام نمی‌دهد.',        'solution': 'وصله امنیتی مناسب را بر اساس راهنمایی فروشنده اعمال نمایید.',        'severity': '4',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2021-0014.html',    },    '146827': {    'pluginName': 'ESXi 6.5 / 6.7 / 7.0 RCE (VMSA-2021-0002)',    'cve': 'CVE-2021-21974',    'description': 'هاست VMware ESXi راه دور با نسخه‌های 6.5، 6.7 یا 7.0، دارای آسیب‌پذیری اجرای کد از راه دور است. OpenSLP که در ESXi استفاده می‌شود (نسخه 7.0 قبل از ESXi70U1c-17325551، نسخه 6.7 قبل از ESXi670-202102401-SG، نسخه 6.5 قبل از ESXi650-202102101-SG) دارای آسیب‌پذیری سرریز پشته (heap-overflow) است. مهاجم مخربی که در همان سگمنت شبکه هاست ESXi حضور دارد و به پورت 427 دسترسی دارد، می‌تواند این مشکل را فعال کند و باعث اجرای کد از راه دور شود. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه گزارش‌شده توسط برنامه وابسته است.',    'solution': 'نصب پچ مناسب طبق توصیه‌های ارائه‌شده در اطلاعیه فروشنده.',    'severity': '3',    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2021-0002.html\nhttp://www.nessus.org/u?090c6180'
},
'158494': {    'pluginName': 'ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0004)',    'cve': 'CVE-2021-22040, CVE-2021-22041, CVE-2021-22042, CVE-2021-22043, CVE-2021-22050',    'description': 'هاست VMware ESXi راه دور با نسخه‌های 6.5، 6.7 یا 7.0، دارای چندین آسیب‌پذیری است، از جمله: 1) آسیب‌پذیری استفاده پس از آزادسازی (use-after-free) در کنترلر XHCI USB در ESXi، Workstation و Fusion. مهاجم مخرب با دسترسی‌های مدیریتی محلی روی ماشین مجازی می‌تواند این مشکل را برای اجرای کد به‌عنوان فرآیند VMX ماشین مجازی روی هاست بهره‌برداری کند (CVE-2021-22040). 2) آسیب‌پذیری دوبار-گرفتن (double-fetch) در کنترلر UHCI USB در ESXi، Workstation و Fusion، که به مهاجم با دسترسی‌های مدیریتی محلی اجازه اجرای کد به‌عنوان فرآیند VMX را می‌دهد (CVE-2021-22041). 3) آسیب‌پذیری دسترسی غیرمجاز در ESXi به دلیل دسترسی VMX به بلیط‌های احراز هویت settingsd. مهاجم با دسترسی‌های محدود به فرآیند VMX می‌تواند به سرویس settingsd با امتیازات بالا دسترسی پیدا کند (CVE-2021-22042). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه گزارش‌شده توسط برنامه وابسته است.',    'solution': 'نصب پچ مناسب طبق توصیه‌های ارائه‌شده در اطلاعیه فروشنده.',    'severity': '3',    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0004.html'
},
'143221': {    'pluginName': 'ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2020-0026)',    'cve': 'CVE-2020-4004, CVE-2020-4005',    'description': 'بر اساس شماره نسخه گزارش‌شده، هاست VMware ESXi راه دور با نسخه‌های 6.5، 6.7 یا 7.0 دارای چندین آسیب‌پذیری است: 1) خطای استفاده پس از آزادسازی (use-after-free) در کنترلر XHCI USB، که به مهاجم محلی بدون احراز هویت با دسترسی‌های مدیریتی محلی روی ماشین مجازی اجازه می‌دهد کد را به‌عنوان فرآیند VMX ماشین مجازی روی هاست اجرا کند (CVE-2020-4004). 2) آسیب‌پذیری افزایش امتیاز در ESXi به دلیل مدیریت نادرست برخی تماس‌های سیستمی. مهاجم محلی احراز هویت‌شده با دسترسی‌های فرآیند VPM می‌تواند با ترکیب این مشکل با CVE-2020-4004، امتیازات بالاتری کسب کند (CVE-2020-4005). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه گزارش‌شده توسط برنامه وابسته است.',    'solution': 'نصب پچ مناسب طبق توصیه‌های ارائه‌شده در اطلاعیه فروشنده.',    'severity': '3',    'see_also': 'https://www.vmware.com/security/advisories/VMSA-2020-0026.html'
},
'83875': {    'pluginName': 'SSL/TLS Diffie-Hellman Modulus <= 1024 Bits (Logjam)',    'cve': 'CVE-2015-4000',    'description': 'هاست راه دور از اتصالات SSL/TLS با یک یا چند مدول Diffie-Hellman کمتر یا برابر با 1024 بیت پشتیبانی می‌کند. از طریق تحلیل رمزنگاری، شخص ثالث ممکن است بتواند راز مشترک را در مدت زمان کوتاهی (بسته به اندازه مدول و منابع مهاجم) پیدا کند. این ممکن است به مهاجم اجازه دهد متن ساده را بازیابی کند یا یکپارچگی اتصالات را نقض کند.',    'solution': 'پیکربندی مجدد سرویس برای استفاده از مدول Diffie-Hellman منحصربه‌فرد با اندازه 2048 بیت یا بیشتر.',    'severity': '1',    'see_also': 'https://weakdh.org/'
},
'65821': {    'pluginName': 'SSL RC4 Cipher Suites Supported (Bar Mitzvah)',    'cve': 'CVE-2013-2566, CVE-2015-2808',    'description': 'هاست راه دور از رمزنگاری RC4 در یک یا چند مجموعه رمز (cipher suites) پشتیبانی می‌کند. رمز RC4 در تولید جریان شبه‌تصادفی بایت‌ها دارای نقص است، به‌طوری که انحرافات کوچکی در جریان ایجاد می‌شود و تصادفی بودن آن کاهش می‌یابد. اگر متن ساده به‌طور مکرر رمزنگاری شود (مانند کوکی‌های HTTP) و مهاجم بتواند تعداد زیادی (ده‌ها میلیون) متن رمز شده به دست آورد، ممکن است بتواند متن ساده را استخراج کند.',    'solution': 'در صورت امکان، برنامه آسیب‌پذیر را پیکربندی مجدد کنید تا از رمزهای RC4 استفاده نشود. استفاده از TLS 1.2 با مجموعه‌های AES-GCM، با توجه به پشتیبانی مرورگر و سرور وب، توصیه می‌شود.',    'severity': '2',    'see_also': 'https://www.rc4nomore.com/\nhttp://www.nessus.org/u?ac7327a0\nhttp://cr.yp.to/talks/2013.03.12/slides.pdf\nhttp://www.isg.rhul.ac.uk/tls/\nhttps://www.imperva.com/docs/HII_Attacking_SSL_when_using_RC4.pdf'
},
'15901': {    'pluginName': 'SSL Certificate Expiry',    'cve': '',    'description': 'این پلاگین تاریخ انقضای گواهی‌نامه‌های مرتبط با سرویس‌های فعال‌شده با SSL را در هدف بررسی می‌کند و گزارش می‌دهد که آیا گواهی‌نامه‌ای منقضی شده است یا خیر.',    'solution': 'خرید یا تولید گواهی‌نامه SSL جدید برای جایگزینی با گواهی‌نامه موجود.',    'severity': '2',    'see_also': ''
},
'85382': {    'pluginName': 'OpenSSH < 7.0 Multiple Vulnerabilities',    'cve': 'CVE-2015-5600, CVE-2015-6563, CVE-2015-6564, CVE-2015-6565',    'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 7.0 است و دارای چندین آسیب‌پذیری است: 1) آسیب‌پذیری دور زدن امنیتی در تابع kbdint_next_device() در فایل auth2-chall.c، که امکان دور زدن MaxAuthTries در احراز هویت تعاملی کیبورد را فراهم می‌کند. مهاجم راه دور می‌تواند با استفاده از یک رشته تعاملی کیبورد دستکاری‌شده، هزاران بار همان روش احراز هویت را امتحان کند، که منجر به حمله brute-force یا انکار سرویس می‌شود (CVE-2015-5600). 2) آسیب‌پذیری دور زدن امنیتی در sshd به دلیل مدیریت نادرست داده‌های نام کاربری در درخواست‌های MONITOR_REQ_PAM_INIT_CTX، که به مهاجم محلی امکان حمله جعل هویت را می‌دهد (فقط در Portable OpenSSH) (CVE-2015-6563). 3) آسیب‌پذیری افزایش امتیاز در sshd به دلیل خطای استفاده پس از آزادسازی در درخواست MONITOR_REQ_PAM_FREE_CTX، که به مهاجم محلی امکان کسب امتیازات بالاتر را می‌دهد (فقط در Portable OpenSSH) (CVE-2015-6564). 4) آسیب‌پذیری اجرای دستور محلی در sshd به دلیل تنظیم مجوزهای قابل‌نوشتن جهانی برای TTYها، که به مهاجم محلی امکان تزریق دنباله‌های فرار ترمینال برای اجرای دستورات کاربران واردشده را می‌دهد (CVE-2015-6565).',    'solution': 'ارتقا به OpenSSH نسخه 7.0 یا بالاتر.',    'severity': '2',    'see_also': 'http://www.openssh.com/txt/release-7.0'
},
'90023': {    'pluginName': 'OpenSSH < 7.2p2 X11Forwarding xauth Command Injection',    'cve': 'CVE-2016-3115',    'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 7.2p2 است و دارای آسیب‌پذیری دور زدن امنیتی به دلیل عدم تصفیه مناسب اعتبارنامه‌های X11 است. مهاجم راه دور احراز هویت‌شده می‌تواند با استفاده از اعتبارنامه‌های دستکاری‌شده، دستورات xauth دلخواه را تزریق کند، که منجر به دسترسی خواندن و نوشتن به فایل‌های دلخواه، اتصال به پورت‌های محلی، یا انجام حملات بیشتر روی xauth می‌شود. توجه داشته باشید که بهره‌برداری از این آسیب‌پذیری نیازمند فعال بودن X11Forwarding است.',    'solution': 'ارتقا به OpenSSH نسخه 7.2p2 / 7.3 یا بالاتر.',    'severity': '2',    'see_also': 'http://www.openssh.com/txt/release-7.2p2\nhttp://www.openssh.com/txt/x11fwd.adv'
},
'99359': {    'pluginName': 'OpenSSH < 7.5',    'cve': '',    'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 7.5 است و دارای آسیب‌پذیری افشای اطلاعات است: نقص زمانی نامشخص در اقدامات متقابل اوراکل پدینگ CBC در توابع ssh و sshd، که به مهاجم راه دور بدون احراز هویت امکان افشای اطلاعات حساس را می‌دهد. توجه داشته باشید که کلاینت OpenSSH به‌طور پیش‌فرض رمزهای CBC را غیرفعال می‌کند، اما sshd آن‌ها را به‌عنوان گزینه‌های با اولویت پایین ارائه می‌دهد، که در نسخه‌های آینده به‌طور پیش‌فرض حذف خواهند شد. Nessus این مشکلات را تست نکرده و تنها به شماره نسخه گزارش‌شده توسط برنامه وابسته است.',    'solution': 'ارتقا به OpenSSH نسخه 7.5 یا بالاتر.',    'severity': '2',    'see_also': 'http://www.openssh.com/txt/release-7.5'
},
'103781': {    'pluginName': 'OpenSSH < 7.6',    'cve': 'CVE-2017-15906',    'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 7.6 است و دارای آسیب‌پذیری دور زدن محدودیت ایجاد فایل است. این مشکل در تابع process_open در فایل sftp-server.c به کاربران احراز هویت‌شده اجازه می‌دهد فایل‌های با طول صفر را بدون توجه به پیکربندی ایجاد کنند. توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه گزارش‌شده توسط برنامه وابسته است.',    'solution': 'ارتقا به OpenSSH نسخه 7.6 یا بالاتر.',    'severity': '2',    'see_also': 'http://www.nessus.org/u?09ca048b\nhttp://www.nessus.org/u?96a8ea52\nhttp://www.openssh.com/txt/release-7.6'
},
'159490': {    'pluginName': 'OpenSSH < 7.8',    'cve': 'CVE-2018-15473',    'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 7.8 است و دارای آسیب‌پذیری افشای اطلاعات در فایل‌های auth2-gss.c، auth2-hostbased.c و auth2-pubkey به دلیل عدم تأخیر برای کاربران نامعتبر در حال احراز هویت است. مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از بسته‌های دستکاری‌شده، کاربران را شناسایی کند. توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه گزارش‌شده توسط برنامه وابسته است.',    'solution': 'ارتقا به OpenSSH نسخه 7.8 یا بالاتر.',    'severity': '2',    'see_also': 'https://www.openwall.com/lists/oss-security/2018/08/15/5\nhttps://www.openssh.com/txt/release-7.8'
},
'159491': {    'pluginName': 'OpenSSH < 8.0',    'cve': 'CVE-2018-20685, CVE-2019-6109, CVE-2019-6110, CVE-2019-6111',    'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 8.0 است و دارای چندین آسیب‌پذیری است: 1) آسیب‌پذیری دور زدن مجوز به دلیل اعتبارسنجی نادرست نام دایرکتوری، که به مهاجم راه دور بدون احراز هویت امکان می‌دهد با استفاده از سرور scp دستکاری‌شده، مجوزهای دایرکتوری را در کلاینت تغییر دهد (CVE-2018-20685). 2) چندین آسیب‌پذیری دانلود فایل دلخواه به دلیل اعتبارسنجی نادرست نام شیء و خروجی stderr، که به مهاجم راه دور بدون احراز هویت امکان می‌دهد با سرور scp دستکاری‌شده، فایل‌های مخفی اضافی را در انتقال وارد کند (CVE-2019-6109، CVE-2019-6110). 3) آسیب‌پذیری نوشتن فایل دلخواه به دلیل اعتبارسنجی نادرست نام شیء، که به مهاجم راه دور بدون احراز هویت امکان می‌دهد با سرور scp دستکاری‌شده، فایل‌های دلخواه را در دایرکتوری کلاینت بازنویسی کند (CVE-2019-6111). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه گزارش‌شده توسط برنامه وابسته است.',    'solution': 'ارتقا به OpenSSH نسخه 8.0 یا بالاتر.',    'severity': '2',    'see_also': 'https://sintonen.fi/advisories/scp-client-multiple-vulnerabilities.txt\nhttps://www.openssh.com/txt/release-8.0'
},
'187201': {    'pluginName': 'OpenSSH < 9.6 Multiple Vulnerabilities',    'cve': 'CVE-2023-48795, CVE-2023-51384, CVE-2023-51385',    'description': 'نسخه OpenSSH نصب‌شده روی هاست راه دور قبل از 9.6 است و دارای چندین آسیب‌پذیری است: 1) حمله Terrapin که به مهاجم مرد میانی (MITM) امکان می‌دهد با ارسال پیام‌های اضافی قبل از شروع رمزنگاری و حذف تعداد برابر پیام‌های متوالی پس از شروع رمزنگاری، یکپارچگی پروتکل انتقال SSH اولیه را به‌صورت محدود نقض کند. این حمله، اگرچه از نظر رمزنگاری نوآورانه است، تأثیر امنیتی محدودی دارد، زیرا تنها امکان حذف پیام‌های متوالی را فراهم می‌کند و حذف اکثر پیام‌ها در این مرحله از پروتکل مانع احراز هویت کاربر شده و باعث توقف اتصال می‌شود. جدی‌ترین تأثیر شناسایی‌شده این است که مهاجم می‌تواند پیام SSH2_MSG_EXT_INFO را قبل از شروع احراز هویت حذف کند و برخی ویژگی‌های مبهم‌سازی زمان‌بندی keystroke معرفی‌شده در OpenSSH 9.5 را غیرفعال کند. OpenSSH 9.6 این ضعف پروتکل را با افزونه جدید strict KEX برطرف می‌کند که در صورت پشتیبانی کلاینت و سرور به‌صورت خودکار فعال می‌شود (CVE-2023-48795). 2) در ssh-agent، هنگام افزودن کلیدهای خصوصی مبتنی بر PKCS#11 با مشخص کردن محدودیت‌های مقصد، اگر توکن PKCS#11 چندین کلید بازگرداند، تنها کلید اول محدودیت‌ها را اعمال می‌کرد. این مشکل روی کلیدهای خصوصی معمولی، توکن‌های FIDO و کلیدهای بدون محدودیت تأثیری ندارد (CVE-2023-51384). 3) در ssh، اگر نام کاربری یا هاست‌نیم غیرمعتبر حاوی کاراکترهای shell به ssh ارسال شود و ProxyCommand، LocalCommand یا match exec از توکن‌های گسترش مانند %u یا %h استفاده کند، مهاجمی که بتواند نام‌های کاربری/هاست‌نیم دلخواه ارائه دهد، ممکن است تزریق دستور انجام دهد. این مشکل می‌تواند در مواردی مانند زیرماژول‌های git رخ دهد. OpenSSH 9.6 اکنون اکثر کاراکترهای shell را از نام‌های کاربری و هاست‌نیم ارائه‌شده از طریق خط فرمان ممنوع می‌کند (CVE-2023-51385). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه گزارش‌شده توسط برنامه وابسته است.',    'solution': 'ارتقا به OpenSSH نسخه 9.6 یا بالاتر.',    'severity': '2',    'see_also': 'https://www.openssh.com/txt/release-9.6'
},
'78655': {    'pluginName': 'OpenSSH SSHFP Record Verification Weakness',    'cve': 'CVE-2014-2653',    'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور بین 6.1 تا 6.6 است و دارای آسیب‌پذیری دور زدن تأیید هاست مربوط به SSHFP و گواهی‌نامه‌ها است. این مشکل می‌تواند به سرور SSH مخرب اجازه دهد که کلاینت ارائه‌شده به‌طور نادرست به سرور اعتماد کند.',    'solution': 'ارتقا به OpenSSH نسخه 6.7 یا بالاتر یا اعمال پچ ارائه‌شده توسط فروشنده.',    'severity': '2',    'see_also': 'http://thread.gmane.org/gmane.network.openssh.devel/20679\nhttps://tools.ietf.org/html/rfc4255\nhttps://seclists.org/oss-sec/2014/q1/663'
},
'26928': {    'pluginName': 'SSL Weak Cipher Suites Supported',    'cve': '',    'description': 'هاست راه دور از مجموعه‌های رمز SSL که رمزنگاری ضعیفی ارائه می‌دهند پشتیبانی می‌کند. توجه داشته باشید که بهره‌برداری از این مشکل در صورتی که مهاجم در همان شبکه فیزیکی باشد، به‌طور قابل‌توجهی آسان‌تر است.',    'solution': 'در صورت امکان، برنامه آسیب‌پذیر را پیکربندی مجدد کنید تا از استفاده از مجموعه‌های رمز ضعیف جلوگیری شود.',    'severity': '2',    'see_also': 'http://www.nessus.org/u?6527892d'
},
'91854': {    'pluginName': 'Cisco IOS Zone-Based Firewall Feature Security Bypass (CSCun94946)',    'cve': 'CVE-2014-2146',    'description': 'بر اساس نسخه گزارش‌شده توسط خود دستگاه، نرم‌افزار Cisco IOS در حال اجرا روی دستگاه راه دور دارای آسیب‌پذیری دور زدن امنیتی در قابلیت Zone-Based Firewall به دلیل بررسی ناکافی زون برای ترافیک متعلق به جلسات موجود است. مهاجم راه دور بدون احراز هویت می‌تواند با تزریق ترافیک جعلی که با اتصالات موجود مطابقت دارد، محدودیت‌های دسترسی امنیتی را دور زده و به منابع دسترسی پیدا کند.',    'solution': 'نصب پچ مربوطه طبق توصیه‌های ارائه‌شده در اطلاعیه امنیتی Cisco. به‌عنوان جایگزین، قابلیت Zone-Based Firewall را طبق توصیه‌های فروشنده غیرفعال کنید.',    'severity': '2',    'see_also': 'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCun94946\nhttps://tools.cisco.com/security/center/viewAlert.x?alertId=39129\nhttp://www.nessus.org/u?33d9e76a'
},
'93736': {    'pluginName': 'Cisco IOS IKEv1 Packet Handling Remote Information Disclosure (cisco-sa-20160916-ikev1) (BENIGNCERTAIN)',    'cve': 'CVE-2016-6415',    'description': 'بر اساس نسخه و پیکربندی گزارش‌شده توسط خود دستگاه، نرم‌افزار Cisco IOS در حال اجرا روی دستگاه راه دور دارای آسیب‌پذیری افشای اطلاعات، معروف به BENIGNCERTAIN، در زیرسیستم Internet Key Exchange نسخه 1 (IKEv1) به دلیل مدیریت نادرست درخواست‌های مذاکره امنیتی IKEv1 است. مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از بسته IKEv1 دستکاری‌شده، محتوای حافظه را افشا کند، که منجر به افشای اطلاعات محرمانه مانند اعتبارنامه‌ها و تنظیمات پیکربندی می‌شود. BENIGNCERTAIN یکی از چندین آسیب‌پذیری و اکسپلویت گروه Equation است که در تاریخ 14/08/2016 توسط گروهی به نام Shadow Brokers افشا شد.',    'solution': 'ارتقا به نسخه ثابت‌شده مربوطه طبق Cisco bug ID CSCvb29204.',    'severity': '3',    'see_also': 'http://www.nessus.org/u?b7f2c76c\nhttp://www.nessus.org/u?4c7e0cf3\nhttps://blogs.cisco.com/security/shADOW-brokers'
},
'97991': {    'pluginName': 'Cisco IOS Cluster Management Protocol Telnet Option Handling RCE (cisco-sa-20170317-cmp)',    'cve': 'CVE-2017-3881',    'description': 'بر اساس نسخه و پیکربندی گزارش‌شده توسط خود دستگاه، نرم‌افزار Cisco IOS در حال اجرا روی دستگاه راه دور دارای آسیب‌پذیری اجرای کد از راه دور در زیرسیستم Cluster Management Protocol (CMP) به دلیل مدیریت نادرست گزینه‌های خاص Telnet مرتبط با CMP است. مهاجم راه دور بدون احراز هویت می‌تواند با برقراری جلسه Telnet با گزینه‌های CMP دستکاری‌شده، کد دلخواه اجرا کند.',    'solution': 'ارتقا به نسخه ثابت‌شده مربوطه طبق Cisco bug ID CSCvd48893. به‌عنوان راه‌حل موقت، پروتکل Telnet را برای اتصالات ورودی غیرفعال کنید.',    'severity': '4',    'see_also': 'http://www.nessus.org/u?7cb68237'
},
'99687': {    'pluginName': 'Cisco IOS EnergyWise DoS (cisco-sa-20170419-energywise)',    'cve': 'CVE-2017-3860, CVE-2017-3861, CVE-2017-3862, CVE-2017-3863',    'description': 'بر اساس نسخه گزارش‌شده توسط خود دستگاه، نرم‌افزار Cisco IOS در حال اجرا روی دستگاه راه دور دارای چندین آسیب‌پذیری سرریز بافر به دلیل تجزیه نادرست بسته‌های EnergyWise است. مهاجم راه دور بدون احراز هویت می‌تواند با ارسال بسته‌های IPv4 EnergyWise دستکاری‌شده، باعث ایجاد وضعیت انکار سرویس شود. توجه داشته باشید که بسته‌های IPv6 نمی‌توانند برای بهره‌برداری از این مشکلات استفاده شوند و قابلیت EnergyWise به‌طور پیش‌فرض در دستگاه‌های Cisco IOS فعال نیست.',    'solution': 'ارتقا به نسخه ثابت‌شده مربوطه طبق Cisco Security Advisory cisco-sa-20170419-energywise.',    'severity': '3',    'see_also': 'http://www.nessus.org/u?7d2ebdad\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCur29331\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCut47751\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCut50727\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCuu76493'
},
'131394': {    'pluginName': 'Cisco IOS OSPF LSA Manipulation (cisco-sa-20170727-ospf)',    'cve': 'CVE-2017-6770',    'description': 'بر اساس نسخه گزارش‌شده توسط خود دستگاه، Cisco IOS دارای آسیب‌پذیری در پایگاه داده Link State Advertisement (LSA) پروتکل مسیریابی Open Shortest Path First (OSPF) است. مهاجم راه دور بدون احراز هویت می‌تواند با تزریق بسته‌های LSA نوع 1 دستکاری‌شده، جدول مسیریابی روتر هدف را خالی کرده و به‌روزرسانی LSA نوع 1 دستکاری‌شده را در دامنه OSPF AS منتشر کند، که به مهاجم امکان رهگیری یا مسدود کردن ترافیک را می‌دهد. بهره‌برداری موفق از این آسیب‌پذیری نیازمند تعیین دقیق برخی پارامترهای پایگاه داده LSA در روتر هدف است. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه گزارش‌شده توسط برنامه وابسته است.',    'solution': 'ارتقا به نسخه ثابت‌شده مربوطه طبق Cisco bug ID(s) CSCva74756.',    'severity': '2',    'see_also': 'http://www.nessus.org/u?5c4d1c57\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCva74756'
},
'103693': {    'pluginName': 'Cisco IOS Software Internet Key Exchange Denial of Service Vulnerability',    'cve': 'CVE-2017-12237',    'description': 'بر اساس نسخه گزارش‌شده توسط خود دستگاه، Cisco IOS دارای یک یا چند آسیب‌پذیری است که می‌تواند باعث ایجاد وضعیت انکار سرویس در عملکرد Internet Key Exchange (IKE) شود. برای اطلاعات بیشتر به Cisco BIDs و Cisco Security Advisory مراجعه کنید.',    'solution': 'ارتقا به نسخه ثابت‌شده مربوطه طبق Cisco bug ID(s) CSCvc41277.',    'severity': '3',    'see_also': 'http://www.nessus.org/u?2e9f54a3\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvc41277'
},
'103675': {    'pluginName': 'Cisco IOS Software Plug-and-Play PKI API Certificate Validation Vulnerability',    'cve': 'CVE-2017-12228',    'description': 'بر اساس نسخه گزارش‌شده توسط خود دستگاه، Cisco IOS دارای یک یا چند آسیب‌پذیری در API گواهی‌نامه Plug-and-Play PKI است که می‌تواند اعتبارسنجی گواهی‌نامه را تحت تأثیر قرار دهد. برای اطلاعات بیشتر به Cisco BIDs و Cisco Security Advisory مراجعه کنید.',    'solution': 'ارتقا به نسخه ثابت‌شده مربوطه طبق Cisco bug ID(s) CSCvc33171.',    'severity': '2',    'see_also': 'http://www.nessus.org/u?5d9fc170\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvc33171'
},
'103670': {    'pluginName': 'Cisco IOS Software PROFINET denial of service (cisco-sa-20170927-profinet)',    'cve': 'CVE-2017-12235',    'description': 'بر اساس نسخه و پیکربندی گزارش‌شده توسط خود دستگاه، نرم‌افزار Cisco IOS در حال اجرا روی دستگاه راه دور دارای آسیب‌پذیری انکار سرویس در قابلیت PROFINET Discovery and Configuration Protocol (PN-DCP) است. مهاجم راه دور بدون احراز هویت می‌تواند با ارسال درخواست‌های PN-DCP دستکاری‌شده، باعث توقف پردازش ترافیک توسط سوئیچ شود، که نیازمند راه‌اندازی مجدد دستگاه برای بازیابی عملکرد است.',    'solution': 'ارتقا به نسخه ثابت‌شده مربوطه طبق Cisco bug ID CSCuz47179.',    'severity': '3',    'see_also': 'http://www.nessus.org/u?9b66383b'
},
'109087': {    'pluginName': 'Cisco IOS DHCP Multiple Vulnerabilities',    'cve': 'CVE-2018-0172, CVE-2018-0173, CVE-2018-0174',    'description': 'بر اساس نسخه گزارش‌شده توسط خود دستگاه، نرم‌افزار Cisco IOS در حال اجرا روی دستگاه راه دور دارای چندین آسیب‌پذیری انکار سرویس در پیاده‌سازی کلاینت DHCP هنگام تجزیه بسته‌های DHCP است. مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از بسته‌های DHCP دستکاری‌شده، باعث راه‌اندازی مجدد دستگاه شود.',    'solution': 'ارتقا به نسخه ثابت‌شده مربوطه طبق Cisco bug ID CSCvg62730، CSCvg62754 و CSCuh91645.',    'severity': '3',    'see_also': 'http://www.nessus.org/u?bfe8b7e0\nhttp://www.nessus.org/u?2af6e16d\nhttp://www.nessus.org/u?570bb167\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvg62730\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvg62754\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCuh91645\nhttps://www.tenable.com/security/research/tra-2018-06'
},
'131321': {    'pluginName': 'Cisco IOS Software Internet Key Exchange Version 1 DoS (cisco-sa-20180328-ike-dos)',    'cve': 'CVE-2018-0159',    'description': 'بر اساس نسخه گزارش‌شده توسط خود دستگاه، Cisco IOS دارای آسیب‌پذیری انکار سرویس (DoS) در عملکرد Internet Key Exchange نسخه 1 (IKEv1) به دلیل اعتبارسنجی نادرست بسته‌های خاص IKEv1 است. مهاجم راه دور بدون احراز هویت می‌تواند با ارسال بسته‌های IKEv1 دستکاری‌شده به دستگاه هدف در طول مذاکره IKE، باعث راه‌اندازی مجدد دستگاه و ایجاد وضعیت انکار سرویس شود. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه گزارش‌شده توسط برنامه وابسته است.',    'solution': 'ارتقا به نسخه ثابت‌شده مربوطه طبق Cisco bug ID(s) CSCuj73916.',    'severity': '3',    'see_also': 'http://www.nessus.org/u?690fd60e\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCuj73916'
},
'108880': {    'pluginName': 'Cisco IOS Software Link Layer Discovery Protocol Buffer Overflow Vulnerabilities (cisco-sa-20180328-lldp)',    'cve': 'CVE-2018-0167, CVE-2018-0175',    'description': 'بر اساس نسخه گزارش‌شده توسط خود دستگاه، Cisco IOS دارای یک یا چند آسیب‌پذیری سرریز بافر در پروتکل Link Layer Discovery Protocol (LLDP) است. برای اطلاعات بیشتر به Cisco BIDs و Cisco Security Advisory مراجعه کنید.',    'solution': 'ارتقا به نسخه ثابت‌شده مربوطه طبق Cisco bug ID(s) CSCvd73487 و CSCvd73664.',    'severity': '3',    'see_also': 'http://www.nessus.org/u?9b0c7a7a\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvd73487\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvd73664'
},    '131322': {        'pluginName': 'Cisco IOS Software Smart Install DoS (cisco-sa-20180328-smi)',        'cve': 'CVE-2018-0156',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری انکار سرویس (DoS) در قابلیت Smart Install قرار دارد که به دلیل اعتبارسنجی نادرست داده‌های بسته است. یک مهاجم راه دور بدون احراز هویت می‌تواند با ارسال بسته‌ای دستکاری‌شده به دستگاه آسیب‌پذیر روی پورت TCP 4786، باعث ری‌استارت دستگاه شود. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvd40673 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?c08d6c6a\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvd40673'    },    '108722': {        'pluginName': 'Cisco IOS Software Smart Install Remote Code Execution Vulnerability',        'cve': 'CVE-2018-0171',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر یک یا چند آسیب‌پذیری قرار دارد. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvg76186 ارجاع شده است، ارتقا دهید.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?09597efb\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvg76186'    },    '117944': {        'pluginName': 'Cisco IOS Software Cluster Management Protocol DoS Vulnerability (cisco-sa-20180926-cmp)',        'cve': 'CVE-2018-0475',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر یک یا چند آسیب‌پذیری قرار دارد. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvg48576 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?1a1a387f\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvg48576'    },    '123792': {        'pluginName': 'Cisco IOS Software Hot Standby Router Protocol Information Leak Vulnerability',        'cve': 'CVE-2019-1761',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS Software تحت تأثیر آسیب‌پذیری در زیرساخت Hot Standby Router Protocol (HSRP) قرار دارد که به یک مهاجم بدون احراز هویت و مجاور اجازه می‌دهد اطلاعات حساس را از دستگاه آسیب‌پذیر دریافت کند. این آسیب‌پذیری به دلیل مقداردهی ناکافی حافظه است. مهاجم می‌تواند با دریافت ترافیک HSRPv2 از یک عضو HSRP مجاور، اطلاعات حساس را به دست آورد. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvj98575 ارجاع شده است، ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?46d52b7a\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvj98575'    },    '130092': {        'pluginName': 'Cisco IOS Software IP Service Level Agreement Denial of Service Vulnerability',        'cve': 'CVE-2019-1737',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS Software تحت تأثیر آسیب‌پذیری در پردازش بسته‌های IP Service Level Agreement (SLA) قرار دارد که به یک مهاجم راه دور بدون احراز هویت اجازه می‌دهد باعث اختلال در رابط و در نهایت ایجاد شرایط انکار سرویس (DoS) در دستگاه آسیب‌پذیر شود. این آسیب‌پذیری به دلیل مدیریت نادرست منابع سوکت در کد برنامه IP SLA responder است. مهاجم می‌تواند با ارسال بسته‌های IP SLA دستکاری‌شده به دستگاه، این آسیب‌پذیری را بهره‌برداری کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvf37838 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?74b82563\nhttp://tools.cisco.com/security/center/viewErp.x?alertId=ERP-71135\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvf37838'    },    '127049': {        'pluginName': 'Cisco IOS Software Network Plug-and-Play Agent Certificate Validation Vulnerability',        'cve': 'CVE-2019-1748',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS Software تحت تأثیر آسیب‌پذیری در عامل Cisco Network Plug-and-Play (PnP) قرار دارد که به یک مهاجم راه دور بدون احراز هویت اجازه می‌دهد به داده‌های حساس دسترسی غیرمجاز پیدا کند. این آسیب‌پذیری به دلیل اعتبارسنجی ناکافی گواهی‌نامه‌ها است. مهاجم می‌تواند با ارائه گواهی‌نامه‌ای دستکاری‌شده به دستگاه آسیب‌پذیر، حملات مرد میانی را انجام دهد تا اطلاعات محرمانه را رمزگشایی یا تغییر دهد. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug IDs CSCvf36269 و CSCvg01089 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?9f246a7b\nhttp://tools.cisco.com/security/center/viewErp.x?alertId=ERP-71135\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvf36269\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvg01089'    },    '133000': {        'pluginName': 'Cisco IOS Web UI Cross-Site Request Forgery (cisco-sa-20200108-ios-csrf)',        'cve': 'CVE-2019-16009',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری Cross-Site Request Forgery (CSRF) در رابط کاربری وب به دلیل حفاظت ناکافی در برابر CSRF است. یک مهاجم راه دور بدون احراز هویت می‌تواند با فریب کاربر رابط برای دنبال کردن یک لینک مخرب، اقدامات دلخواه را با سطح دسترسی کاربر هدف انجام دهد. اگر کاربر دارای امتیازات مدیریتی باشد، مهاجم می‌تواند پیکربندی را تغییر دهد، دستورات را اجرا کند یا دستگاه را ری‌استارت کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvq66030 ارجاع شده است، ارتقا دهید یا راه‌حل موقت ذکرشده در مشاوره را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?e39a8725\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvq66030'    },    '148221': {        'pluginName': 'Cisco IOS Software Common Industrial Protocol Privilege Escalation (cisco-sa-XE-SAP-OPLbze68)',        'cve': 'CVE-2021-1392',        'description': 'یک آسیب‌پذیری در مجوزهای دستور CLI در Cisco IOS Software به یک مهاجم محلی احراز هویت‌شده اجازه می‌دهد رمز عبور Common Industrial Protocol (CIP) را بازیابی کند و سپس دستگاه را به‌عنوان کاربر مدیریتی از راه دور پیکربندی کند. این آسیب‌پذیری به دلیل تخصیص نادرست مجوزها به دستور show cip security CLI است. مهاجم می‌تواند با اجرای این دستور، رمز عبور CIP را بازیابی کرده و دستگاه را پیکربندی کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvu58224 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?c5e5f5d9\nhttp://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74408\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvu58224'    },    '192250': {        'pluginName': 'Cisco IOS Software Command Authorization Bypass (cisco-sa-aaascp-Tyj4fEJm)',        'cve': 'CVE-2023-20186',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری در قابلیت Authentication, Authorization, and Accounting (AAA) است که به یک مهاجم راه دور احراز هویت‌شده با امتیازات سطح 15 اجازه می‌دهد با استفاده از Secure Copy Protocol (SCP) دستورات را دور زده و فایل‌ها را به یا از سیستم فایل دستگاه منتقل کند. این آسیب‌پذیری به دلیل پردازش نادرست دستورات SCP در بررسی‌های مجوز AAA است. مهاجم می‌تواند با استفاده از SCP از یک ماشین خارجی به دستگاه متصل شده و پیکربندی را تغییر دهد یا فایل‌ها را منتقل کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCwe55871 ارجاع شده است، ارتقا دهید.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?6736c09f\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwe55871'    },    '183215': {        'pluginName': 'Cisco IOS Software Group Encrypted Transport VPN Out of Bounds Write (cisco-sa-getvpn-rce-g8qR68sx)',        'cve': 'CVE-2023-20109',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری در قابلیت Group Encrypted Transport VPN (GET VPN) است که به یک مهاجم راه دور احراز هویت‌شده با کنترل مدیریتی روی یک عضو گروه یا سرور کلید اجازه می‌دهد کد دلخواه را اجرا کند یا دستگاه را خراب کند. این آسیب‌پذیری به دلیل اعتبارسنجی ناکافی ویژگی‌ها در پروتکل‌های Group Domain of Interpretation (GDOI) و G-IKEv2 است. مهاجم می‌تواند با به خطر انداختن سرور کلید یا تغییر پیکربندی عضو گروه، این آسیب‌پذیری را بهره‌برداری کند. برای اطلاعات بیشتر، به بخش جزئیات مشاوره Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug IDs CSCwe14195، CSCwe24118، CSCwf49531 ارجاع شده است، ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?cf42c207\nhttp://www.nessus.org/u?f3520ae2\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwe14195\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwe24118\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwf49531'    },    '198146': {        'pluginName': 'Cisco IOS Software Internet Key Exchange Version 1 Fragmentation DoS (cisco-sa-ikev1-NO2ccFWz)',        'cve': 'CVE-2024-20307, CVE-2024-20308',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر چندین آسیب‌پذیری در کد تکه‌تکه‌سازی IKEv1 است که به یک مهاجم راه دور بدون احراز هویت اجازه می‌دهد با ارسال بسته‌های UDP دستکاری‌شده، باعث سرریز یا کمبود heap شده و دستگاه را ری‌استارت کند، که منجر به شرایط انکار سرویس (DoS) می‌شود. این آسیب‌پذیری به دلیل بازسازی نادرست بسته‌های تکه‌تکه‌شده IKEv1 است و می‌تواند از طریق ترافیک IPv4 و IPv6 فعال شود. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug IDs CSCwf11183، CSCwh66334 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?edd2acb0\nhttp://www.nessus.org/u?a1da659d\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwf11183\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwh66334'    },    '137835': {        'pluginName': 'Cisco IOS Internet Key Exchange Version 2 DoS (cisco-sa-ikev2-9p23Jj2a)',        'cve': 'CVE-2020-3230',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری انکار سرویس (DoS) در پیاده‌سازی Internet Key Exchange (IKE) نسخه 2 به دلیل مدیریت نادرست بسته‌های IKEv2 SA-Init است. یک مهاجم راه دور بدون احراز هویت می‌تواند با ارسال بسته‌های IKEv2 SA-Init دستکاری‌شده به هاست آسیب‌پذیر، باعث شرایط انکار سرویس شود. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvp44397 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?00835fb7\nhttp://tools.cisco.com/security/center/viewErp.x?alertId=ERP-73388\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvp44397'    },    '141116': {        'pluginName': 'Cisco IOS Software Information Disclosure (cisco-sa-info-disclosure-V4BmJBNF)',        'cve': 'CVE-2020-3477',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری افشای اطلاعات است که به یک مهاجم محلی احراز هویت‌شده اجازه می‌دهد به فایل‌های موجود در سیستم فایل flash: به دلیل محدودیت‌های ناکافی در اجرای یک دستور خاص دسترسی پیدا کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvu10399 ارجاع شده است، ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?b353e4e6\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvu10399'    },    '142473': {        'pluginName': 'Cisco IOS Software PROFINET DoS (cisco-sa-profinet-J9QMCHPB)',        'cve': 'CVE-2020-3409',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری انکار سرویس است که به یک مهاجم مجاور بدون احراز هویت اجازه می‌دهد دستگاه را خراب کرده و ری‌استارت کند، که منجر به شرایط انکار سرویس (DoS) می‌شود. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug IDs CSCvr83393، CSCvs48147 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?cff4d72b\nhttp://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74268\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvr83393\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvs48147'    },    '165676': {        'pluginName': 'Cisco IOS Software SSH DoS (cisco-sa-ssh-excpt-dos-FzOBQTnk)',        'cve': 'CVE-2022-20920',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS Software و Cisco IOS XE Software تحت تأثیر آسیب‌پذیری انکار سرویس است که به یک مهاجم راه دور احراز هویت‌شده اجازه می‌دهد با اتصال مداوم به دستگاه و ارسال درخواست‌های SSH خاص، دستگاه را ری‌استارت کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvx63027 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?8ebb8198\nhttps://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74745\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvx63027'    },    '137654': {        'pluginName': 'Cisco IOS, IOS XE, and NX-OS Software Security Group Tag Exchange Protocol Denial of Service Vulnerability (cisco-sa-sxp-68TEVzR)',        'cve': 'CVE-2020-3228',        'description': 'یک آسیب‌پذیری انکار سرویس (DoS) در پروتکل Security Group Tag Exchange Protocol (SXP) در Cisco IOS Software، Cisco IOS XE Software و Cisco NX-OS Software به دلیل مدیریت نادرست بسته‌های SXP دستکاری‌شده وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با ارسال بسته‌های SXP خاص به دستگاه، باعث ری‌استارت دستگاه و ایجاد شرایط انکار سرویس شود.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug IDs CSCvd71220، CSCvp96954، CSCvt30182 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?cc568213\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvd71220\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvp96954\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvt30182'    },    '137630': {        'pluginName': 'Cisco IOS and IOS XE Software Tcl Arbitrary Code Execution (cisco-sa-tcl-ace-C9KuVKmm)',        'cve': 'CVE-2020-3204',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری اجرای کد دلخواه است که به یک مهاجم محلی احراز هویت‌شده با امتیازات EXEC ممتاز اجازه می‌دهد کد دلخواه را با امتیازات root در سیستم‌عامل زیرین اجرا کند. این آسیب‌پذیری به دلیل اعتبارسنجی ناکافی ورودی داده‌های ارسالی به مفسر Tcl است. بهره‌برداری موفق می‌تواند باعث خرابی حافظه یا اجرای کد با امتیازات root شود. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvq05584 ارجاع شده است، ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?7843b571\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvq05584'    },    '154234': {        'pluginName': 'Cisco IOS Software TrustSec CLI Parser DoS (cisco-sa-trustsec-dos-7fuXDR2)',        'cve': 'CVE-2021-34699',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری در تجزیه‌کننده TrustSec CLI است که به یک مهاجم راه دور احراز هویت‌شده اجازه می‌دهد با درخواست اجرای دستور CLI خاص از طریق رابط وب، دستگاه را ری‌استارت کند و شرایط انکار سرویس (DoS) ایجاد کند. این آسیب‌پذیری به دلیل تعامل نادرست بین رابط وب و تجزیه‌کننده CLI است. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCvx66699 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?c00ec9af\nhttp://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74581\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvx66699'    },    '10882': {        'pluginName': 'SSH Protocol Version 1 Session Key Retrieval',        'cve': 'CVE-2001-0361, CVE-2001-0572, CVE-2001-1473',        'description': 'سرور SSH راه دور از اتصالات مبتنی بر نسخه‌های 1.33 و/یا 1.5 پروتکل SSH پشتیبانی می‌کند. این پروتکل‌ها از نظر رمزنگاری کاملاً امن نیستند و نباید استفاده شوند.',        'solution': 'سازگاری با نسخه 1 پروتکل SSH را غیرفعال کنید.',        'severity': '3',        'see_also': ''    },    '10969': {        'pluginName': 'SNMP Request Cisco Router Information Disclosure',        'cve': '',        'description': 'با ارسال درخواست‌های SNMP با OID 1.3.6.1.4.1.9.1 می‌توان مدل سیستم Cisco راه دور را شناسایی کرد. مهاجم می‌تواند از این اطلاعات برای کسب دانش بیشتر درباره هاست راه دور استفاده کند.',        'solution': 'اگر از سرویس SNMP استفاده نمی‌کنید، آن را روی هاست راه دور غیرفعال کنید یا بسته‌های UDP ورودی به این پورت را فیلتر کنید.',        'severity': '1',        'see_also': 'ftp://ftp.cisco.com/pub/mibs/v1/CISCO-PRODUCTS-MIB-V1SMI.my\nftp://ftp.cisco.com/pub/mibs/v2/CISCO-PRODUCTS-MIB.my'    },    '90355': {        'pluginName': 'Cisco IOS IKEv2 Fragmentation DoS (cisco-sa-20160323-ios-ikev2)',        'cve': 'CVE-2016-1344',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS Software تحت تأثیر آسیب‌پذیری انکار سرویس در زیرساخت Internet Key Exchange نسخه 2 (IKEv2) به دلیل مدیریت نادرست بسته‌های تکه‌تکه‌شده IKEv2 است. یک مهاجم راه دور بدون احراز هویت می‌تواند با ارسال بسته‌های UDP دستکاری‌شده، دستگاه را ری‌استارت کند. این مشکل فقط دستگاه‌هایی را تحت تأثیر قرار می‌دهد که تکه‌تکه‌سازی IKEv2 فعال باشد و برای هر نوع VPN مبتنی بر IKEv2 پیکربندی شده باشند.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCux38417 ارجاع شده است، ارتقا دهید یا راه‌حل موقت ذکرشده در مشاوره فروشنده را اعمال کنید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?9feec3b3\nhttps://www.tenable.com/security/research/tra-2016-06'    },    '131164': {        'pluginName': 'Cisco IOS AAA Login DoS (cisco-sa-20160928-aaados)',        'cve': 'CVE-2016-6393',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری انکار سرویس (DoS) در سرویس Authentication, Authorization, and Accounting (AAA) برای اتصال SSH راه دور است. یک مهاجم راه دور بدون احراز هویت می‌تواند با تلاش برای احراز هویت به دستگاه هدف، باعث توقف پاسخگویی دستگاه شود. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCuy87667 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?1c26f7fa\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCuy87667'    },    '108956': {        'pluginName': 'Cisco IOS Software DNS Forwarder Denial of Service Vulnerability (cisco-sa-20160928-dns)',        'cve': 'CVE-2016-6380',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر یک یا چند آسیب‌پذیری است. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCup90532 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?37daabf8\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCup90532'    },    '94762': {        'pluginName': 'Cisco IOS IKEv1 Fragmentation DoS (cisco-sa-20160928-ios-ikev1)',        'cve': 'CVE-2016-6381',        'description': 'بر اساس نسخه خودگزارش‌شده و پیکربندی، Cisco IOS Software تحت تأثیر آسیب‌پذیری انکار سرویس در زیرساخت Internet Key Exchange نسخه 1 (IKEv1) به دلیل مدیریت نادرست بسته‌های تکه‌تکه‌شده IKEv1 است. یک مهاجم راه دور بدون احراز هویت می‌تواند با ارسال بسته‌های IKEv1 دستکاری‌شده، دستگاه را ری‌استارت کند.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCuy47382 ارجاع شده است، ارتقا دهید. به‌عنوان راه‌حل موقت، تکه‌تکه‌سازی IKEv2 را می‌توان با استفاده از دستور "no crypto isakmp fragmentation" غیرفعال کرد. اما اگر تکه‌تکه‌سازی IKEv1 مورد نیاز باشد، هیچ راه‌حل موقتی برای این آسیب‌پذیری وجود ندارد.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?30c88959'    },    '130766': {        'pluginName': 'Cisco IOS Smart Install Memory Leak (cisco-sa-20160928-smi)',        'cve': 'CVE-2016-6385',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری انکار سرویس (DoS) در قابلیت Smart Install به دلیل مدیریت نادرست پارامترهای لیست تصویر است. یک مهاجم راه دور بدون احراز هویت می‌تواند با ارسال بسته‌های Smart Install دستکاری‌شده به پورت TCP 4786، باعث نشت حافظه در سوئیچ Cisco شده و در نهایت دستگاه را ری‌استارت کند، که منجر به شرایط انکار سرویس می‌شود. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCuy82367 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?b04d6eae\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCuy82367'    },    '99026': {        'pluginName': 'Cisco IOS DHCP Client DoS (cisco-sa-20170322-dhcpc)',        'cve': 'CVE-2017-3864',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS Software تحت تأثیر آسیب‌پذیری انکار سرویس در پیاده‌سازی کلاینت DHCP هنگام تجزیه بسته‌های DHCP است. یک مهاجم راه دور بدون احراز هویت می‌تواند با ارسال بسته‌های DHCP دستکاری‌شده، دستگاه را ری‌استارت کند.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug ID CSCuu43892 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?0d54a2ce\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCuu43892'    },    '103565': {        'pluginName': 'Cisco IOS Software DHCP Remote Code Execution Vulnerability',        'cve': 'CVE-2017-12240',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر یک یا چند آسیب‌پذیری است. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در Cisco bug IDs CSCsm45390 و CSCuw77959 ارجاع شده است، ارتقا دهید.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?5aee7830\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCsm45390\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCuw77959'    },    '72582': {        'pluginName': 'Unsupported Cisco Operating System',        'cve': '',        'description': 'بر اساس نسخه گزارش‌شده، سیستم‌عامل Cisco منسوخ شده و دیگر پشتیبانی نمی‌شود. عدم پشتیبانی به این معناست که هیچ وصله امنیتی جدیدی برای محصول توسط فروشنده منتشر نخواهد شد. در نتیجه، احتمالاً حاوی آسیب‌پذیری‌های امنیتی است.',        'solution': 'به سیستم‌عامل Cisco که در حال حاضر پشتیبانی می‌شود، ارتقا دهید.',        'severity': '4',        'see_also': ''    },    '82571': {        'pluginName': 'Cisco IOS Software TCP CIP DoS',        'cve': 'CVE-2015-0647, CVE-2015-0648, CVE-2015-0649',        'description': 'بر اساس نسخه خودگزارش‌شده، Cisco IOS Software تحت تأثیر چندین نقص در پیاده‌سازی Common Industrial Protocol (CIP) است که به یک مهاجم راه دور بدون احراز هویت اجازه می‌دهد شرایط انکار سرویس (DoS) ایجاد کند، به شرح زیر: - انکار سرویس (ری‌استارت دستگاه) از طریق بسته‌های UDP CIP نادرست (CVE-2015-0647). - انکار سرویس (مصرف حافظه) از طریق بسته‌های TCP CIP دستکاری‌شده (CVE-2015-0648). - انکار سرویس (ری‌استارت دستگاه) از طریق بسته‌های TCP CIP نادرست (CVE-2015-0640). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره فروشنده را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?8dadcf82\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCum98371\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCun49658\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCun63514'    },    '175373': {        'pluginName': 'Microsoft Message Queuing RCE (CVE-2023-21554, QueueJumper)',        'cve': 'CVE-2023-21554',        'description': 'Microsoft Message Queuing در هاست راه دور تحت تأثیر آسیب‌پذیری اجرای کد از راه دور است. یک مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از یک پیام دستکاری‌شده، کد دلخواه را روی هاست راه دور اجرا کند.',        'solution': 'به‌روزرسانی‌ها را مطابق با مشاوره فروشنده اعمال کنید.',        'severity': '4',        'see_also': 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21554\nhttp://www.nessus.org/u?383fb650'    },    '174226': {        'pluginName': 'QNAP QTS Buffer Overflow Vulnerability in Samba (QSA-23-03)',        'cve': 'CVE-2022-42898',        'description': 'نسخه QNAP QTS نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری سرریز بافر است که در مشاوره QSA-23-03 ارجاع شده است. تجزیه PAC در MIT Kerberos 5 (krb5) قبل از نسخه‌های 1.19.4 و 1.20.x قبل از 1.20.1 دارای سرریزهای عددی است که ممکن است در پلتفرم‌های 32 بیتی منجر به اجرای کد از راه دور (در KDC، kadmind یا سرور برنامه GSS یا Kerberos) شود و در سایر پلتفرم‌ها باعث انکار سرویس گردد. این مشکل در krb5_pac_parse در lib/krb5/krb/pac.c رخ می‌دهد. Heimdal قبل از 7.7.1 نیز نقص مشابهی دارد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-03 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-03'    },    '174225': {        'pluginName': 'QNAP QTS / QuTS hero Buffer Overflow Vulnerabilities in Samba (QSA-23-02)',        'cve': 'CVE-2022-3437, CVE-2022-3592',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر چندین آسیب‌پذیری است که در مشاوره QSA-23-02 ارجاع شده‌اند: - آسیب‌پذیری سرریز بافر مبتنی بر heap در روال‌های unwrap_des() و unwrap_des3() در GSSAPI Heimdal که امکان سرریز بافر محدود در حافظه تخصیص‌شده توسط malloc() را می‌دهد و می‌تواند منجر به انکار سرویس (DoS) شود (CVE-2022-3437). - آسیب‌پذیری دنبال کردن لینک نمادین در Samba که به کاربر اجازه می‌دهد لینک نمادینی ایجاد کند که باعث می‌شود "smbd" از مسیر اشتراک پیکربندی‌شده خارج شود و به فایل‌های محدود شده در سیستم فایل سرور دیگر دسترسی پیدا کند (CVE-2022-3592). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-02 را اعمال کنید.',        'severity': '2',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-02'    },    '174224': {        'pluginName': 'QNAP QTS / QuTS hero Vulnerabilities in QTS, QuTS hero, QuTScloud, and QVP (QSA-23-06)',        'cve': 'CVE-2022-27597, CVE-2022-27598',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر چندین آسیب‌پذیری است که در مشاوره QSA-23-06 ارجاع شده‌اند. این آسیب‌پذیری‌ها به کاربران راه دور احراز هویت‌شده اجازه می‌دهند مقادیر محرمانه را به دست آورند. این آسیب‌پذیری‌ها سیستم‌عامل‌های QNAP شامل QTS، QuTS hero، QuTScloud و QVP (دستگاه‌های QVR Pro) را تحت تأثیر قرار می‌دهند. توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-06 را اعمال کنید.',        'severity': '1',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-06'    },    '180014': {        'pluginName': 'QNAP QTS / QuTS hero DoS (QSA-23-09)',        'cve': 'CVE-2022-27600',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری انکار سرویس است. یک مهاجم راه دور می‌تواند این مشکل را بهره‌برداری کند تا باعث مصرف غیرقابل کنترل منابع شده و شرایط انکار سرویس (DoS) ایجاد کند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-09 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-09'    },    '174233': {        'pluginName': 'QNAP QTS / QuTS hero RCE (QSA-23-10)',        'cve': 'CVE-2023-23355',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری اجرای کد از راه دور است. در صورت بهره‌برداری، این آسیب‌پذیری به کاربران راه دور احراز هویت‌شده اجازه می‌دهد دستورات دلخواه را از طریق دستگاه‌های QNAP آسیب‌پذیر اجرا کنند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-10 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-10'    },    '173793': {        'pluginName': 'QNAP QTS / QuTS hero Vulnerability in sudo (QSA-23-11)',        'cve': 'CVE-2023-22809',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری در sudo است که در مشاوره QSA-23-11 ارجاع شده است. در نسخه‌های Sudo قبل از 1.9.12p2، قابلیت sudoedit (یا -e) به دلیل مدیریت نادرست آرگومان‌های اضافی در متغیرهای محیطی کاربر (SUDO_EDITOR، VISUAL و EDITOR)، به مهاجم محلی اجازه می‌دهد ورودی‌های دلخواه را به لیست فایل‌های پردازش اضافه کند، که می‌تواند منجر به افزایش امتیازات شود. این مشکل در نسخه‌های 1.8.0 تا 1.9.12.p1 وجود دارد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-11 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-11'    },    '174232': {        'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities in OpenSSL (QSA-23-15)',        'cve': 'CVE-2022-4304, CVE-2022-4450, CVE-2023-0215, CVE-2023-0286',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر چندین آسیب‌پذیری در OpenSSL است که در مشاوره QSA-23-15 ارجاع شده‌اند: - یک کانال جانبی مبتنی بر زمان‌بندی در پیاده‌سازی رمزگشایی RSA در OpenSSL وجود دارد که می‌تواند برای بازیابی متن ساده در حملات سبک Bleichenbacher استفاده شود (CVE-2022-4304). - تابع PEM_read_bio_ex() در صورت پردازش فایل PEM با داده صفر بایت، باعث آزادسازی دوگانه بافر می‌شود که می‌تواند منجر به خرابی و انکار سرویس شود (CVE-2022-4450). - تابع BIO_new_NDEF در صورت استفاده نادرست، باعث استفاده پس از آزادسازی می‌شود که می‌تواند منجر به خرابی شود (CVE-2023-0215). - یک آسیب‌پذیری سردرگمی نوع در پردازش آدرس X.400 در GeneralName X.509 ممکن است به مهاجم اجازه دهد محتویات حافظه را بخواند یا انکار سرویس ایجاد کند (CVE-2023-0286). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-15 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-15'    },    '184809': {        'pluginName': 'QNAP QTS / QuTS hero Command Injection (QSA-23-31)',        'cve': 'CVE-2023-23368',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری تزریق دستور سیستم‌عامل است که در مشاوره QSA-23-31 ارجاع شده است. این آسیب‌پذیری به کاربران اجازه می‌دهد از طریق شبکه دستورات را اجرا کنند. این مشکل در نسخه‌های QTS 5.0.1.2376 build 20230421 و بالاتر، QTS 4.5.4.2374 build 20230416 و بالاتر، QuTS hero h5.0.1.2376 build 20230421 و بالاتر، QuTS hero h4.5.4.2374 build 20230417 و بالاتر، و QuTScloud c5.0.1.2374 و بالاتر برطرف شده است. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-31 را اعمال کنید.',        'severity': '4',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-31'    },        '183038': {        'pluginName': 'QNAP QTS / QuTS hero Vulnerability in QTS, QuTS hero, and QuTScloud (QSA-23-37)',        'cve': 'CVE-2023-32971, CVE-2023-32972',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر چندین آسیب‌پذیری است که در مشاوره QSA-23-37 ارجاع شده‌اند. یک آسیب‌پذیری کپی بافر بدون بررسی اندازه ورودی گزارش شده است که چندین نسخه سیستم‌عامل QNAP را تحت تأثیر قرار می‌دهد. در صورت بهره‌برداری، این آسیب‌پذیری به مدیران احراز هویت‌شده اجازه می‌دهد از طریق شبکه کد اجرا کنند. توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-37 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-37'    },    '183300': {        'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities (QSA-23-41)',        'cve': 'CVE-2023-32970, CVE-2023-32973',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر چندین آسیب‌پذیری است که در مشاوره QSA-23-41 ارجاع شده‌اند: - یک آسیب‌پذیری ارجاع به اشاره‌گر NULL گزارش شده است که چندین نسخه سیستم‌عامل QNAP را تحت تأثیر قرار می‌دهد و به مدیران احراز هویت‌شده اجازه می‌دهد از طریق شبکه حمله انکار سرویس (DoS) انجام دهند. QES تحت تأثیر نیست (CVE-2023-32970). - یک آسیب‌پذیری کپی بافر بدون بررسی اندازه ورودی گزارش شده است که به مدیران احراز هویت‌شده اجازه می‌دهد از طریق شبکه کد اجرا کنند (CVE-2023-32973). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-41 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-41'    },    '190555': {        'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities in QTS, QuTS hero (QSA-23-57)',        'cve': 'CVE-2023-47218, CVE-2023-50358',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر چندین آسیب‌پذیری است که در مشاوره QSA-23-57 ارجاع شده‌اند. یک آسیب‌پذیری تزریق دستور سیستم‌عامل گزارش شده است که چندین نسخه سیستم‌عامل QNAP را تحت تأثیر قرار می‌دهد. در صورت بهره‌برداری، این آسیب‌پذیری به کاربران اجازه می‌دهد از طریق شبکه دستورات را اجرا کنند (CVE-2023-47218، CVE-2023-50358). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-57 را اعمال کنید.',        'severity': '2',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-57'    },    '180254': {        'pluginName': 'QNAP QTS / QuTS hero Vulnerability in QTS and QuTS hero (QSA-23-60)',        'cve': 'CVE-2023-34971',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری است که در مشاوره QSA-23-60 ارجاع شده است. یک آسیب‌پذیری در قدرت رمزنگاری ناکافی گزارش شده است که سیستم‌عامل‌های QNAP را تحت تأثیر قرار می‌دهد. در صورت بهره‌برداری، این آسیب‌پذیری ممکن است به کلاینت‌های شبکه محلی اجازه دهد داده‌ها را با استفاده از حملات brute force از طریق بردارهای نامشخص رمزگشایی کنند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-60 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-60'    },    '159568': {        'pluginName': 'QNAP QTS / QuTS hero Insufficient HTTP Security Headers (QSA-21-03)',        'cve': 'CVE-2018-19957',        'description': 'نسخه QNAP QTS یا QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری مربوط به هدرهای امنیتی HTTP ناکافی است. این آسیب‌پذیری به مهاجمان راه دور اجازه می‌دهد حملات امنیتی و حریم خصوصی را انجام دهند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در مشاوره QSA-21-03 ارجاع شده است، ارتقا دهید.',        'severity': '2',        'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-03'    },    '159576': {        'pluginName': 'QNAP QTS / QuTS hero Out-of-Bounds Read (QSA-21-27)',        'cve': 'CVE-2021-20254',        'description': 'نسخه QNAP QTS یا QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری خواندن خارج از محدوده در SMB است. یک مهاجم راه دور احراز هویت‌شده می‌تواند از این آسیب‌پذیری برای به دست آوردن اطلاعات حساس بهره‌برداری کند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل موقت را اعمال کنید و به نسخه اصلاح‌شده مربوطه که در مشاوره QSA-21-27 ارجاع شده است، ارتقا دهید.',        'severity': '2',        'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-27'    },    '159569': {        'pluginName': 'QNAP QTS / QuTS hero Out-of-Bounds Read (QSA-21-40)',        'cve': 'CVE-2021-3712',        'description': 'نسخه QNAP QTS یا QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری خواندن خارج از محدوده در OpenSSL است که به مهاجمان راه دور بدون احراز هویت اجازه می‌دهد داده‌های حافظه را افشا کنند یا شرایط انکار سرویس (DoS) ایجاد کنند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در مشاوره QSA-21-40 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-40'    },    '159536': {        'pluginName': 'QNAP QTS / QuTS hero Information Disclosure (QSA-21-53)',        'cve': 'CVE-2021-34347',        'description': 'نسخه QNAP QTS یا QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری افشای اطلاعات است. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل موقت را اعمال کنید و به نسخه اصلاح‌شده مربوطه که در مشاوره QSA-21-53 ارجاع شده است، ارتقا دهید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-53'    },    '159512': {        'pluginName': 'QNAP QTS / QuTS Hero Arbitrary Code Execution (QSA-21-57)',        'cve': '',        'description': 'نسخه QNAP QTS / QuTS Hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری اجرای کد دلخواه است. یک مهاجم راه دور بدون احراز هویت می‌تواند از این آسیب‌پذیری برای دور زدن احراز هویت و اجرای دستورات دلخواه بهره‌برداری کند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در مشاوره QSA-21-57 ارجاع شده است، ارتقا دهید.',        'severity': '4',        'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-57'    },    '159513': {        'pluginName': 'QNAP QTS / QuTS Hero DEADBOLT Ransomware (QSA-22-02)',        'cve': '',        'description': 'نسخه QNAP QTS / QuTS Hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری اجرای کد دلخواه است که توسط باج‌افزار DEADBOLT به طور فعال مورد بهره‌برداری قرار می‌گیرد. این باج‌افزار فایل‌ها را رمزنگاری می‌کند، آن‌ها را با پسوند .deadbolt تغییر نام می‌دهد و صفحه ورود را با یادداشت باج‌گیری تسخیر می‌کند. تحقیقات QNAP نشان داد که باج‌افزار از آسیب‌پذیری ذکرشده در QSA-21-57 بهره‌برداری می‌کند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه اصلاح‌شده مربوطه که در مشاوره QSA-22-02 ارجاع شده است، ارتقا دهید.',        'severity': '4',        'see_also': 'https://www.qnap.com/en/security-advisory/qsa-22-02\nhttps://www.qnap.com/en/security-advisory/qsa-21-57'    },    '125313': {        'pluginName': 'Microsoft RDP RCE (CVE-2019-0708) (BlueKeep) (uncredentialed check)',        'cve': 'CVE-2019-0708',        'description': 'هاست راه دور تحت تأثیر آسیب‌پذیری اجرای کد از راه دور در پروتکل Remote Desktop Protocol (RDP) است. یک مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از مجموعه‌ای از درخواست‌های دستکاری‌شده، کد دلخواه را اجرا کند.',        'solution': 'مایکروسافت مجموعه‌ای از وصله‌ها را برای ویندوز XP، 2003، 2008، 7 و 2008 R2 منتشر کرده است.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?577af692\nhttp://www.nessus.org/u?8e4e0b74'    },    '97994': {        'pluginName': 'Microsoft IIS 6.0 Unsupported Version Detection',        'cve': '',        'description': 'بر اساس شماره نسخه خودگزارش‌شده، نصب Microsoft Internet Information Services (IIS) 6.0 روی هاست راه دور دیگر پشتیبانی نمی‌شود. عدم پشتیبانی به این معناست که هیچ وصله امنیتی جدیدی برای محصول توسط فروشنده منتشر نخواهد شد. در نتیجه، احتمالاً حاوی آسیب‌پذیری‌های امنیتی است.',        'solution': 'به نسخه‌ای از Microsoft IIS که در حال حاضر پشتیبانی می‌شود، ارتقا دهید.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?d99a8431\nhttps://www.microsoft.com/en-us/cloud-platform/windows-server-2003'    },    '34460': {        'pluginName': 'Unsupported Web Server Detection',        'cve': '',        'description': 'بر اساس نسخه گزارش‌شده، سرور وب راه دور منسوخ شده و دیگر توسط فروشنده یا ارائه‌دهنده آن نگهداری نمی‌شود. عدم پشتیبانی به این معناست که هیچ وصله امنیتی جدیدی برای محصول توسط فروشنده منتشر نخواهد شد. در نتیجه، ممکن است حاوی آسیب‌پذیری‌های امنیتی باشد.',        'solution': 'اگر سرور وب دیگر مورد نیاز نیست، آن را حذف کنید. در غیر این صورت، در صورت امکان به نسخه پشتیبانی‌شده ارتقا دهید یا به سرور دیگری تغییر دهید.',        'severity': '4',        'see_also': ''    },    '15984': {        'pluginName': 'NFS Share User Mountable',        'cve': '',        'description': 'Nessus توانست برخی از اشتراک‌های NFS صادرشده توسط سرور راه دور را مونت کند یا اطلاعات حساسی مانند فهرست دایرکتوری را افشا کند. یک مهاجم ممکن است از این مشکل برای دسترسی به خواندن و احتمالاً نوشتن فایل‌ها روی هاست راه دور بهره‌برداری کند. توجه داشته باشید که برای مونت کردن اشتراک‌های راه دور نیازی به امتیازات root نبود، زیرا پورت منبع برای مونت کردن اشتراک‌ها بالاتر از 1024 بود.',        'solution': 'NFS را روی هاست راه دور طوری پیکربندی کنید که فقط هاست‌های مجاز بتوانند اشتراک‌های راه دور را مونت کنند. سرور NFS راه دور باید درخواست‌های مونت از پورت‌های غیرممتاز را مسدود کند.',        'severity': '3',        'see_also': ''    },    '11356': {        'pluginName': 'NFS Exported Share Information Disclosure',        'cve': 'CVE-1999-0170, CVE-1999-0211, CVE-1999-0554',        'description': 'حداقل یکی از اشتراک‌های NFS صادرشده توسط سرور راه دور توسط هاست اسکن‌کننده قابل مونت بود. یک مهاجم ممکن است از این مشکل برای خواندن (و احتمالاً نوشتن) فایل‌ها روی هاست راه دور بهره‌برداری کند. توجه: اشتراک‌هایی که توسط ACL شامل IP هاست Nessus محافظت شده‌اند، تست نشده‌اند.',        'solution': 'NFS را روی هاست راه دور طوری پیکربندی کنید که فقط هاست‌های مجاز بتوانند اشتراک‌های راه دور را مونت کنند.',        'severity': '4',        'see_also': ''    },    '24244': {        'pluginName': 'Microsoft .NET Custom Errors Not Set',        'cve': '',        'description': 'سرور وب ASP.NET راه دور طوری پیکربندی شده است که پیام‌های خطای مفصل را نمایش دهد، که ممکن است منجر به افشای اطلاعات حساس درباره نصب راه دور (مانند مسیر سرور وب) یا برنامه‌های ASP.NET راه دور شود.',        'solution': 'سرور را طوری پیکربندی کنید که گزینه "customErrors mode" به جای "Off" روی "On" تنظیم شود.',        'severity': '2',        'see_also': ''    },    '197849': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.29 multiple vulnerabilities',        'cve': 'CVE-2019-12418, CVE-2019-12418',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.29 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.29_security-9 ارجاع شده است. هنگامی که Apache Tomcat 9.0.0.M1 تا 9.0.28 با JMX Remote Lifecycle Listener پیکربندی شده باشد، یک مهاجم محلی بدون دسترسی به فرآیند یا فایل‌های پیکربندی Tomcat می‌تواند رجیستری RMI را دستکاری کند تا حمله مرد میانی انجام دهد و نام‌های کاربری و رمزهای عبور مورد استفاده برای دسترسی به رابط JMX را به دست آورد. مهاجم می‌تواند از این اعتبار برای دسترسی به رابط JMX و کنترل کامل بر نمونه Tomcat به دست آورد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.29 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?cffecfde\nhttp://www.nessus.org/u?e72f505e'    },    '132419': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.30',        'cve': 'CVE-2019-17563',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.30 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.30_security-9 ارجاع شده است. هنگام استفاده از احراز هویت FORM در Apache Tomcat 9.0.0.M1 تا 9.0.29، یک پنجره زمانی محدود وجود داشت که مهاجم می‌توانست حمله تثبیت جلسه (session fixation) انجام دهد. این پنجره زمانی برای بهره‌برداری عملی بسیار محدود در نظر گرفته شد، اما برای احتیاط، به‌عنوان یک آسیب‌پذیری امنیتی در نظر گرفته شده است. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.30 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?99a9c9f4\nhttp://www.nessus.org/u?ba131b16'    },    '133845': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.31 multiple vulnerabilities',        'cve': 'CVE-2019-17569, CVE-2020-1935, CVE-2020-1938',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.31 است و تحت تأثیر چندین آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.31_security-9 ارجاع شده‌اند: - در صورت دسترسی مهاجم به پورت AJP در Apache Tomcat 9.0.0.M1 تا 9.0.30، می‌تواند فایل‌های دلخواه را بازگرداند یا فایل‌ها را به‌عنوان JSP پردازش کند، که امکان اجرای کد از راه دور را فراهم می‌کند (CVE-2020-1938). - کد تجزیه هدر HTTP در Apache Tomcat روشی را برای تجزیه پایان خط استفاده کرد که به هدرهای نامعتبر HTTP اجازه می‌داد به‌عنوان معتبر تجزیه شوند، و این می‌توانست منجر به HTTP Request Smuggling شود (CVE-2020-1935). - بازسازی در Apache Tomcat 9.0.28 تا 9.0.30 باعث رگرسیون شد که هدرهای Transfer-Encoding نامعتبر را به اشتباه پردازش می‌کرد و امکان HTTP Request Smuggling را فراهم می‌کرد (CVE-2019-17569). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.31 یا بالاتر ارتقا دهید.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?03d0b614\nhttp://www.nessus.org/u?2280d951\nhttp://www.nessus.org/u?3b723448\nhttp://www.nessus.org/u?401ca5f1\nhttp://www.nessus.org/u?a4e13da6\nhttp://www.nessus.org/u?8e640f05\nhttp://www.nessus.org/u?cbc3d54e\nhttp://www.nessus.org/u?ebdb0ad0'    },    '136806': {        'pluginName': 'Apache Tomcat 9.0.0 < 9.0.35',        'cve': 'CVE-2020-9484',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.35 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.35_security-9 ارجاع شده است. در Apache Tomcat 9.0.0.M1 تا 9.0.34، اگر مهاجم بتواند محتوای و نام فایل را روی سرور کنترل کند، سرور با PersistenceManager و FileStore پیکربندی شده باشد، و sessionAttributeValueClassNameFilter روی null تنظیم شده باشد یا فیلتر به اندازه کافی ملایم باشد، مهاجم می‌تواند با درخواست دستکاری‌شده، اجرای کد از راه دور را از طریق سریال‌زدایی فایل تحت کنترل خود فعال کند. توجه داشته باشید که همه شرایط ذکرشده باید برقرار باشد تا حمله موفق شود. همچنین، Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.35 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?1c58824c'    },    '138098': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.36',        'cve': 'CVE-2020-11996',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.36 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.36_security-9 ارجاع شده است. یک دنباله خاص از درخواست‌های HTTP/2 به Apache Tomcat 9.0.0.M1 تا 9.0.35 می‌تواند باعث استفاده بالای CPU برای چند ثانیه شود. اگر تعداد کافی از این درخواست‌ها روی اتصالات HTTP/2 همزمان ارسال شود، سرور ممکن است پاسخگو نباشد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.36 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?e98498cd\nhttp://www.nessus.org/u?45bd805e'    },    '138591': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.37 multiple vulnerabilities',        'cve': 'CVE-2020-13934, CVE-2020-13935',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.37 است و تحت تأثیر چندین آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.37_security-9 ارجاع شده‌اند: - طول بار در فریم WebSocket در Apache Tomcat 9.0.0.M1 تا 9.0.36 به درستی اعتبارسنجی نشده و می‌تواند باعث حلقه بی‌نهایت شود، که چندین درخواست با طول بار نامعتبر می‌تواند منجر به انکار سرویس شود (CVE-2020-13935). - یک اتصال مستقیم h2c به Apache Tomcat 9.0.0.M1 تا 9.0.36 پردازشگر HTTP/1.1 را پس از ارتقا به HTTP/2 آزاد نکرد، که در صورت تعداد کافی از این درخواست‌ها می‌تواند باعث OutOfMemoryException و انکار سرویس شود (CVE-2020-13934). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.37 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?5733e550\nhttp://www.nessus.org/u?d81c5cba\nhttp://www.nessus.org/u?37703c60'    },    '141446': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.38',        'cve': 'CVE-2020-13943',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.38 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.38_security-9 ارجاع شده است. اگر یک کلاینت HTTP/2 در Apache Tomcat 9.0.0.M1 تا 9.0.37 از حداکثر تعداد جریان‌های همزمان توافق‌شده برای یک اتصال فراتر رود (در نقض پروتکل HTTP/2)، ممکن است یک درخواست بعدی روی آن اتصال شامل هدرهای HTTP از درخواست قبلی باشد، که می‌تواند منجر به نمایش پاسخ‌های غیرمنتظره برای منابع به کاربران شود. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.38 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?0656cf04\nhttp://www.nessus.org/u?771617a1'    },    '147164': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.43 multiple vulnerabilities',        'cve': 'CVE-2021-25122, CVE-2021-25329',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.43 است و تحت تأثیر چندین آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.43_security-9 ارجاع شده‌اند: - اصلاح CVE-2020-9484 ناقص بود و در شرایط خاص پیکربندی، Apache Tomcat 9.0.0.M1 تا 9.0.41 همچنان در برابر CVE-2020-9484 آسیب‌پذیر بود (CVE-2021-25329). - هنگام پاسخ به درخواست‌های اتصال h2c جدید در Apache Tomcat 9.0.0.M1 تا 9.0.41، هدرهای درخواست و مقدار محدودی از بدنه درخواست از یک درخواست به درخواست دیگر کپی می‌شد، به طوری که کاربر A و کاربر B ممکن است نتایج درخواست کاربر A را ببینند (CVE-2021-25122). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.43 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?00b2f5b4\nhttp://www.nessus.org/u?c6d3f1a3\nhttp://www.nessus.org/u?7051ce31'    },        '144050': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.40 multiple vulnerabilities',        'cve': 'CVE-2020-17527, CVE-2021-24122',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.40 است و تحت تأثیر چندین آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.40_security-9 ارجاع شده‌اند. هنگام ارائه منابع از یک مکان شبکه‌ای با استفاده از سیستم فایل NTFS، Apache Tomcat نسخه‌های 10.0.0-M1 تا 10.0.0-M9، 9.0.0.M1 تا 9.0.39، 8.5.0 تا 8.5.59 و 7.0.0 تا 7.0.106 در برخی پیکربندی‌ها مستعد افشای کد منبع JSP بودند. دلیل اصلی، رفتار غیرمنتظره API JRE File.getCanonicalPath() بود که به نوبه خود ناشی از رفتار ناسازگار API ویندوز (FindFirstFileW) در برخی شرایط بود (CVE-2021-24122). در حالی که بررسی اشکال 64830 نشان داد که Apache Tomcat 10.0.0-M1 تا 10.0.0-M9، 9.0.0-M1 تا 9.0.39 و 8.5.0 تا 8.5.59 می‌توانستند مقدار هدر درخواست HTTP از جریان قبلی دریافت‌شده در یک اتصال HTTP/2 را برای درخواست مرتبط با جریان بعدی استفاده کنند. این ممکن است به خطا و بسته شدن اتصال HTTP/2 منجر شود، اما احتمال نشت اطلاعات بین درخواست‌ها وجود دارد (CVE-2020-17527). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.40 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?13c2f9e9\nhttp://www.nessus.org/u?145171fc\nhttp://www.nessus.org/u?2a924804\nhttps://bz.apache.org/bugzilla/show_bug.cgi?id=64830'    },    '194473': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.44 multiple vulnerabilities',        'cve': 'CVE-2021-41079, CVE-2024-21733',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.44 است و تحت تأثیر چندین آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.44_security-9 ارجاع شده‌اند. Apache Tomcat 8.5.0 تا 8.5.63، 9.0.0-M1 تا 9.0.43 و 10.0.0-M1 تا 10.0.2 بسته‌های TLS ورودی را به درستی اعتبارسنجی نکردند. وقتی Tomcat برای استفاده از NIO+OpenSSL یا NIO2+OpenSSL برای TLS پیکربندی شده بود، یک بسته دستکاری‌شده می‌توانست باعث حلقه بی‌نهایت شود که منجر به انکار سرویس می‌شود (CVE-2021-41079). آسیب‌پذیری تولید پیام خطا حاوی اطلاعات حساس در Apache Tomcat نسخه‌های 8.5.7 تا 8.5.63 و 9.0.0-M11 تا 9.0.43 وجود دارد. کاربران باید به نسخه 8.5.64 یا 9.0.44 ارتقا دهند که این مشکل را برطرف می‌کند (CVE-2024-21733). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.44 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?7878fefa\nhttp://www.nessus.org/u?aea68c3e\nhttp://www.nessus.org/u?daa9612c'    },    '197830': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.46',        'cve': 'CVE-2021-30640',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.46 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.46_security-9 ارجاع شده است. یک آسیب‌پذیری در JNDI Realm از Apache Tomcat به مهاجم اجازه می‌دهد با استفاده از تغییرات نام کاربری معتبر احراز هویت کند یا برخی از حفاظت‌های ارائه‌شده توسط LockOut Realm را دور بزند. این مشکل Apache Tomcat نسخه‌های 10.0.0-M1 تا 10.0.5، 9.0.0.M1 تا 9.0.45 و 8.5.0 تا 8.5.65 را تحت تأثیر قرار می‌دهد (CVE-2021-30640). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.46 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?cccadfc4\nhttp://www.nessus.org/u?a4512076\nhttp://www.nessus.org/u?aae142a7\nhttp://www.nessus.org/u?496ee7c6\nhttp://www.nessus.org/u?fc773f1c\nhttp://www.nessus.org/u?1e7f15c3\nhttp://www.nessus.org/u?2ec11b5e\nhttp://www.nessus.org/u?bce99b1b\nhttps://bz.apache.org/bugzilla/show_bug.cgi?id=65224\nhttp://www.nessus.org/u?afd6b0c0'    },    '152182': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.48',        'cve': 'CVE-2021-33037',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.48 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.48_security-9 ارجاع شده است. Apache Tomcat نسخه‌های 10.0.0-M1 تا 10.0.6، 9.0.0.M1 تا 9.0.46 و 8.5.0 تا 8.5.66 هدر درخواست transfer-encoding HTTP را در برخی شرایط به درستی تجزیه نکردند که منجر به امکان درخواست smuggling می‌شود. به‌طور خاص: Tomcat هدر انتقال کدگذاری را نادیده گرفت اگر کلاینت اعلام کرد فقط پاسخ HTTP/1.0 را قبول می‌کند؛ Tomcat کدگذاری شناسایی را رعایت کرد؛ و Tomcat اطمینان حاصل نکرد که اگر کدگذاری تکه‌ای موجود باشد، آخرین کدگذاری باشد (CVE-2021-33037). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.48 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?3abdcc43\nhttp://www.nessus.org/u?c2af8a80\nhttp://www.nessus.org/u?d8db985a\nhttp://www.nessus.org/u?19f14e83'    },    '166906': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.68',        'cve': 'CVE-2022-42252',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.68 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.68_security-9 ارجاع شده است. اگر Apache Tomcat نسخه‌های 8.5.0 تا 8.5.82، 9.0.0-M1 تا 9.0.67، 10.0.0-M1 تا 10.0.26 یا 10.1.0-M1 تا 10.1.0 با تنظیم rejectIllegalHeader روی false پیکربندی شده باشد (پیش‌فرض فقط برای 8.5.x)، Tomcat درخواست حاوی هدر Content-Length نامعتبر را رد نکرد، که امکان حمله smuggling درخواست را فراهم می‌کند اگر Tomcat پشت یک پروکسی معکوس باشد که درخواست با هدر نامعتبر را رد نکند (CVE-2022-42252). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.68 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?0e8e4f33\nhttp://www.nessus.org/u?ccba8e49'    },    '160894': {        'pluginName': 'Apache Tomcat 9.0.13 < 9.0.63',        'cve': 'CVE-2022-29885',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.63 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.63_security-9 ارجاع شده است. مستندات Apache Tomcat نسخه‌های 10.1.0-M1 تا 10.1.0-M14، 10.0.0-M1 تا 10.0.20، 9.0.13 تا 9.0.62 و 8.5.38 تا 8.5.78 به اشتباه بیان کرد که EncryptInterceptor امکان اجرای خوشه‌بندی Tomcat را در شبکه غیرقابل اعتماد فراهم می‌کند. این درست نبود. در حالی که EncryptInterceptor حفاظت از محرمانگی و یکپارچگی را فراهم می‌کند، در برابر همه خطرات مرتبط با اجرا در شبکه غیرقابل اعتماد، به‌ویژه خطرات انکار سرویس، محافظت نمی‌کند (CVE-2022-29885). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.63 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?718f086d\nhttp://www.nessus.org/u?1c4c7b12'    },    '171657': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.71',        'cve': 'CVE-2023-24998',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.71 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.71_security-9 ارجاع شده است. Apache Commons FileUpload قبل از نسخه 1.5 تعداد بخش‌های درخواست را محدود نمی‌کند، که امکان دارد مهاجم با بارگذاری مخرب یا مجموعه‌ای از بارگذاری‌ها باعث انکار سرویس شود. توجه داشته باشید که مانند همه محدودیت‌های بارگذاری فایل، گزینه جدید پیکربندی (FileUploadBase#setFileCountMax) به‌صورت پیش‌فرض فعال نیست و باید به‌صراحت پیکربندی شود (CVE-2023-24998). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.71 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?4e5de685\nhttp://www.nessus.org/u?47f6bf65'    },    '173251': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.72',        'cve': 'CVE-2023-28708',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.72 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.72_security-9 ارجاع شده است. هنگام استفاده از RemoteIpFilter با درخواست‌های دریافت‌شده از پروکسی معکوس از طریق HTTP که هدر X-Forwarded-Proto را روی https تنظیم کرده‌اند، کوکی‌های جلسه ایجادشده توسط Apache Tomcat نسخه‌های 11.0.0-M1 تا 11.0.0-M2، 10.1.0-M1 تا 10.1.5، 9.0.0-M1 تا 9.0.71 و 8.5.0 تا 8.5.85 شامل ویژگی secure نبودند. این می‌توانست باعث انتقال کوکی جلسه از طریق کانال ناامن توسط عامل کاربر شود (CVE-2023-28708). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.72 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?f8a9d8a\nhttps://bz.apache.org/bugzilla/show_bug.cgi?id=66471\nhttp://www.nessus.org/u?fa600361'    },    '180194': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.80',        'cve': 'CVE-2023-41080',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.80 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.80_security-9 ارجاع شده است. آسیب‌پذیری تغییر مسیر URL به سایت غیرقابل اعتماد (Open Redirect) در ویژگی احراز هویت FORM در Apache Tomcat وجود دارد. این مشکل Apache Tomcat نسخه‌های 11.0.0-M1 تا 11.0.0-M10، 10.1.0-M1 تا 10.0.12، 9.0.0-M1 تا 9.0.79 و 8.5.0 تا 8.5.92 را تحت تأثیر قرار می‌دهد. این آسیب‌پذیری به برنامه وب ROOT (پیش‌فرض) محدود است (CVE-2023-41080). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.80 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?8401198b\nhttp://www.nessus.org/u?b28e3588'    },    '182809': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.81 multiple vulnerabilities',        'cve': 'CVE-2023-42794, CVE-2023-42795, CVE-2023-44487, CVE-2023-45648',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.81 است و تحت تأثیر چندین آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.81_security-9 ارجاع شده‌اند. اعتبارسنجی نادرست ورودی در Apache Tomcat نسخه‌های 11.0.0-M1 تا 11.0.0-M11، 10.1.0-M1 تا 10.1.13، 9.0.0-M1 تا 9.0.81 و 8.5.0 تا 8.5.93 هدرهای تریلر HTTP را به درستی تجزیه نکرد، که می‌توانست باعث شود Tomcat یک درخواست را به‌عنوان چندین درخواست پردازش کند و منجر به امکان smuggling درخواست شود (CVE-2023-45648). پروتکل HTTP/2 به دلیل لغو سریع درخواست‌ها امکان انکار سرویس (مصرف منابع سرور) را فراهم می‌کند، که در بازه آگوست تا اکتبر 2023 مورد بهره‌برداری قرار گرفت (CVE-2023-44487). آسیب‌پذیری پاکسازی ناقص در Apache Tomcat می‌توانست باعث نشت اطلاعات از درخواست/پاسخ فعلی به درخواست بعدی شود (CVE-2023-42795). نسخه داخلی Commons FileUpload در Apache Tomcat 9.0.70 تا 9.0.80 یک بازسازی در حال پیشرفت را شامل می‌شد که در صورت باز نشدن جریانی برای فایل بارگذاری‌شده در ویندوز، می‌توانست باعث انکار سرویس شود (CVE-2023-42794). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.81 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?285c784f\nhttp://www.nessus.org/u?ce3035d3\nhttp://www.nessus.org/u?6e5b0c6b\nhttp://www.nessus.org/u?da979f13\nhttp://www.nessus.org/u?763fc1f5'    },    '186365': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.83',        'cve': 'CVE-2023-46589',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.83 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.83_security-9 ارجاع شده است. اعتبارسنجی نادرست ورودی در Apache Tomcat نسخه‌های 11.0.0-M1 تا 11.0.0-M10، 10.1.0-M1 تا 10.1.15، 9.0.0-M1 تا 9.0.82 و 8.5.0 تا 8.5.95 هدرهای تریلر HTTP را به درستی تجزیه نکرد. هدر تریلری که از حد اندازه هدر فراتر می‌رفت، می‌توانست باعث شود Tomcat یک درخواست را به‌عنوان چندین درخواست پردازش کند و منجر به امکان smuggling درخواست شود وقتی پشت یک پروکسی معکوس باشد. کاربران باید به نسخه 11.0.0-M11، 10.1.16، 9.0.83 یا 8.5.96 ارتقا دهند که این مشکل را برطرف می‌کند (CVE-2023-46589). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.83 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?21205614\nhttp://www.nessus.org/u?dc19921c'    },    '192042': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.86 multiple vulnerabilities',        'cve': 'CVE-2024-23672, CVE-2024-24549',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.86 است و تحت تأثیر چندین آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.86_security-9 ارجاع شده‌اند. آسیب‌پذیری انکار سرویس از طریق پاکسازی ناقص در Apache Tomcat امکان نگه داشتن اتصالات WebSocket توسط کلاینت‌های WebSocket را فراهم می‌کرد که منجر به مصرف منابع افزایش‌یافته می‌شود. این مشکل Apache Tomcat نسخه‌های 11.0.0-M1 تا 11.0.0-M16، 10.1.0-M1 تا 10.1.18، 9.0.0-M1 تا 9.0.85 و 8.5.0 تا 8.5.98 را تحت تأثیر قرار می‌دهد (CVE-2024-23672). آسیب‌پذیری انکار سرویس به دلیل اعتبارسنجی نادرست ورودی برای درخواست‌های HTTP/2 در Apache Tomcat، در صورتی که درخواست از محدودیت‌های پیکربندی‌شده برای هدرها فراتر رود، جریان HTTP/2 تا پس از پردازش همه هدرها ریست نمی‌شد (CVE-2024-24549). کاربران باید به نسخه 11.0.0-M17، 10.1.19، 9.0.86 یا 8.5.99 ارتقا دهند که این مشکل را برطرف می‌کند. توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.86 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?cffd87b0\nhttp://www.nessus.org/u?77b8126b\nhttp://www.nessus.org/u?d3d2aa27'    },    '201848': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.90',        'cve': 'CVE-2024-34750',        'description': 'نسخه Tomcat نصب‌شده روی هاست راه دور قبل از 9.0.90 است و تحت تأثیر آسیب‌پذیری است که در مشاوره fixed_in_apache_tomcat_9.0.90_security-9 ارجاع شده است. آسیب‌پذیری مدیریت نادرست شرایط استثنایی و مصرف کنترل‌نشده منابع در Apache Tomcat، هنگامی که جریان HTTP/2 را پردازش می‌کند، برخی موارد هدرهای بیش از حد HTTP را به درستی مدیریت نکرد. این منجر به شمارش نادرست جریان‌های فعال HTTP/2 شد که باعث استفاده از تایم‌اوت بی‌نهایت نادرست شد و اجازه داد اتصالاتی که باید بسته می‌شدند، باز بمانند. این مشکل Apache Tomcat نسخه‌های 11.0.0-M1 تا 11.0.0-M20، 10.1.0-M1 تا 10.1.24 و 9.0.0-M1 تا 9.0.89 را تحت تأثیر قرار می‌دهد. کاربران باید به نسخه 11.0.0-M21، 10.1.25 یا 9.0.90 ارتقا دهند که این مشکل را برطرف می‌کند (CVE-2024-34750). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه Apache Tomcat 9.0.90 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?c0d803ed\nhttp://www.nessus.org/u?9c97b7d7'    },    '159464': {        'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.62 Spring4Shell CVE-2021-43980',        'cve': 'CVE-2021-43980',        'description': 'نسخه Apache Tomcat نصب‌شده روی هاست راه دور 9.x قبل از 9.0.62 است. پیاده‌سازی ساده‌شده خواندن و نوشتن مسدود در Tomcat 10 و به عقب پورت‌شده به Tomcat 9.0.47 به بعد، یک اشکال همزمانی طولانی‌مدت (اما بسیار سخت برای فعال‌سازی) را در Apache Tomcat نسخه‌های 10.1.0 تا 10.1.0-M12، 10.0.0-M1 تا 10.0.18، 9.0.0-M1 تا 9.0.60 و 8.5.0 تا 8.5.77 نشان داد که می‌توانست باعث شود اتصالات کلاینت یک نمونه Http11Processor را به اشتراک بگذارند و پاسخ‌ها یا بخشی از پاسخ‌ها به کلاینت اشتباه ارسال شود (CVE-2021-43980). توجه: این تغییرات برای کاهش اثرات CVE-2022-22965 است.',        'solution': 'به نسخه Apache Tomcat 9.0.62 یا بالاتر ارتقا دهید.',        'severity': '1',        'see_also': 'http://www.nessus.org/u?f8a02181\nhttp://www.nessus.org/u?a9b73a07'    },    '12085': {        'pluginName': 'Apache Tomcat Default Files',        'cve': '',        'description': 'صفحه خطای پیش‌فرض، صفحه شاخص پیش‌فرض، JSPهای نمونه و/یا سرویس‌لت‌های نمونه روی سرور Apache Tomcat راه دور نصب شده‌اند. این فایل‌ها باید حذف شوند زیرا ممکن است به مهاجم کمک کنند تا اطلاعاتی درباره نصب Tomcat راه دور یا خود هاست کشف کند.',        'solution': 'صفحه شاخص پیش‌فرض را حذف کنید و JSPها و سرویس‌لت‌های نمونه را حذف کنید. دستورالعمل‌های Tomcat یا OWASP را برای جایگزینی یا اصلاح صفحه خطای پیش‌فرض دنبال کنید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?4cb3b4dd\nhttps://www.owasp.org/index.php/Securing_tomcat'    },    '179655': {        'pluginName': 'ManageEngine OpManager Plus < 12.7.109 / 12.7.110 < 12.7.120 / 12.7.121 < 12.7.131 Cross-Site WebSocket Hijacking',        'cve': 'CVE-2023-29505',        'description': 'نسخه ManageEngine OpManager در حال اجرا روی سرور وب راه دور قبل از 12.7.109، یا نسخه 12.7.110 قبل از 12.7.120، یا نسخه 12.7.121 قبل از 12.7.131 است. بنابراین دارای آسیب‌پذیری در نقطه پایانی WebSocket است که امکان سرقت WebSocket بین‌سایتی را فراهم می‌کند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?980f64b4\nhttp://www.nessus.org/u?1981ec1f\nhttp://www.nessus.org/u?4984a655'    },    '202718': {        'pluginName': 'ManageEngine OpManager XSS (CVE-2024-38870)',        'cve': 'CVE-2024-38870',        'description': 'یک آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی در سرور پروکسی پیکربندی‌شده برای ManageEngine OpManager نسخه‌های 12.8.103 و پایین‌تر، 12.8.151 تا 12.8.237، یا 12.8.247 تا 12.8.249 وجود دارد. یک آسیب‌پذیری XSS ذخیره‌شده در گزارش‌های زمان‌بندی‌شده کشف شد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',        'severity': '1',        'see_also': 'http://www.nessus.org/u?a432b5eb'    },    '206271': {        'pluginName': 'ManageEngine OpManager RCE (CVE-2024-5466)',        'cve': 'CVE-2024-5466',        'description': 'Zohocorp ManageEngine OpManager و Remote Monitoring and Management نسخه‌های 128329 و پایین‌تر در گزینه عامل استقرار آسیب‌پذیر به اجرای کد از راه دور احراز هویت‌شده هستند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',        'severity': '3',        'see_also': 'https://www.manageengine.com/itom/advisory/cve-2024-5466.html'    },    '187974': {        'pluginName': 'ManageEngine OpManager Path Traversal (CVE-2023-47211)',        'cve': 'CVE-2023-47211',        'description': 'یک آسیب‌پذیری پیمایش مسیر در عملکرد uploadMib از ManageEngine OpManager 12.7.258 وجود دارد. یک درخواست HTTP دستکاری‌شده می‌تواند منجر به ایجاد فایل دلخواه شود. مهاجم می‌تواند یک فایل MiB مخرب ارسال کند تا این آسیب‌پذیری را فعال کند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?e5235351'    },    '204970': {        'pluginName': 'ManageEngine OpManager SQLi (CVE-2024-6748)',        'cve': 'CVE-2024-6748',        'description': 'Zohocorp ManageEngine OpManager، OpManager Plus، OpManager MSP و RMM نسخه‌های 128317 و پایین‌تر در نظارت URL آسیب‌پذیر به تزریق SQL احراز هویت‌شده هستند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',        'severity': '3',        'see_also': 'https://www.manageengine.com/itom/advisory/cve-2024-6748.html'    },    '166961': {        'pluginName': 'ManageEngine OpManager SQLi (CVE-2022-27908)',        'cve': 'CVE-2022-27908',        'description': 'نسخه ManageEngine OpManager در حال اجرا روی سرور وب راه دور تحت تأثیر آسیب‌پذیری تزریق SQL (SQLi) در ماژول گزارش‌های موجودی است. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?f42508db'    },    '121008': {        'pluginName': 'SSL / TLS Certificate Known Hard Coded Private Keys',        'cve': 'CVE-2015-6358, CVE-2015-7255, CVE-2015-7256, CVE-2015-7276, CVE-2015-8251',        'description': 'هاست راه دور سرویسی را اجرا می‌کند که از یک کلید خصوصی SSL/TLS شناخته‌شده عمومی استفاده می‌کند. مهاجم ممکن است از این کلید برای رمزگشایی ترافیک رهگیری‌شده بین کاربران و دستگاه استفاده کند. یک مهاجم راه دور همچنین می‌تواند حمله مرد میانی را برای دسترسی به سیستم یا تغییر داده‌ها در حین انتقال انجام دهد.',        'solution': 'در صورت امکان، گواهینامه‌های X.509 را تغییر دهید تا برای دستگاه منحصربه‌فرد باشند یا با فروشنده برای راهنمایی تماس بگیرید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?48f09948\nhttps://github.com/sec-consult/houseofkeys\nhttps://www.kb.cert.org/vuls/id/566724/'    },    '119780': {        'pluginName': 'Netatalk OpenSession Remote Code Execution',        'cve': 'CVE-2018-1160',        'description': 'سرور پروتکل فایلینگ اپل (AFP) در حال اجرا روی هاست راه دور تحت تأثیر آسیب‌پذیری اجرای کد از راه دور به دلیل شرایط سرریز بافر هنگام مدیریت درخواست OpenSession است. یک مهاجم راه دور بدون احراز هویت می‌تواند از این مشکل از طریق پیام دستکاری‌شده برای اجرای کد دلخواه بهره‌برداری کند.',        'solution': 'به Netatalk نسخه 3.1.12 یا بالاتر ارتقا دهید.',        'severity': '4',        'see_also': 'http://netatalk.sourceforge.net/3.1/ReleaseNotes3.1.12.html\nhttp://www.nessus.org/u?6d202fae'    },    '42411': {        'pluginName': 'Microsoft Windows SMB Shares Unprivileged Access',        'cve': 'CVE-1999-0519, CVE-1999-0520',        'description': 'هاست راه دور دارای یک یا چند اشتراک ویندوز است که می‌توان از طریق شبکه با اعتبار ارائه‌شده به آن‌ها دسترسی پیدا کرد. بسته به حقوق اشتراک، ممکن است به مهاجم اجازه دهد داده‌های محرمانه را بخواند/بنویسد.',        'solution': 'برای محدود کردن دسترسی در ویندوز، اکسپلورر را باز کنید، روی هر اشتراک کلیک راست کنید، به تب «اشتراک‌گذاری» بروید و روی «مجوزها» کلیک کنید.',        'severity': '3',        'see_also': ''    },    '90509': {        'pluginName': 'Samba Badlock Vulnerability',        'cve': 'CVE-2016-2118',        'description': 'نسخه Samba، یک سرور CIFS/SMB برای لینوکس و یونیکس، در حال اجرا روی هاست راه دور تحت تأثیر نقصی است که به نام Badlock شناخته می‌شود و در پروتکل‌های Security Account Manager (SAM) و Local Security Authority (Domain Policy) (LSAD) به دلیل مذاکره نادرست سطح احراز هویت از طریق کانال‌های Remote Procedure Call (RPC) وجود دارد. یک مهاجم مرد میانی که بتواند ترافیک بین کلاینت و سرور میزبان پایگاه داده SAM را رهگیری کند، می‌تواند این نقص را برای اجبار به کاهش سطح احراز هویت بهره‌برداری کند، که اجازه اجرای تماس‌های شبکه Samba دلخواه در زمینه کاربر رهگیری‌شده را می‌دهد، مانند مشاهده یا تغییر داده‌های امنیتی حساس در پایگاه داده Active Directory (AD) یا غیرفعال کردن سرویس‌های حیاتی.',        'solution': 'به نسخه Samba 4.2.11 / 4.3.8 / 4.4.2 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://badlock.org\nhttps://www.samba.org/samba/security/CVE-2016-2118.html'    },    '191711': {        'pluginName': 'VMware ESXi 7.0 / 8.0 Multiple Vulnerabilities (VMSA-2024-0006)',        'cve': 'CVE-2024-22252, CVE-2024-22253, CVE-2024-22254, CVE-2024-22255',        'description': 'نسخه VMware ESXi نصب‌شده روی هاست راه دور قبل از 7.0 Update 3p، 8.0 قبل از 8.0 Update 1d، یا 8.0 قبل از 8.0 Update 2b است و تحت تأثیر چندین آسیب‌پذیری است که در مشاوره VMSA-2024-0006 ارجاع شده‌اند: VMware ESXi، Workstation و Fusion شامل آسیب‌پذیری استفاده پس از آزادسازی در کنترلر USB XHCI (CVE-2024-22252)، آسیب‌پذیری استفاده پس از آزادسازی در کنترلر USB UHCI (CVE-2024-22253)، آسیب‌پذیری نوشتن خارج از محدوده در VMware ESXi (CVE-2024-22254)، و آسیب‌پذیری افشای اطلاعات در کنترلر USB UHCI (CVE-2024-22255). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به VMware ESXi 7.0 Update 3p، 8.0 Update 1d یا 8.0 Update 2b یا بالاتر ارتقا دهید.',        'severity': '4',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2024-0006.html'    },    '201125': {        'pluginName': 'VMware ESXi 7.0 / 8.0 Out-of-Bounds read (CVE-2024-37086)',        'cve': 'CVE-2024-37086',        'description': 'نسخه VMware ESXi نصب‌شده روی هاست راه دور قبل از 7.0 Update 3q یا 8.0 قبل از 8.0 Update 3 است و تحت تأثیر آسیب‌پذیری خواندن خارج از محدوده است که در مشاوره VMSA-2024-0013 ارجاع شده است. توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به VMware ESXi 7.0 Update 3p، 8.0 Update 1d یا 8.0 Update 2b یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?04fbf245'    },    '81379': {        'pluginName': 'Zoho ManageEngine OpManager \'OPM_BVNAME\' Multiple Vulnerabilities',        'cve': 'CVE-2014-7868, CVE-2016-82014, CVE-2016-82015',        'description': 'هاست راه دور نسخه‌ای از Zoho ManageEngine OpManager را اجرا می‌کند که تحت تأثیر چندین آسیب‌پذیری است: یک آسیب‌پذیری تزریق SQL کور به دلیل عدم تصفیه مناسب ورودی ارائه‌شده توسط کاربر به پارامتر \'OPM_BVNAME\' از سرولت APMBVHandler وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از این برای تغییر پایگاه داده برنامه و احتمالاً کسب حقوق مدیریتی بهره‌برداری کند (CVE-2014-7868 / CVE-2016-82014). یک آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی (XSS) بازتابی به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر به پارامتر \'OPM_BVNAME\' از سرولت APMBVHandler وجود دارد. یک مهاجم وابسته به زمینه می‌تواند از طریق درخواست دستکاری‌شده، کد اسکریپت دلخواه را در جلسه مرورگر کاربر اجرا کند (CVE-2016-82015). توجه داشته باشید که آسیب‌پذیری‌های تزریق SQL اضافی وجود دارد؛ با این حال، Nessus این‌ها را تست نکرده است.',        'solution': 'Zoho وصله‌ای برای نسخه‌های ManageEngine OpManager 11.3، 11.4 و 11.5 منتشر کرده است؛ با این حال، وصله تنها یک اصلاح جزئی است. برای اصلاح کامل به نسخه OpManager 11.6 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?f9f0ae00\nhttps://www.tenable.com/security/research/tra-2016-10'    },    '185897': {        'pluginName': 'QNAP QTS / QuTS hero Command Injection (QSA-23-24)',        'cve': 'CVE-2023-23367',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری است که در مشاوره QSA-23-24 ارجاع شده است. یک آسیب‌پذیری تزریق دستور سیستم‌عامل گزارش شده است که چندین نسخه سیستم‌عامل QNAP را تحت تأثیر قرار می‌دهد. در صورت بهره‌برداری، این آسیب‌پذیری می‌تواند به مدیران احراز هویت‌شده اجازه دهد از طریق شبکه دستورات را اجرا کنند. این آسیب‌پذیری در نسخه‌های QTS 5.0.1.2376 build 20230421 و بالاتر، QuTS hero h5.0.1.2376 build 20230421 و بالاتر، و QuTScloud c5.1.0.2498 و بالاتر برطرف شده است (CVE-2023-23367). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-24 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-24'    },    '183970': {        'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities in ClamAV (QSA-23-26)',        'cve': 'CVE-2023-20032, CVE-2023-20052',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر چندین آسیب‌پذیری است که در مشاوره QSA-23-26 ارجاع شده‌اند. یک آسیب‌پذیری در تجزیه‌کننده فایل پارتیشن HFS+ از ClamAV نسخه‌های 1.0.0 و قبل‌تر، 0.105.1 و قبل‌تر، و 0.103.7 و قبل‌تر می‌توانست به یک مهاجم راه دور بدون احراز هویت اجازه دهد کد دلخواه را اجرا کند. این آسیب‌پذیری به دلیل عدم بررسی اندازه بافر است که ممکن است منجر به سرریز بافر پشته شود. مهاجم می‌تواند با ارسال یک فایل پارتیشن HFS+ دستکاری‌شده برای اسکن توسط ClamAV این آسیب‌پذیری را بهره‌برداری کند (CVE-2023-20032). یک آسیب‌پذیری در تجزیه‌کننده فایل DMG از ClamAV نسخه‌های 1.0.0 و قبل‌تر، 0.105.1 و قبل‌تر، و 0.103.7 و قبل‌تر می‌توانست به یک مهاجم راه دور بدون احراز هویت اجازه دهد اطلاعات حساس را روی دستگاه تحت تأثیر دسترسی پیدا کند. این به دلیل فعال کردن جایگزینی موجودیت XML است که ممکن است منجر به تزریق موجودیت خارجی XML شود (CVE-2023-20052). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-26 را اعمال کنید.',        'severity': '4',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-26'    },        '184808': {        'pluginName': 'QNAP QTS / QuTS hero SSRF QSA-23-51',        'cve': 'CVE-2023-39301',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری است که در مشاوره QSA-23-51 ارجاع شده است. یک آسیب‌پذیری جعل درخواست سمت سرور (SSRF) گزارش شده است که چندین نسخه سیستم‌عامل QNAP را تحت تأثیر قرار می‌دهد. در صورت بهره‌برداری، این آسیب‌پذیری می‌تواند به کاربران احراز هویت‌شده اجازه دهد داده‌های برنامه را از طریق شبکه بخوانند. این آسیب‌پذیری در نسخه‌های QTS 5.0.1.2514 build 20230906 و بالاتر، QTS 5.1.1.2491 build 20230815 و بالاتر، QuTS hero h5.0.1.2515 build 20230907 و بالاتر، QuTS hero h5.1.1.2488 build 20230812 و بالاتر، و QuTScloud c5.1.0.2498 و بالاتر برطرف شده است (CVE-2023-39301). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-51 را اعمال کنید.',        'severity': '2',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-51'    },    '180276': {        'pluginName': 'QNAP QTS / QuTS hero Vulnerability in QTS and QuTS hero (QSA-23-59)',        'cve': 'CVE-2023-34973',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری است که در مشاوره QSA-23-59 ارجاع شده است. یک آسیب‌پذیری آنتروپی ناکافی گزارش شده است که سیستم‌عامل‌های QNAP را تحت تأثیر قرار می‌دهد. در صورت بهره‌برداری، این آسیب‌پذیری ممکن است به کاربران راه دور اجازه دهد رازها را از طریق بردارهای نامشخص پیش‌بینی کنند. این آسیب‌پذیری در نسخه‌های QTS 5.0.1.2425 build 20230609 و بالاتر، QTS 5.1.0.2444 build 20230629 و بالاتر، و QuTS hero h5.1.0.2424 build 20230609 و بالاتر برطرف شده است (CVE-2023-34973). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-59 را اعمال کنید.',        'severity': '2',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-59'    },    '159504': {        'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities in Samba (QSA-22-03)',        'cve': 'CVE-2021-44141, CVE-2021-44142, CVE-2022-0336',        'description': 'نسخه QNAP QTS یا QuTS hero روی هاست راه دور تحت تأثیر چندین آسیب‌پذیری در مؤلفه Samba است، به شرح زیر: ماژول vfs_fruit در Samba از ویژگی‌های گسترده فایل (EA، xattr) برای ارائه سازگاری بهبود یافته با کلاینت‌های SMB اپل و قابلیت همکاری با فایل‌سرور Netatalk 3 AFP استفاده می‌کند. نسخه‌های Samba قبل از 4.13.17، 4.14.12 و 4.15.5 با vfs_fruit پیکربندی‌شده، امکان خواندن و نوشتن خارج از محدوده در پشته را از طریق ویژگی‌های گسترده فایل دستکاری‌شده فراهم می‌کنند. یک مهاجم راه دور با دسترسی نوشتن به ویژگی‌های گسترده فایل می‌تواند کد دلخواه را با امتیازات smbd، معمولاً root، اجرا کند (CVE-2021-44142). همه نسخه‌های Samba قبل از 4.15.5 در برابر یک کلاینت مخرب که از پیوند سمبلیک سرور برای تعیین وجود فایل یا دایرکتوری در بخشی از سیستم فایل سرور که تحت تعریف اشتراک صادر نشده است، آسیب‌پذیر هستند. برای موفقیت این حمله، SMB1 با افزونه‌های یونیکس باید فعال باشد (CVE-2021-44141). کاربران AD Samba که قادر به نوشتن در حساب هستند، می‌توانند سرویس‌های موجود را جعل کنند، ترافیک را رهگیری کنند و باعث انکار سرویس (DoS) شوند (CVE-2022-0336). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل موقت را اعمال کنید و به نسخه ثابت مربوطه ارجاع‌شده در مشاوره QSA-22-03 ارتقا دهید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/qsa-22-03'    },    '170017': {        'pluginName': 'Cisco TelePresence CE SSRF (cisco-sa-roomos-trav-beFvCcyu)',        'cve': 'CVE-2023-20002, CVE-2023-20008',        'description': 'طبق نسخه خودگزارش‌شده، نرم‌افزار Cisco TelePresence Collaboration Endpoint تحت تأثیر آسیب‌پذیری جعل درخواست سمت سرور (SSRF) است. به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر، یک مهاجم محلی می‌تواند درخواست‌های شبکه دلخواه را که از سیستم تحت تأثیر سرچشمه می‌گیرند، ارسال کند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCwc85914 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?80b65db2\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc85914'    },    '170018': {        'pluginName': 'Cisco TelePresence CE Arbitrary File Write (cisco-sa-roomos-trav-beFvCcyu)',        'cve': 'CVE-2023-20008',        'description': 'طبق نسخه خودگزارش‌شده، نرم‌افزار Cisco TelePresence Collaboration Endpoint تحت تأثیر آسیب‌پذیری نوشتن فایل دلخواه است. به دلیل کنترل‌های دسترسی نادرست روی فایل‌های موجود در سیستم محلی، یک مهاجم محلی می‌تواند با قرار دادن یک پیوند سمبلیک در مکان خاصی در سیستم فایل محلی، فایل‌های دلخواه را روی دستگاه تحت تأثیر بازنویسی کند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCwc47201 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?80b65db2\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc47201'    },    '174928': {        'pluginName': 'Cisco TelePresence CE and RoomOS Privilege Escalation (cisco-sa-roomos-file-write-rHKwegKf)',        'cve': 'CVE-2023-20090',        'description': 'طبق نسخه خودگزارش‌شده، نرم‌افزار Cisco TelePresence Collaboration Endpoint تحت تأثیر آسیب‌پذیری ارتقا امتیازات است. به دلیل کنترل دسترسی نادرست روی برخی دستورات CLI، یک مهاجم محلی احراز هویت‌شده می‌تواند با اجرای مجموعه‌ای از دستورات دستکاری‌شده، امتیازات را به root ارتقا دهد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCwc85883 ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?de1589e7\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc85883'    },    '166375': {        'pluginName': 'Cisco TelePresence CE Path Traversal (cisco-sa-roomos-trav-beFvCcyu) (CSCwb29733)',        'cve': 'CVE-2022-20811',        'description': 'طبق نسخه خودگزارش‌شده، نرم‌افزار Cisco TelePresence Collaboration Endpoint تحت تأثیر آسیب‌پذیری در xAPI نقطه پایانی ویدیویی Cisco TelePresence CE است که می‌تواند به یک مهاجم راه دور احراز هویت‌شده اجازه دهد حملات پیمایش دایرکتوری را روی دستگاه تحت تأثیر انجام دهد. این آسیب‌پذیری به دلیل اعتبارسنجی ناکافی ورودی ارائه‌شده توسط کاربر است. یک مهاجم می‌تواند با ارسال یک درخواست دستکاری‌شده به xAPI از این آسیب‌پذیری بهره‌برداری کند. بهره‌برداری موفق می‌تواند به مهاجم اجازه دهد فایل‌های دلخواه را در دستگاه بخواند و بنویسد و امتیازات را از مدیر به root ارتقا دهد. برای بهره‌برداری از این آسیب‌پذیری، مهاجم نیاز به حساب مدیر دارد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCwb29733 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?bacc02de\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwb29733'    },    '166374': {        'pluginName': 'Cisco TelePresence CE Path Traversal (cisco-sa-roomos-trav-beFvCcyu) (CSCwc21962)',        'cve': 'CVE-2022-20776',        'description': 'طبق نسخه خودگزارش‌شده، نرم‌افزار Cisco TelePresence Collaboration Endpoint تحت تأثیر آسیب‌پذیری در xAPI نقطه پایانی ویدیویی Cisco TelePresence CE است که می‌تواند به یک مهاجم محلی احراز هویت‌شده اجازه دهد حملات پیمایش دایرکتوری را روی دستگاه تحت تأثیر انجام دهد. این آسیب‌پذیری به دلیل اعتبارسنجی ناکافی ورودی ارائه‌شده توسط کاربر است. یک مهاجم می‌تواند با ارسال یک درخواست دستکاری‌شده به xAPI از این آسیب‌پذیری بهره‌برداری کند. بهره‌برداری موفق می‌تواند به مهاجم اجازه دهد فایل‌های دلخواه را در دستگاه بخواند و بنویسد و امتیازات را از مدیر به root ارتقا دهد. برای بهره‌برداری از این آسیب‌پذیری، مهاجم نیاز به حساب مدیر دارد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCwc21962 ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?bacc02de\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc21962'    },    '166376': {        'pluginName': 'Cisco TelePresence CE Multiple Vulnerabilities (cisco-sa-roomos-trav-beFvCcyu)',        'cve': 'CVE-2022-20953, CVE-2022-20954, CVE-2022-20955',        'description': 'طبق نسخه خودگزارش‌شده، نرم‌افزار Cisco TelePresence Collaboration Endpoint تحت تأثیر چندین آسیب‌پذیری است: یک آسیب‌پذیری در Cisco TelePresence CE می‌تواند به یک مهاجم محلی احراز هویت‌شده اجازه دهد اطلاعات حساس را روی دستگاه تحت تأثیر مشاهده کند. این آسیب‌پذیری به دلیل تخصیص مجوزهای بیش از حد به دستورات سیستمی وجود دارد. یک مهاجم می‌تواند با ارسال یک درخواست دستکاری‌شده به دستگاه تحت تأثیر، از این آسیب‌پذیری بهره‌برداری کند. بهره‌برداری موفق می‌تواند به مهاجم اجازه دهد ضربات کلیدهای کیبورد USB متصل به دستگاه تحت تأثیر را نظارت کند (CVE-2022-20953). یک آسیب‌پذیری در CLI از Cisco TelePresence CE می‌تواند به یک مهاجم محلی احراز هویت‌شده اجازه دهد فایل‌های دلخواه را در سیستم محلی بازنویسی کند. این آسیب‌پذیری به دلیل کنترل‌های دسترسی نادرست روی فایل‌های موجود در سیستم فایل محلی است. یک مهاجم می‌تواند با قرار دادن یک پیوند سمبلیک در مکان خاصی در سیستم فایل محلی از این آسیب‌پذیری بهره‌برداری کند (CVE-2022-20954). آسیب‌پذیری مشابه دیگری در Cisco TelePresence CE وجود دارد که به یک مهاجم محلی احراز هویت‌شده اجازه می‌دهد فایل‌های دلخواه را در سیستم محلی بازنویسی کند (CVE-2022-20955). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه‌های باگ سیسکو CSCwc47215، CSCwc47220 و CSCwc47228 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?bacc02de\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc47215\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc47220\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc47228'    },    '149849': {        'pluginName': 'Cisco Telepresence CE Software Unauthorized Token Generation (cisco-sa-tp-uathracc-jWNESUfM)',        'cve': 'CVE-2020-26068',        'description': 'طبق نسخه خودگزارش‌شده، نرم‌افزار Cisco TelePresence CE تحت تأثیر آسیب‌پذیری است. یک آسیب‌پذیری در سرویس xAPI از نرم‌افزار Cisco Telepresence CE و Cisco RoomOS می‌تواند به یک مهاجم راه دور احراز هویت‌شده اجازه دهد توکن دسترسی را برای دستگاه تحت تأثیر تولید کند. این آسیب‌پذیری به دلیل مجوز دسترسی ناکافی است. یک مهاجم می‌تواند با استفاده از سرویس xAPI برای تولید یک توکن خاص از این آسیب‌پذیری بهره‌برداری کند. بهره‌برداری موفق می‌تواند به مهاجم اجازه دهد از توکن تولیدشده برای فعال کردن ویژگی‌های آزمایشی روی دستگاه که نباید برای کاربران در دسترس باشد، استفاده کند. برای اطلاعات بیشتر، شناسه‌های باگ سیسکو و مشاوره امنیتی سیسکو را ببینید.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCvu31646 ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?a5ffd57b\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvu31646'    },    '137856': {        'pluginName': 'Cisco TelePresence Collaboration Endpoint and RoomOS Software Command Injection Vulnerability (cisco-sa-tp-cmd-inj-7ZpWhvZb)',        'cve': 'CVE-2020-3336',        'description': 'طبق نسخه خودگزارش‌شده، نرم‌افزار Cisco TelePresence CE تحت تأثیر آسیب‌پذیری است. برای اطلاعات بیشتر، شناسه‌های باگ سیسکو و مشاوره امنیتی سیسکو را ببینید.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCvt94558 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?c846154b\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvt94558'    },    '153944': {        'pluginName': 'Cisco TelePresence Collaboration Endpoint DoS (cisco-sa-tpce-rmos-mem-dos-rck56tT)',        'cve': 'CVE-2021-34758',        'description': 'طبق نسخه خودگزارش‌شده، Cisco TelePresence Collaboration Endpoint تحت تأثیر آسیب‌پذیری انکار سرویس (DoS) در مدیریت حافظه است. این امکان را به یک مهاجم محلی احراز هویت‌شده می‌دهد تا یک بخش حافظه مشترک را خراب کند و باعث شرایط انکار سرویس شود. این آسیب‌پذیری به دلیل کنترل‌های دسترسی ناکافی به یک منبع حافظه مشترک است. یک مهاجم می‌تواند با خراب کردن یک بخش حافظه مشترک روی دستگاه تحت تأثیر از این آسیب‌پذیری بهره‌برداری کند. بهره‌برداری موفق می‌تواند به مهاجم اجازه دهد دستگاه را مجبور به بارگذاری مجدد کند. دستگاه پس از راه‌اندازی مجدد از خرابی بهبود می‌یابد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCvy60378 ارتقا دهید.',        'severity': '1',        'see_also': 'http://www.nessus.org/u?0c77f501\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvy60378'    },    '87673': {        'pluginName': 'VMware ESX / ESXi Multiple DoS (VMSA-2014-0001)',        'cve': 'CVE-2014-1207, CVE-2014-1208',        'description': 'هاست راه دور VMware ESX / ESXi تحت تأثیر چندین آسیب‌پذیری انکار سرویس است: یک آسیب‌پذیری انکار سرویس به دلیل نقص ارجاع اشاره‌گر NULL هنگام مدیریت ترافیک Network File Copy (NFC) وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با رهگیری و تغییر ترافیک بین هاست ESX / ESXi و کلاینت از این بهره‌برداری کند (CVE-2014-1207). یک نقص به دلیل مدیریت نادرست پورت‌های نامعتبر وجود دارد. یک مهاجم بدون احراز هویت در شبکه مجاور می‌تواند از این برای ایجاد خرابی در پردازش VMX استفاده کند و منجر به انکار سرویس جزئی شود (CVE-2014-1208).',        'solution': 'وصله مناسب را طبق مشاوره فروشنده‌ای که به نسخه‌های ESX 4.0 / 4.1 و ESXi 4.0 / 4.1 / 5.0 / 5.1 مربوط است، اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0001\nhttp://lists.vmware.com/pipermail/lists/2014/000231.html'    },    '87674': {        'pluginName': 'VMware ESX / ESXi Multiple Vulnerabilities (VMSA-2014-0002)',        'cve': 'CVE-2013-4332, CVE-2013-5211',        'description': 'هاست راه دور VMware ESX / ESXi تحت تأثیر چند آسیب‌پذیری است: شرایط سرریز عدد صحیح چندگانه در بسته glibc در فایل malloc/malloc.c وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با انتقال مقادیر بزرگ به توابع pvalloc()، valloc()، posix_memalign()، memalign()، یا aligned_alloc()، از این‌ها برای خرابی حافظه پشته استفاده کند و باعث انکار سرویس شود (CVE-2013-4332). یک آسیب‌پذیری انکار سرویس توزیع‌شده (DDoS) در دیمون NTP به دلیل مدیریت ناکافی دستور «monlist» وجود دارد. یک مهاجم راه دور می‌تواند با استفاده از یک درخواست دستکاری‌شده به یک سرور NTP تحت تأثیر، پاسخ تقویت‌شده‌ای را به هدف موردنظر حمله DDoS ایجاد کند (CVE-2013-5211).',        'solution': 'وصله مناسب را طبق مشاوره فروشنده‌ای که به نسخه‌های ESX 4.0 / 4.1 و ESXi 4.0 / 4.1 / 5.0 / 5.1 / 5.5 مربوط است، اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0002\nhttp://lists.vmware.com/pipermail/lists/2014/000281.html'    },    '87679': {        'pluginName': 'VMware ESXi Multiple DoS (VMSA-2014-0008)',        'cve': 'CVE-2013-0242, CVE-2013-1914',        'description': 'هاست ESXi راه دور تحت تأثیر چند آسیب‌پذیری انکار سرویس در کتابخانه glibc است: یک شرایط سرریز بافر در تابع extend_buffers() در فایل posix/regexec.c به دلیل عدم اعتبارسنجی مناسب ورودی کاربر هنگام مدیریت کاراکترهای چند‌بیتی در یک عبارت منظم وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از یک عبارت منظم دستکاری‌شده، حافظه را خراب کند و باعث انکار سرویس شود (CVE-2013-0242). یک شرایط سرریز بافر مبتنی بر پشته در تابع getaddrinfo() در فایل posix/getaddrinfo.c به دلیل عدم اعتبارسنجی مناسب ورودی کاربر هنگام مدیریت نتایج تبدیل دامنه وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از یک نام هاست یا آدرس IP دستکاری‌شده که تعداد زیادی نتایج تبدیل دامنه را فعال می‌کند، باعث انکار سرویس شود (CVE-2013-1914).',        'solution': 'وصله مناسب را طبق مشاوره پیشنهادی که به نسخه‌های ESXi 5.0 / 5.1 / 5.5 مربوط است، اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0008\nhttp://lists.vmware.com/pipermail/lists/2014/000282.html'    },    '87677': {        'pluginName': 'VMware ESXi Tools Guest OS Privilege Escalation (VMSA-2014-0005)',        'cve': 'CVE-2014-3793',        'description': 'هاست VMware ESXi راه دور تحت تأثیر یک آسیب‌پذیری ارتقا امتیاز است که به دلیل نقص ارجاع اشاره‌گر NULL در VMware Tools در حال اجرا روی ویندوز 8.1 است. یک مهاجم در شبکه مجاور می‌تواند از این مشکل برای کسب امتیازات ارتقا یافته در سیستم‌عامل مهمان یا ایجاد خرابی در سیستم‌عامل مهمان بهره‌برداری کند.',        'solution': 'وصله مناسب را طبق مشاوره پیشنهادی که به نسخه‌های ESXi 5.0 / 5.5 / 5.1 مربوط است، اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0005\nhttp://lists.vmware.com/pipermail/lists/2014/000247.html'    },    '87678': {        'pluginName': 'VMware ESXi Multiple OpenSSL Vulnerabilities (VMSA-2014-0006)',        'cve': 'CVE-2010-5298, CVE-2014-0198, CVE-2014-0224, CVE-2014-3470',        'description': 'هاست VMware ESXi را دور تحت تأثیر چند آسیب‌پذیری در کتابخانه شخص ثالث OpenSSL است: یک خطای استفاده پس از آزاد در تابع ssl3_read_bytes() در فایل ssl/s3_pkt.c وجود دارد که هنگام انجام خواندن دوم توسط چندین thread وقتی SSL_MODE_RELEASE_BUFFERS فعال است، رخ می‌دهد. یک مهاجم مردمی-میانی می‌تواند از این برای ارجاع به حافظه آزاد شده و تزریق داده‌های دلخواه به جریان SSL بهره‌برداری کند (CVE-2010-5298). یک نقص ارجاع اشاره‌گر NULL در تابع do_ssl3_write() در فایل ssl/s3_pkt.c به دلیل عدم مدیریت صحیح اشاره‌گر بافر در برخی فراخوانی‌های بازگشتی وقتی SSL_MODE_RELEASE_BUFFERS فعال است، وجود دارد. یک مهاجم راه دور می‌تواند با ایجاد شرایط هشدار، باعث انکار سرویس شود (CVE-2014-0198). یک نقص به دلیل عدم محدودیت مناسب در پردازش پیام‌های ChangeCipherSpec وجود دارد. یک مهاجم مردمی-میانی می‌تواند از طریق یک دست‌دهی TLS دستکاری‌شده، استفاده از کلید اصلی با طول صفر را در ارتباطات OpenSSL-to-OpenSSL اجبار کند و منجر به ربودن جلسه و افشای اطلاعات حساس شود (CVE-2014-0224). یک نقص ارجاع اشاره‌گر NULL در تابع ssl3_send_client_key_exchange() در فایل s3_clnt.c هنگام استفاده از مجموعه رمزنگاری ECDH ناشناس، به یک مهاجم راه دور اجازه می‌دهد باعث انکار سرویس شود (CVE-2014-3470).',        'solution': 'وصله مناسب را طبق مشاوره پیشنهادی که به نسخه‌های ESXi 5.0 / 5.1 / 5.5 مربوط است، اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0006\nhttp://lists.vmware.com/pipermail/lists/2014/000276.html'    },    '87681': {        'pluginName': 'VMware ESXi Multiple Vulnerabilities (VMSA-2014-0012)',        'cve': 'CVE-2013-1752, CVE-2013-2877, CVE-2013-4238, CVE-2014-0015, CVE-2014-0138, CVE-2014-0191',        'description': 'هاست VMware ESXi راه دور تحت تأثیر چند آسیب‌پذیری است: چند آسیب‌پذیری انکار سرویس در تابع _read_status() پایتون در کتابخانه httplib و تابع readline() در کتابخانه‌های smtplib، ftplib، nntplib، imaplib و poplib وجود دارد. یک مهاجم راه دور می‌تواند از این آسیب‌پذیری‌ها برای خرابی ماژول بهره‌برداری کند (CVE-2013-1752). یک خطای خواندن خارج از محدوده در فایل parser.c در کتابخانه libxml2 به دلیل عدم بررسی صحیح حالت XML_PARSER_EOF وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از طریق یک سند دستکاری‌شده که به‌طور ناگهانی پایان می‌یابد، باعث انکار سرویس شود (CVE-2013-2877). یک آسیب‌پذیری جاسازی در ماژول SSL پایتون در تابع ssl.match_hostname() به دلیل مدیریت ناکافی کاراکتر NULL (\'0\') در نام دامنه در فیلد Subject Alternative Name یک گواهی X.509 وجود دارد. یک مهاجم مردمی-میانی می‌تواند از طریق یک گواهی دستکاری‌شده صادر شده توسط یک مرجع معتبر، سرورهای SSL دلخواه را جاسازی کند (CVE-2013-4238). cURL و libcurl تحت تأثیر نقص مرتبط با استفاده مجدد از اتصالات NTLM هنگامی که بیش از یک روش احراز هویت فعال است، قرار دارند. یک مهاجم راه دور بدون احراز هویت می‌تواند از طریق یک درخواست دستکاری‌شده، اتصال برقرار کند و هویت کاربران دیگر را جعل کند (CVE-2014-0015). پیکربندی پیش‌فرض در cURL و libcurl اتصالات SCP، SFTP، POP3، POP3S، IMAP، IMAPS، SMTP، SMTPS، LDAP و LDAPS را بازاستفاده می‌کند. یک مهاجم راه دور می‌تواند از طریق یک درخواست دستکاری‌شده، اتصال برقرار کند و هویت کاربران دیگر را جعل کند (CVE-2014-0138). یک نقص در تابع xmlParserHandlePEReference() در فایل parser.c در libxml2 به دلیل بارگذاری موجودیت‌های خارجی صرف‌نظر از فعال بودن جایگزینی یا اعتبارسنجی موجودیت، منجر به مصرف منابع و انکار سرویس می‌شود (CVE-2014-0191).',        'solution': 'وصله مناسب را طبق مشاوره پیشنهادی که به نسخه‌های ESXi 5.0 / 5.۱ / 5.۵ مربوط است، اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0012\nhttp://lists.vmware.com/pipermail/lists/2014/000287.html'    },    '92949': {        'pluginName': 'ESXi 5.0 / 5.1 / 5.0 / 6.0 Multiple Vulnerabilities (VMSA-2016-0010) (remote check)',        'cve': 'CVE-2016-5330, CVE-2016-5331',        'description': 'هاست VMware ESXi نسخه 5.0، 5.۱، 5.۵ یا 6.0 است و فاقد وصله امنیتی است. بنابراین، تحت تأثیر چند آسیب‌پذیری است: یک آسیب‌پذیری اجرای کد دلخواه در ویژگی اشتراک‌های مشترک (HGFS) به دلیل بارگذاری نادرست فایل‌های کتابخانه دینامیک (DLL) از مسیرهای ناامن، از جمله دایرکتوری کاری فعلی که ممکن است تحت کنترل کاربر نباشد، وجود دارد. یک مهاجم می‌تواند با قرار دادن یک DLL مخرب در مسیر یا باقانع کردن کاربر به باز کردن فایل روی اشتراک شبکه، کد دلخواه را در زمینه کاربر فعلی تزریق و اجرا کند (CVE-2016-5330). یک آسیب‌پذیری تزریق هدر HTTP به دلیل تطهیر نامناسب ورودی ارائه‌شده توسط کاربر وجود دارد. یک مهاجم می‌تواند از این برای تزریق هدرهای HTTP دلخواه و انجام حملات تقسیم پاسخ HTTP بهره‌برداری کند (CVE-2016-5331).',        'solution': 'وصله مناسب را طبق مشاوره ذکر شده اعمال کنید. توجه داشته باشید که VMware Tools روی مهمان‌های مبتنی بر ویندوز که از ویژگی اشتراک‌های مشترک (HGFS) استفاده می‌کنند، نیز باید به‌روزرسانی شود تا CVE-2016-5330 را به‌طور کامل برطرف کند.',        'severity': '3',        'see_also': 'http://www.vmware.com/security/advisories/VMSA-2016-0010.html\nhttp://kb.vmware.com/kb/2142193\nhttp://kb.vmware.com/kb/2143976\nhttp://kb.vmware.com/kb/2141429\nhttp://kb.vmware.com/kb/2144359'    },        '70886': {        'pluginName': 'ESXi 5.1 < Build 1063671 آسیب‌پذیری‌های متعدد (بررسی از راه دور)',        'cve': 'CVE-2009-5029, CVE-2009-5064, CVE-2010-0830, CVE-2011-1089, CVE-2011-1202, CVE-2011-3102, CVE-2011-3970, CVE-2011-4609, CVE-2012-0864, CVE-2012-2807, CVE-2012-2825, CVE-2012-2870, CVE-2012-2871, CVE-2012-3404, CVE-2012-3405, CVE-2012-3406, CVE-2012-3480, CVE-2012-5134, CVE-2013-5973',        'description': 'هاست VMware ESXi 5.1 راه دور تحت تأثیر آسیب‌پذیری‌های امنیتی زیر است:\n\n- یک شرایط سرریز عدد صحیح در کتابخانه glibc در تابع __tzfile_read() وجود دارد که امکان انکار سرویس یا اجرای کد دلخواه را فراهم می‌کند (CVE-2009-5029).\n\n- خطایی در کتابخانه glibc مرتبط با لودرهای تغییر یافته و بررسی‌های \'LD_TRACE_LOADED_OBJECTS\' وجود دارد که امکان اجرای کد دلخواه را فراهم می‌کند. این موضوع توسط خالقان glibc مورد مناقشه است (CVE-2009-5064).\n\n- خطای نشانه‌گذاری عدد صحیح در تابع elf_get_dynamic_info() در فایل elf/dynamic-link.h وجود دارد که امکان اجرای کد دلخواه را فراهم می‌کند (CVE-2010-0830).\n\n- خطایی در کتابخانه glibc در تابع addmntent() وجود دارد که امکان خرابی فایل \'/etc/mtab\' را فراهم می‌کند (CVE-2011-1089).\n\n- خطایی در کتابخانه libxslt در تابع xsltGenerateIdFunction() وجود دارد که امکان افشای اطلاعات حساس را فراهم می‌کند (CVE-2011-1202).\n\n- یک شرایط سرریز یک‌بایتی در تابع xmlXPtrEvalXPtrPart() به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از این طریق، با استفاده از یک فایل XML دستکاری‌شده، باعث شرایط انکار سرویس یا اجرای کد دلخواه شود (CVE-2011-3102).\n\n- خطای خواندن خارج از محدوده در کتابخانه libxslt در تابع xsltCompilePatternInternal() وجود دارد که امکان انکار سرویس را فراهم می‌کند (CVE-2011-3970).\n\n- خطایی در کتابخانه glibc در تابع svc_run() وجود دارد که امکان انکار سرویس را فراهم می‌کند (CVE-2011-4609).\n\n- خطای سرریز در کتابخانه glibc در تابع printf() مرتبط با تجزیه \'nargs\' وجود دارد که امکان اجرای کد دلخواه را فراهم می‌کند (CVE-2012-0864).\n\n- شرایط سرریز عدد صحیح متعدد به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر هنگام مدیریت رشته‌های بیش از حد طولانی وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از این طریق، با استفاده از یک فایل XML دستکاری‌شده، باعث شرایط انکار سرویس یا اجرای کد دلخواه شود (CVE-2012-2807).\n\n- خطاهای سردرگمی نوع متعدد در ماکرو \'IS_XSLT_ELEM\' و تابع xsltApplyTemplates() وجود دارد که امکان انکار سرویس یا افشای اطلاعات حساس را فراهم می‌کند (CVE-2012-2825, CVE-2012-2871).\n\n- خطای استفاده پس از آزاد در کتابخانه libxslt در تابع xsltGenerateIdFunction() وجود دارد که امکان انکار سرویس یا اجرای کد دلخواه را فراهم می‌کند (CVE-2012-2870).\n\n- خطاهای قالب رشته‌ای متعدد در glibc وجود دارد که امکان اجرای کد دلخواه را فراهم می‌کند (CVE-2012-3404, CVE-2012-3405, CVE-2012-3406).\n\n- خطاهای سرریز متعدد در توابع glibc شامل strtod()، strtof()، strtold() و strtod_l() وجود دارد که امکان اجرای کد دلخواه را فراهم می‌کند (CVE-2012-3480).\n\n- یک شرایط زیرجریان مبتنی بر پشته در کتابخانه libxml2 به دلیل تجزیه نادرست رشته‌هایی که حاوی فضای مورد انتظار نیستند، وجود دارد. یک مهاجم راه دور می‌تواند از این طریق، با استفاده از یک سند XML دستکاری‌شده، باعث شرایط انکار سرویس یا اجرای کد دلخواه شود (CVE-2012-5134).\n\n- آسیب‌پذیری تغییر فایل دلخواه به دلیل مدیریت نادرست برخی توصیف‌گرهای فایل ماشین مجازی. یک مهاجم محلی می‌تواند از این برای خواندن یا تغییر فایل‌های دلخواه بهره‌برداری کند (CVE-2013-5973).',        'solution': 'وصله ESXi510-201304101-SG را اعمال کنید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?cdcb8713\nhttps://www.vmware.com/security/advisories/VMSA-2012-0018.html\nhttps://www.vmware.com/security/advisories/VMSA-2013-0014.html\nhttps://www.vmware.com/security/advisories/VMSA-2013-0004.html\nhttps://www.vmware.com/security/advisories/VMSA-2013-0001.html'    },    '71773': {        'pluginName': 'ESXi 5.1 < Build 1312873 ارتقا امتیاز توصیف‌گرهای فایل (بررسی از راه دور)',        'cve': 'CVE-2013-5973',        'description': 'هاست VMware ESXi 5.1 راه دور تحت تأثیر خطایی در مدیریت برخی توصیف‌گرهای فایل ماشین مجازی است. این می‌تواند به یک کاربر بدون امتیاز با دسترسی \'Add Existing Disk\' اجازه دهد دسترسی خواندن و نوشتن به فایل‌های دلخواه را به دست آورد، که ممکن است پس از راه‌اندازی مجدد هاست منجر به اجرای کد دلخواه شود.',        'solution': 'وصله ESXi510-201310101-SG را اعمال کنید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?a0c81b42'    },    '72037': {        'pluginName': 'ESXi 5.1 < Build 1483097 آسیب‌پذیری‌های متعدد (بررسی از راه دور)',        'cve': 'CVE-2013-0166, CVE-2013-0169, CVE-2013-0338, CVE-2014-1207, CVE-2014-1208',        'description': 'هاست VMware ESXi 5.1 راه دور تحت تأثیر آسیب‌پذیری‌های زیر است:\n\n- آسیب‌پذیری انکار سرویس در کتابخانه OpenSSL همراه هنگام مدیریت تأیید پاسخ OCSP وجود دارد. یک مهاجم راه دور می‌تواند از این برای خرابی برنامه بهره‌برداری کند (CVE-2013-0166).\n\n- خطایی مرتبط با پروتکل‌های SSL/TLS/DTLS، رمزنگاری حالت CBC و زمان پاسخ وجود دارد. یک مهاجم می‌تواند از طریق حملات زمانی محتوای متن ساده ترافیک رمزنگاری‌شده را به دست آورد (CVE-2013-0169).\n\n- خطایی در کتابخانه libxml2 مرتبط با گسترش موجودیت‌های داخلی XML وجود دارد که می‌تواند حملات انکار سرویس را امکان‌پذیر کند (CVE-2013-0338).\n\n- نقص ارجاع اشاره‌گر NULL در مدیریت ترافیک Network File Copy (NFC) وجود دارد. یک مهاجم می‌تواند با رهگیری و تغییر ترافیک NFC، باعث شرایط انکار سرویس شود (CVE-2014-1207).\n\n- آسیب‌پذیری انکار سرویس در مدیریت پورت‌های نامعتبر وجود دارد که می‌تواند به یک کاربر مهمان اجازه دهد فرآیند VMX را خراب کند (CVE-2014-1208).',        'solution': 'وصله ESXi510-201401101-SG را اعمال کنید.',        'severity': '1',        'see_also': 'http://www.nessus.org/u?a47445a3\nhttps://www.vmware.com/security/advisories/VMSA-2013-0009.html\nhttps://www.vmware.com/security/advisories/VMSA-2014-0001.html'    },    '81084': {        'pluginName': 'ESXi 5.1 < Build 1743201 آسیب‌پذیری‌های متعدد (بررسی از راه دور)',        'cve': 'CVE-2013-5211, CVE-2014-8370, CVE-2015-1044',        'description': 'هاست VMware ESXi راه دور نسخه 5.1 قبل از بیلد 1743201 است. بنابراین، تحت تأثیر آسیب‌پذیری‌های متعدد است:\n\n- نقصی در ویژگی monlist در NTP وجود دارد. یک مهاجم راه دور می‌تواند با استفاده از یک بسته دستکاری‌شده برای بارگذاری تابع پرس‌وجو در monlist، حمله انکار سرویس توزیع‌شده را انجام دهد (CVE-2013-5211).\n\n- آسیب‌پذیری ارتقا امتیاز نامشخص وجود دارد که به مهاجم اجازه می‌دهد امتیازات سیستم‌عامل هاست را به دست آورد یا با تغییر یک فایل پیکربندی، باعث شرایط انکار سرویس شود (CVE-2014-8370).\n\n- نقصی در فرآیند احراز هویت VMware (vmware-authd) به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر وجود دارد. یک مهاجم راه دور می‌تواند از این برای ایجاد شرایط انکار سرویس بهره‌برداری کند (CVE-2015-1044).',        'solution': 'وصله ESXi510-201404001 را برای ESXi 5.1 اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0002.html\nhttps://www.vmware.com/security/advisories/VMSA-2015-0001.html\nhttp://www.nessus.org/u?857fe9d2'    },    '76203': {        'pluginName': 'ESXi 5.1 < Build 1900470 آسیب‌پذیری‌های متعدد کتابخانه OpenSSL (بررسی از راه دور)',        'cve': 'CVE-2010-5298, CVE-2014-0198, CVE-2014-0224, CVE-2014-3470',        'description': 'هاست VMware ESXi راه دور نسخه 5.1 قبل از بیلد 1900470 است. بنابراین، تحت تأثیر آسیب‌پذیری‌های زیر در کتابخانه OpenSSL است:\n\n- خطایی در تابع \'ssl3_read_bytes\' وجود دارد که می‌تواند امکان تزریق داده به جلسات دیگر یا حملات انکار سرویس را فراهم کند. این مشکل تنها در صورتی قابل بهره‌برداری است که \'SSL_MODE_RELEASE_BUFFERS\' فعال باشد (CVE-2010-5298).\n\n- خطایی در تابع \'do_ssl3_write\' وجود دارد که می‌تواند منجر به ارجاع اشاره‌گر NULL و حملات انکار سرویس شود. این مشکل تنها در صورتی قابل بهره‌برداری است که \'SSL_MODE_RELEASE_BUFFERS\' فعال باشد (CVE-2014-0198).\n\n- خطای نامشخصی وجود دارد که می‌تواند به مهاجم اجازه دهد استفاده از مواد کلیدی ضعیف را ایجاد کند و منجر به حملات مردمی-میانی ساده‌تر شود (CVE-2014-0224).\n\n- خطای نامشخصی مرتبط با مجموعه‌های رمزنگاری ECDH ناشناس وجود دارد که می‌تواند حملات انکار سرویس را امکان‌پذیر کند. این مشکل تنها کلاینت‌های TLS OpenSSL را تحت تأثیر قرار می‌دهد (CVE-2014-3470).',        'solution': 'وصله ESXi510-201406401-SG را برای ESXi 5.1 اعمال کنید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?c3440b63\nhttps://www.openssl.org/news/secadv/20140605.txt'    },    '80037': {        'pluginName': 'ESXi 5.1 < Build 2323231 آسیب‌پذیری‌های متعدد کتابخانه glibc (بررسی از راه دور)',        'cve': 'CVE-2013-0242, CVE-2013-1914',        'description': 'هاست VMware ESXi راه دور نسخه 5.1 قبل از بیلد 2323231 است. بنابراین، تحت تأثیر آسیب‌پذیری‌های زیر در کتابخانه glibc است:\n\n- نقص سرریز بافر در تابع \'extend_buffers\' در فایل \'posix/regexec.c\' به دلیل اعتبارسنجی نادرست ورودی کاربر وجود دارد. یک مهاجم راه دور با استفاده از یک عبارت دستکاری‌شده می‌تواند باعث انکار سرویس شود (CVE-2013-0242).\n\n- نقص سرریز بافر در تابع \'getaddrinfo\' در فایل \'/sysdeps/posix/getaddrinfo.c\' به دلیل اعتبارسنجی نادرست ورودی کاربر وجود دارد. یک مهاجم راه دور می‌تواند با ایجاد تعداد زیادی تبدیل دامنه، باعث انکار سرویس شود (CVE-2013-1914).',        'solution': 'وصله ESXi510-201412101-SG را برای ESXi 5.1 اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0008.html'    },    '79862': {        'pluginName': 'ESXi 5.1 < Build 2323236 آسیب‌پذیری‌های متعدد کتابخانه‌های شخص ثالث (بررسی از راه دور) (BEAST)',        'cve': 'CVE-2011-3389, CVE-2012-0845, CVE-2012-0876, CVE-2012-1150, CVE-2013-0242, CVE-2013-1752, CVE-2013-1914, CVE-2013-2877, CVE-2013-4238, CVE-2013-4332, CVE-2014-0015, CVE-2014-0138, CVE-2014-0191',        'description': 'هاست VMware ESXi راه دور نسخه 5.1 قبل از بیلد 2323236 است. بنابراین، تحت تأثیر آسیب‌پذیری‌های زیر در کتابخانه‌های شخص ثالث همراه است:\n\n- آسیب‌پذیری‌های متعدد در کتابخانه پایتون همراه (CVE-2011-3389, CVE-2012-0845, CVE-2012-0876, CVE-2012-1150, CVE-2013-1752, CVE-2013-4238).\n\n- آسیب‌پذیری‌های متعدد در کتابخانه GNU C (glibc) همراه (CVE-2013-0242, CVE-2013-1914, CVE-2013-4332).\n\n- آسیب‌پذیری‌های متعدد در کتابخانه تجزیه XML (libxml2) همراه (CVE-2013-2877, CVE-2014-0191).\n\n- آسیب‌پذیری‌های متعدد در کتابخانه cURL (libcurl) همراه (CVE-2014-0015, CVE-2014-0138).',        'solution': 'وصله ESXi510-201412101-SG را برای ESXi 5.1 اعمال کنید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?5994bfcf\nhttps://www.vmware.com/security/advisories/VMSA-2014-0008.html\nhttps://www.vmware.com/security/advisories/VMSA-2014-0012.html'    },    '86946': {        'pluginName': 'VMware ESXi 5.1 < Build 3021178 اجرای کد از راه دور OpenSLP (VMSA-2015-0007)',        'cve': 'CVE-2015-1047, CVE-2015-2342, CVE-2015-5177',        'description': 'هاست VMware ESXi راه دور نسخه 5.1 قبل از بیلد 3021178 است. بنابراین، تحت تأثیر آسیب‌پذیری اجرای کد از راه دور به دلیل خطای آزاد-دوبله در تابع SLPDProcessMessage() در OpenSLP است. یک مهاجم راه دور بدون احراز هویت می‌تواند از این طریق، با یک بسته دستکاری‌شده، کد دلخواه را اجرا کند یا باعث شرایط انکار سرویس شود.',        'solution': 'وصله ESXi510-201510101-SG را برای ESXi 5.1 اعمال کنید.',        'severity': '3',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2015-0007.html\nhttps://www.zerodayinitiative.com/advisories/ZDI-15-455/'    },    '70887': {        'pluginName': 'ESXi 5.1 < Build 1142907 انکار سرویس ترافیک NFC (بررسی از راه دور)',        'cve': 'CVE-2013-1661',        'description': 'هاست VMware ESXi 5.1 راه دور تحت تأثیر خطای نامشخص مرتبط با مدیریت ترافیک Network File Copy (NFC) است که می‌تواند حملات انکار سرویس را امکان‌پذیر کند.',        'solution': 'وصله ESXi510-201307101-SG را اعمال کنید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?ae86d75d\nhttps://www.vmware.com/security/advisories/VMSA-2013-0011.html'    },    '87941': {        'pluginName': 'ESXi 5.1 < Build 3070626 ارتقا امتیاز عابر در اشتراک‌های مشترک (HGFS) (VMSA-2016-0001) (بررسی از راه دور)',        'cve': 'CVE-2015-6933',        'description': 'هاست VMware ESXi 5.1 راه دور قبل از بیلد 3070626 است. بنابراین، تحت تأثیر آسیب‌پذیری ارتقا امتیاز عابر در ویژگی اشتراک‌های مشترک (HGFS) به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر است. یک مهاجم محلی می‌تواند از این برای خرابی حافظه بهره‌برداری کند و منجر به ارتقا امتیازات شود.',        'solution': 'وصله ESXi510-201510102-SG را طبق نظر فروشنده اعمال کنید.\n\nتوجه داشته باشید که VMware Tools در هر گونه مهمان مبتنی بر ویندوز که از ویژگی اشتراک‌های مشترک (HGFS) استفاده می‌کنند، نیز باید به‌روزرسانی شود تا آسیب‌پذیری را به‌طور کامل برطرف کند.',        'severity': '2',        'see_also': 'http://www.vmware.com/security/advisories/VMSA-2016-0001.html\nhttp://www.nessus.org/u?c276b94f\nhttp://www.nessus.org/u?4cf0502f'    },    '70888': {        'pluginName': 'ESXi 5.1 < Build 911593 آسیب‌پذیری‌های متعدد (بررسی از راه دور)',        'cve': 'CVE-2011-3048, CVE-2013-1406, CVE-2013-1659',        'description': 'هاست VMware ESXi 5.1 راه دور تحت تأثیر آسیب‌پذیری‌های امنیتی زیر است:\n\n- خطای اعتبارسنجی ورودی در تابع \'png_set_text_2\' در کتابخانه libpng وجود دارد که می‌تواند منجر به خرابی حافظه و اجرای کد دلخواه شود (CVE-2011-3048).\n\n- آسیب‌پذیری ارتقا امتیاز در رابط ارتباطی ماشین مجازی (VMCI) وجود دارد. یک مهاجم محلی می‌تواند از این طریق، با استفاده از کد کنترل، حافظه تخصیص‌یافته را تغییر دهد و منجر به ارتقا امتیازات شود (CVE-2013-1406).\n\n- خطایی مرتبط با مدیریت Network File Copy (NFC) وجود دارد که می‌تواند حملات انکار سرویس یا اجرای کد دلخواه را امکان‌پذیر کند (CVE-2013-1659).',        'solution': 'وصله ESXi510-201212001-SG را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?7be12280\nhttp://www.vmware.com/security/advisories/VMSA-2013-0002.html\nhttps://www.vmware.com/security/advisories/VMSA-2013-0003.html'    },    '161363': {        'pluginName': 'نرم‌افزار Cisco IOS خدمات وب انکار سرویس (cisco-sa-http-dos-svOdkdBS)',        'cve': 'CVE-2022-20697',        'description': 'طبق نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری انکار سرویس به دلیل مدیریت نادرست منابع در کد سرور HTTP است. یک مهاجم راه دور احراز هویت‌شده می‌تواند با ارسال تعداد زیادی درخواست HTTP به دستگاه تحت تأثیر، باعث بارگذاری مجدد دستگاه و شرایط انکار سرویس شود.\n\nبرای اطلاعات بیشتر، شناسه باگ سیسکو و مشاوره امنیتی سیسکو را ببینید.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCvx42406 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?1a1d2a6d\nhttps://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74561\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvx42406'    },        '155733': {        'pluginName': 'نرم‌افزار Cisco IOS ویژگی AutoReconnect IKEv2 انکار سرویس (cisco-sa-ikev2-ebFrwMPr)',        'cve': 'CVE-2021-1620',        'description': 'طبق نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر آسیب‌پذیری انکار سرویس (DoS) در ویژگی AutoReconnect خود است. یک مهاجم راه دور احراز هویت‌شده می‌تواند با تخلیه آدرس‌های IP آزاد از استخر محلی تخصیص‌یافته، باعث شرایط انکار سرویس شود.\n\nبرای اطلاعات بیشتر، شناسه‌های Cisco BID و مشاوره امنیتی سیسکو را ببینید.\n\nتوجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCvw25564 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?0ab6fc3e\nhttp://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74581\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvw25564'    },    '207787': {        'pluginName': 'نرم‌افزار Cisco IOS رابط کاربری وب XSRF (cisco-sa-ios-webui-HfwnRgk)',        'cve': 'CVE-2024-20414',        'description': 'طبق نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر یک آسیب‌پذیری است.\n\n- آسیب‌پذیری در ویژگی رابط کاربری وب نرم‌افزار Cisco IOS و Cisco IOS XE می‌تواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد حمله جعل درخواست بین‌سایتی (CSRF) را از طریق رابط کاربری وب انجام دهد. این آسیب‌پذیری به دلیل پذیرش نادرست تغییرات پیکربندی از طریق روش HTTP GET است. یک مهاجم می‌تواند با فریب یک مدیر احراز هویت‌شده برای دنبال کردن یک لینک دستکاری‌شده، از این آسیب‌پذیری بهره‌برداری کند. بهره‌برداری موفق می‌تواند به مهاجم اجازه دهد پیکربندی دستگاه تحت تأثیر را تغییر دهد (CVE-2024-20414).\n\nبرای اطلاعات بیشتر، شناسه‌های Cisco BID و مشاوره امنیتی سیسکو را ببینید.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه‌های باگ سیسکو CSCwi59624 و CSCwi59625 ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?15ee0ec4\nhttp://www.nessus.org/u?e0341eea\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwi59624\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwi59625'    },    '193269': {        'pluginName': 'نرم‌افزار Cisco IOS پروتکل جداسازی شناسه مکان انکار سرویس (cisco-sa-lisp-3gYXs3qP)',        'cve': 'CVE-2024-20311',        'description': 'طبق نسخه خودگزارش‌شده، Cisco IOS تحت تأثیر یک آسیب‌پذیری است.\n\n- آسیب‌پذیری در ویژگی پروتکل جداسازی شناسه مکان (LISP) نرم‌افزار Cisco IOS و Cisco IOS XE می‌تواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد دستگاه تحت تأثیر را مجبور به بارگذاری مجدد کند. این آسیب‌پذیری به دلیل مدیریت نادرست بسته‌های LISP است. یک مهاجم می‌تواند با ارسال یک بسته LISP دستکاری‌شده به دستگاه تحت تأثیر، از این آسیب‌پذیری بهره‌برداری کند. بهره‌برداری موفق می‌تواند به مهاجم اجازه دهد دستگاه را مجبور به بارگذاری مجدد کند و باعث شرایط انکار سرویس (DoS) شود. توجه: این آسیب‌پذیری می‌تواند از طریق انتقال IPv4 یا IPv6 بهره‌برداری شود (CVE-2024-20311).\n\nبرای اطلاعات بیشتر، شناسه‌های Cisco BID و مشاوره امنیتی سیسکو را ببینید.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCwf36266 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?a1b2c681\nhttp://www.nessus.org/u?a1da659d\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCwf36266'    },    '49022': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری انکار سرویس زیرساخت انتقال MPLS - سیسکو',        'cve': 'CVE-2008-3804',        'description': 'نرم‌افزار Cisco IOS زیرساخت انتقال چندپروتکله‌ای برچسب‌گذاری (MPLS) (MFI) در برابر حمله انکار سرویس (DoS) از بسته‌های دستکاری‌شده خاص آسیب‌پذیر است. تنها MFI تحت تأثیر این آسیب‌پذیری قرار دارد. پیاده‌سازی قدیمی پایگاه اطلاعات انتقال برچسب (LFIB)، که توسط MFI جایگزین شده، تحت تأثیر نیست.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20080924-mfi را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?d19523c4\nhttp://www.nessus.org/u?24c66685'    },    '49030': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری سوکت‌های IP در چندین ویژگی',        'cve': 'CVE-2009-0630',        'description': 'آسیب‌پذیری در مدیریت سوکت‌های IP می‌تواند دستگاه‌ها را در برابر حمله انکار سرویس آسیب‌پذیر کند، زمانی که هر یک از چندین ویژگی نرم‌افزار Cisco IOS فعال باشد. دنباله‌ای از بسته‌های TCP/IP دستکاری‌شده خاص می‌تواند نتایج مختلفی ایجاد کند.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند.\n\nچندین استراتژی کاهش تأثیر در بخش "راه‌حل‌های موقت" این مشاوره ذکر شده است.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20090325-ip را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?e1948082\nhttp://www.nessus.org/u?feed421a'    },    '49034': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری دنباله TCP دستکاری‌شده در چندین ویژگی - سیسکو',        'cve': 'CVE-2009-0629',        'description': 'نرم‌افزار Cisco IOS حاوی آسیب‌پذیری در چندین ویژگی است که می‌تواند به مهاجم اجازه دهد شرایط انکار سرویس (DoS) را در دستگاه تحت تأثیر ایجاد کند. دنباله‌ای از بسته‌های TCP دستکاری‌شده می‌تواند دستگاه آسیب‌پذیر را مجبور به بارگذاری مجدد کند.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند.\n\nچندین استراتژی کاهش تأثیر در بخش راه‌حل‌های موقت این مشاوره ذکر شده است.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20090325-tcp را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?eaad7e63\nhttp://www.nessus.org/u?b8d7201c'    },    '49038': {        'pluginName': 'آسیب‌پذیری‌های انکار سرویس دستکاری حالت TCP در چندین محصول سیسکو - سیسکو',        'cve': 'CVE-2008-4609, CVE-2009-0627',        'description': 'چندین محصول سیسکو تحت تأثیر آسیب‌پذیری‌های انکار سرویس (DoS) هستند که حالت اتصالات پروتکل کنترل انتقال (TCP) را دستکاری می‌کنند. با دستکاری حالت یک اتصال TCP، یک مهاجم می‌تواند اتصال TCP را مجبور به باقی ماندن در حالت طولانی‌مدت، احتمالاً به‌صورت نامحدود کند. اگر تعداد کافی اتصالات TCP به حالت طولانی‌مدت یا نامحدود مجبور شوند، منابع سیستم تحت حمله ممکن است مصرف شود و از پذیرش اتصالات TCP جدید جلوگیری شود. در برخی موارد، راه‌اندازی مجدد سیستم ممکن است برای بازیابی عملکرد عادی سیستم لازم باشد. برای بهره‌برداری از این آسیب‌پذیری‌ها، مهاجم باید بتواند دست‌دهی سه‌گانه TCP را با یک سیستم آسیب‌پذیر کامل کند.\n\nعلاوه بر این آسیب‌پذیری‌ها، دستگاه‌های Cisco Nexus 5000 حاوی آسیب‌پذیری انکار سرویس TCP هستند که ممکن است منجر به خرابی سیستم شود. این آسیب‌پذیری اضافی در نتیجه آزمایش آسیب‌پذیری‌های دستکاری حالت TCP کشف شد.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان برای دانلود از وب‌سایت سیسکو منتشر کرده که این آسیب‌پذیری‌ها را برطرف می‌کند. راه‌حل‌های موقتی که این آسیب‌پذیری‌ها را کاهش می‌دهند در دسترس هستند.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20090908-tcp24 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.cert.fi/haavoittuvuudet/2008/tcp-vulnerabilities.html\nhttp://www.nessus.org/u?8112f767\nhttp://www.nessus.org/u?50df1ea3'    },    '49035': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری بسته UDP دستکاری‌شده در چندین ویژگی - سیسکو',        'cve': 'CVE-2009-0631',        'description': 'چندین ویژگی در نرم‌افزار Cisco IOS تحت تأثیر آسیب‌پذیری بسته UDP دستکاری‌شده قرار دارند. اگر هر یک از ویژگی‌های تحت تأثیر فعال باشد، حمله موفق منجر به مسدود شدن صف ورودی در رابط ورودی خواهد شد. تنها بسته‌های UDP دستکاری‌شده که به دستگاه مقصد هستند می‌توانند رابط را مسدود کنند. ترافیک عبوری رابط را مسدود نخواهد کرد.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند و راه‌حل‌های موقتی که این آسیب‌پذیری را کاهش می‌دهند در دسترس هستند.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20090325-udp را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?da6b0147\nhttp://www.nessus.org/u?36197025'    },    '49040': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری پروکسی احراز هویت - سیسکو',        'cve': 'CVE-2009-2863',        'description': 'نرم‌افزار Cisco IOS که با پروکسی احراز هویت برای HTTP(S)، احراز هویت وب یا ویژگی رضایت پیکربندی شده است، حاوی آسیب‌پذیری است که ممکن است به یک جلسه بدون احراز هویت اجازه دهد سرور پروکسی احراز هویت یا صفحه وب رضایت را دور بزند.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند.\n\nهیچ راه‌حل موقتی برای کاهش این آسیب‌پذیری وجود ندارد.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20090923-auth-proxy را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?8dd0851e\nhttp://www.nessus.org/u?5b837e9f'    },    '49048': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری تونل‌ها - سیسکو',        'cve': 'CVE-2009-2872, CVE-2009-2873',        'description': 'دستگاه‌های سیسکو که نسخه‌های تحت تأثیر نرم‌افزار Cisco IOS را اجرا می‌کنند، در صورت پیکربندی برای تونل‌های IP و Cisco Express Forwarding، در برابر حمله انکار سرویس (DoS) آسیب‌پذیر هستند.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20090923-tunnels را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?e98e0949\nhttp://www.nessus.org/u?b5e695a6'    },    '49052': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری بسته برچسب‌گذاری چندپروتکله‌ای (cisco-sa-20100324-ldp)',        'cve': 'CVE-2010-0576',        'description': 'دستگاهی که نرم‌افزار Cisco IOS، Cisco IOS XE یا Cisco IOS XR را اجرا می‌کند، در صورت پیکربندی برای برچسب‌گذاری چندپروتکله‌ای (MPLS) و پشتیبانی از پروتکل توزیع برچسب (LDP)، در برابر شرایط انکار سرویس (DoS) از راه دور آسیب‌پذیر است. یک بسته UDP LDP دستکاری‌شده می‌تواند باعث بارگذاری مجدد دستگاهی شود که نرم‌افزار Cisco IOS یا Cisco IOS XE را اجرا می‌کند. در دستگاه‌هایی که نسخه‌های تحت تأثیر نرم‌افزار Cisco IOS XR را اجرا می‌کنند، چنین بسته‌هایی می‌توانند فرآیند mpls_ldp را مجدداً راه‌اندازی کنند. سیستمی که با پروتکل LDP یا پروتکل توزیع برچسب (TDP) پیکربندی شده باشد، آسیب‌پذیر است.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند. راه‌حل‌های موقتی که این آسیب‌پذیری را کاهش می‌دهند در دسترس هستند.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20100324-ldp را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?1d8fad9b'    },    '58570': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری دور زدن امنیت دستور (cisco-sa-20120328-pai)',        'cve': 'CVE-2012-0384',        'description': 'طبق نسخه خودگزارش‌شده و پیکربندی، نرم‌افزار Cisco IOS که روی دستگاه راه دور اجرا می‌شود، تحت تأثیر آسیب‌پذیری دور زدن امنیت در ویژگی احراز هویت، مجوز و حسابداری (AAA) است. یک مهاجم راه دور احراز هویت‌شده می‌تواند از طریق یک جلسه HTTP یا HTTPS، با دور زدن محدودیت‌های دسترسی، هر دستور IOS پیکربندی‌شده برای سطح مجوز را اجرا کند. این آسیب‌پذیری نیازمند فعال بودن سرور HTTP یا HTTPS روی دستگاه Cisco IOS است.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20120328-pai را اعمال کنید. به‌طور جایگزین، سرور HTTP می‌تواند به‌عنوان راه‌حل موقت غیرفعال شود.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?1e254f1e'    },    '58568': {        'pluginName': 'نرم‌افزار Cisco IOS پروتکل کشف منبع چندپخشی انکار سرویس (cisco-sa-20120328-msdp)',        'cve': 'CVE-2012-0382',        'description': 'طبق شماره نسخه خودگزارش‌شده، دستگاه Cisco IOS راه دور تحت تأثیر آسیب‌پذیری انکار سرویس در پیاده‌سازی پروتکل کشف منبع چندپخشی (MSDP) است. یک مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از یک بسته MSDP حاوی داده‌های IGMP کپسوله‌شده، باعث بارگذاری مجدد دستگاه شود.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20120328-msdp ارتقا دهید. به‌طور جایگزین، راه‌حل‌های موقتی شرح داده شده در مشاوره فروشنده را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?aa7a7e3b'    },    '62372': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری انکار سرویس DHCP (cisco-sa-20120926-dhcp)',        'cve': 'CVE-2012-4621',        'description': 'نرم‌افزار Cisco IOS حاوی آسیب‌پذیری است که می‌تواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد شرایط انکار سرویس (DoS) ایجاد کند. یک مهاجم می‌تواند با ارسال یک بسته DHCP به یا از طریق دستگاه تحت تأثیر، باعث بارگذاری مجدد دستگاه شود.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند. راه‌حل موقتی که این آسیب‌پذیری را کاهش می‌دهد در دسترس است.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20120926-dhcp را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?b82ce841'    },    '62373': {        'pluginName': 'نرم‌افزار Cisco IOS سرور نسخه 6 DHCP آسیب‌پذیری انکار سرویس (cisco-sa-20120926-dhcpv6)',        'cve': 'CVE-2012-4623',        'description': 'نرم‌افزار Cisco IOS و Cisco IOS XE حاوی آسیب‌پذیری هستند که می‌تواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد شرایط انکار سرویس (DoS) ایجاد کند. یک مهاجم می‌تواند با ارسال یک درخواست دستکاری‌شده به دستگاه تحت تأثیر که ویژگی سرور نسخه 6 DHCP (DHCPv6) را فعال کرده است، باعث بارگذاری مجدد شود.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20120926-dhcpv6 را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?df25907c'    },    '69377': {        'pluginName': 'آسیب‌پذیری دستکاری LSA OSPF در Cisco IOS (cisco-sa-20130801-lsaospf)',        'cve': 'CVE-2013-0149',        'description': 'دستگاه Cisco IOS راه دور تحت تأثیر آسیب‌پذیری‌ای است که شامل پایگاه داده تبلیغات حالت لینک پروتکل مسیریابی کوتاه‌ترین مسیر باز (OSPF) می‌شود. این آسیب‌پذیری می‌تواند با تزریق بسته‌های OSPF دستکاری‌شده بهره‌برداری شود. بهره‌برداری موفق می‌تواند به یک مهاجم بدون احراز هویت اجازه دهد جریان ترافیک شبکه را از طریق دستگاه دستکاری یا مختل کند.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20130801-lsaospf را اعمال کنید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?8a643e96'    },    '70316': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری انکار سرویس DHCP (cisco-sa-20130925-dhcp)',        'cve': 'CVE-2013-5475',        'description': 'آسیب‌پذیری در پیاده‌سازی DHCP نرم‌افزار Cisco IOS وجود دارد که می‌تواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد شرایط انکار سرویس (DoS) ایجاد کند. این آسیب‌پذیری در هنگام تجزیه بسته‌های DHCP دستکاری‌شده رخ می‌دهد. یک مهاجم می‌تواند با ارسال بسته‌های DHCP دستکاری‌شده به دستگاه تحت تأثیر که ویژگی سرور DHCP یا رله DHCP را فعال کرده است، از این آسیب‌پذیری بهره‌برداری کند. بهره‌برداری می‌تواند باعث بارگذاری مجدد دستگاه تحت تأثیر شود.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند. هیچ راه‌حل موقتی برای این آسیب‌پذیری وجود ندارد.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20130925-dhcp را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?6378bd7b'    },    '70322': {        'pluginName': 'نرم‌افزار Cisco IOS پروتکل زمان شبکه چندپخشی آسیب‌پذیری انکار سرویس (cisco-sa-20130925-ntp)',        'cve': 'CVE-2013-5472',        'description': 'آسیب‌پذیری در پیاده‌سازی ویژگی پروتکل زمان شبکه (NTP) در نرم‌افزار Cisco IOS می‌تواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد دستگاه تحت تأثیر را مجبور به بارگذاری مجدد کند و باعث شرایط انکار سرویس (DoS) شود. این آسیب‌پذیری به دلیل مدیریت نادرست بسته‌های NTP چندپخشی است که در پیام فعال منبع (SA) پروتکل کشف منبع چندپخشی (MSDP) از یک همتای MSDP پیکربندی‌شده به دستگاه تحت تأثیر ارسال می‌شوند. یک مهاجم می‌تواند با ارسال بسته‌های NTP چندپخشی به دستگاه تحت تأثیر، از این آسیب‌پذیری بهره‌برداری کند. بهره‌برداری مکرر می‌تواند منجر به شرایط انکار سرویس پایدار شود.\n\nسیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند. راه‌حل موقتی برای کاهش این آسیب‌پذیری در دسترس است.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20130925-ntp را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?0c1eb72e'    },    '73345': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری‌های متعدد انکار سرویس ترجمه آدرس شبکه (NAT) (cisco-sa-20140326-nat)',        'cve': 'CVE-2014-2109, CVE-2014-2111',        'description': 'طبق نسخه خودگزارش‌شده، نسخه نرم‌افزار Cisco IOS که روی هاست راه دور اجرا می‌شود، تحت تأثیر آسیب‌پذیری‌های متعدد انکار سرویس در پیاده‌سازی ترجمه آدرس شبکه (NAT) است:\n\n- مشکلی در ماژول ورودی TCP به دلیل مدیریت نادرست دنباله‌های خاصی از بسته‌های TCP وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با ارسال دنباله خاصی از بسته‌های TCP IPv4، از این مشکل بهره‌برداری کند و باعث شرایط انکار سرویس شود (CVE-2014-2109).\n\n- مشکلی در ماژول دروازه لایه برنامه (ALG) به دلیل مدیریت نادرست بسته‌های DNS ناقص در طی فرآیند NAT وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با ارسال بسته‌های DNS IPv4 ناقص، از این مشکل بهره‌برداری کند و باعث شرایط انکار سرویس شود (CVE-2014-2111).\n\nتوجه داشته باشید که بسته‌های IPv6 نمی‌توانند برای بهره‌برداری از این مشکلات استفاده شوند.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20140326-nat را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?4ce7ec1b\nhttps://tools.cisco.com/security/center/viewAlert.x?alertId=33347\nhttps://tools.cisco.com/security/center/viewAlert.x?alertId=33349'    },    '108954': {        'pluginName': 'نرم‌افزار Cisco IOS آسیب‌پذیری‌های متعدد در ntpd (cisco-sa-20150408-ntpd)',        'cve': 'CVE-2015-1798, CVE-2015-1799',        'description': 'طبق نسخه خودگزارش‌شده، IOS تحت تأثیر یک یا چند آسیب‌پذیری است. برای اطلاعات بیشتر، شناسه‌های Cisco BID و مشاوره امنیتی سیسکو را ببینید.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCut77619 ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?7aaf9b51\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCut77619'    },    '90358': {        'pluginName': 'نرم‌افزار Cisco IOS مدیریت پارامتر لیست تصویر بسته Smart Install انکار سرویس (cisco-sa-20160323-smi)',        'cve': 'CVE-2016-1349',        'description': 'طبق نسخه خودگزارش‌شده، نرم‌افزار Cisco IOS که روی دستگاه راه دور اجرا می‌شود، تحت تأثیر آسیب‌پذیری انکار سرویس در ویژگی Smart Install به دلیل مدیریت نادرست پارامترهای لیست تصویر است. یک مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از بسته‌های Smart Install دستکاری‌شده، باعث بارگذاری مجدد دستگاه شود.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCuv45410 ارتقا دهید. به‌طور جایگزین، ویژگی Smart Install را طبق مشاوره فروشنده غیرفعال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?14b003f9\nhttps://www.tenable.com/security/research/tra-2016-04'    },    '17790': {        'pluginName': 'نرم‌افزار Cisco IOS پردازش عبارت منظم انکار سرویس',        'cve': 'CVE-2007-4430',        'description': 'در 19 سپتامبر 2007، سیسکو پاسخ امنیتی برای آسیب‌پذیری انکار سرویس در پردازش عبارت منظم در IOS منتشر کرد. بهره‌برداری از این آسیب‌پذیری می‌تواند منجر به خرابی و بارگذاری مجدد انکار سرویس شود. این پلاگین بررسی می‌کند که آیا وصله مناسب برای مشاوره نصب شده است.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sr-20070912-regexp را اعمال کنید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?c48e7e3f\nhttps://puck.nether.net/pipermail/cisco-nsp/2007-August/043010.html'    },    '78035': {        'pluginName': 'نرم‌افزار Cisco IOS RSVP انکار سرویس (cisco-sa-20140924-rsvp)',        'cve': 'CVE-2014-3354',        'description': 'طبق نسخه خودگزارش‌شده، نسخه نرم‌افزار Cisco IOS که روی هاست راه دور اجرا می‌شود، تحت تأثیر آسیب‌پذیری انکار سرویس در پیاده‌سازی پروتکل رزرو منابع (RSVP) به دلیل مدیریت نادرست بسته‌های RSVP است. یک مهاجم راه دور می‌تواند با ارسال بسته‌های RSVP دستکاری‌شده، باعث بارگذاری مجدد دستگاه شود.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20140924-rsvp را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?39016c7b\nhttps://tools.cisco.com/security/center/viewAlert.x?alertId=35621\nhttps://tools.cisco.com/bugsearch/bug/CSCui11547'    },    '94252': {        'pluginName': 'نرم‌افزار Cisco IOS درخواست CIP انکار سرویس (cisco-sa-20160928-cip)',        'cve': 'CVE-2016-6391',        'description': 'طبق نسخه خودگزارش‌شده و پیکربندی، نرم‌افزار Cisco IOS که روی دستگاه راه دور اجرا می‌شود، تحت تأثیر آسیب‌پذیری انکار سرویس در ویژگی پروتکل صنعتی مشترک (CIP) به دلیل پردازش نادرست درخواست‌های CIP غیرعادی اما معتبر است. یک مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از درخواست‌های CIP دستکاری‌شده، باعث توقف پردازش ترافیک سوئیچ شود و نیاز به راه‌اندازی مجدد دستگاه برای بازیابی عملکرد داشته باشد.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCur69036 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?ce256c81'    },    '99028': {        'pluginName': 'نرم‌افزار Cisco IOS تجزیه L2TP انکار سرویس (cisco-sa-20170322-l2tp)',        'cve': 'CVE-2017-3857',        'description': 'طبق نسخه خودگزارش‌شده، نرم‌افزار Cisco IOS که روی دستگاه راه دور اجرا می‌شود، تحت تأثیر آسیب‌پذیری انکار سرویس در تابع تجزیه پروتکل تونل‌سازی لایه 2 (L2TP) به دلیل اعتبارسنجی ناکافی بسته‌های L2TP است. یک مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از یک بسته L2TP دستکاری‌شده، باعث بارگذاری مجدد دستگاه شود.\n\nتوجه داشته باشید که این مشکل تنها در صورتی دستگاه‌ها را تحت تأثیر قرار می‌دهد که ویژگی L2TP فعال باشد و دستگاه به‌عنوان نقطه پایانی L2TP نسخه 2 (L2TPv2) یا L2TP نسخه 3 (L2TPv3) پیکربندی شده باشد. به‌صورت پیش‌فرض، ویژگی L2TP فعال نیست.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCuy82078 ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?d4fc7ea8\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCuy82078'    },    '137407': {        'pluginName': 'نرم‌افزار Cisco IOS Tcl انکار سرویس (cisco-sa-tcl-dos-MAZQUnMF)',        'cve': 'CVE-2020-3201',        'description': 'طبق نسخه خودگزارش‌شده، IOS تحت تأثیر آسیب‌پذیری در مفسر خط فرمان ابزار (Tcl) به دلیل اعتبارسنجی ناکافی داده‌های ارسالی به مفسر Tcl است. یک مهاجم محلی احراز هویت‌شده و بدون امتیاز می‌تواند با اجرای آرگومان‌های Tcl دستکاری‌شده روی دستگاه تحت تأثیر، باعث شرایط انکار سرویس (DoS) در سیستم تحت تأثیر شود.\n\nبرای اطلاعات بیشتر، شناسه‌های Cisco BID و مشاوره امنیتی سیسکو را ببینید.',        'solution': 'به نسخه ثابت مربوطه ارجاع‌شده در شناسه باگ سیسکو CSCvq28110 ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?2ba71b51\nhttps://bst.cloudapps.cisco.com/bugsearch/bug/CSCvq28110'    },    '58572': {        'pluginName': 'Cisco IOS Software Smart Install Denial of Service Vulnerability (cisco-sa-20120328-smartinstall)',        'cve': 'CVE-2012-0385',        'description': 'نرم‌افزار Cisco IOS حاوی آسیب‌پذیری در ویژگی Smart Install است که می‌تواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد در صورتی که ویژگی Smart Install فعال باشد، باعث بارگذاری مجدد دستگاه تحت تأثیر شود. این آسیب‌پذیری زمانی ایجاد می‌شود که دستگاه تحت تأثیر یک پیام Smart Install نادرست را روی پورت TCP 4786 پردازش کند. سیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند. در برخی نسخه‌های Cisco IOS Software، اگر ویژگی Smart Install مورد نیاز نباشد، راه‌حل موقتی ممکن است در دسترس باشد.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20120328-smartinstall را اعمال کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?c603908e'    },    '65891': {        'pluginName': 'Cisco IOS Software Smart Install Denial of Service Vulnerability (cisco-sa-20130327-smartinstall)',        'cve': 'CVE-2013-1146',        'description': 'ویژگی Smart Install client در نرم‌افزار Cisco IOS حاوی آسیب‌پذیری است که می‌تواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد شرایط انکار سرویس (DoS) را در دستگاه تحت تأثیر ایجاد کند. دستگاه‌هایی که به‌عنوان کلاینت Smart Install پیکربندی شده‌اند، آسیب‌پذیر هستند. سیسکو به‌روزرسانی‌های نرم‌افزاری رایگان منتشر کرده که این آسیب‌پذیری را برطرف می‌کند. هیچ راه‌حل موقتی برای دستگاه‌هایی که ویژگی کلاینت Smart Install فعال دارند، وجود ندارد.',        'solution': 'وصله مربوطه ارجاع‌شده در مشاوره امنیتی سیسکو cisco-sa-20130327-smartinstall را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.tenable.com/security/research/tra-2013-03\nhttp://www.nessus.org/u?74d7638e'    },    '138475': {        'pluginName': 'ESXi 6.5 / 6.7 XSS (VMSA-2020-0008)',        'cve': 'CVE-2020-3955',        'description': 'هاست VMware ESXi راه دور با نسخه 6.5 یا 6.7 تحت تأثیر آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی (XSS) در ویژگی‌های ماشین مجازی به دلیل اعتبارسنجی ناکافی ورودی ارائه‌شده توسط کاربر قبل از بازگشت به کاربران است. یک مهاجم راه دور احراز هویت‌شده با دسترسی به تغییر ویژگی‌های سیستمی ماشین مجازی از داخل سیستم‌عامل مهمان می‌تواند با درج کد HTML مرتبط با اسکریپت در ویژگی‌های سیستمی و مشاهده این ویژگی‌ها توسط کاربر از طریق ESXi Host Client، از این آسیب‌پذیری بهره‌برداری کند تا کد اسکریپت دلخواه را در جلسه ESXi Host Client کاربر اجرا کند.\n\nتوجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'وصله مناسب ارجاع‌شده در مشاوره فروشنده را اعمال کنید.',        'severity': '4',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2020-0008.html'    },    '140039': {        'pluginName': 'ESXi 6.5 / 6.7 / 7.0 DoS (VMSA-2020-0018)',        'cve': 'CVE-2020-3976',        'description': 'هاست VMware ESXi راه دور با نسخه 6.5، 6.7 یا 7.0 تحت تأثیر آسیب‌پذیری انکار سرویس (DoS) در سرویس احراز هویت است. یک مهاجم راه دور بدون احراز هویت می‌تواند با تخلیه منابع حافظه، باعث کاهش عملکرد در طول حمله مداوم شود.\n\nتوجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'وصله مناسب ارجاع‌شده در مشاوره فروشنده را اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2020-0018.html'    },    '60108': {        'pluginName': 'SSL Certificate Chain Contains Weak RSA Keys',        'cve': '',        'description': 'حداقل یکی از گواهی‌های X.509 ارسال‌شده توسط هاست راه دور دارای کلیدی با طول کمتر از 1024 بیت است. چنین کلیدهایی به دلیل پیشرفت در قدرت محاسباتی موجود که زمان مورد نیاز برای فاکتور کردن کلیدهای رمزنگاری را کاهش می‌دهد، ضعیف تلقی می‌شوند.\n\nبرخی پیاده‌سازی‌های SSL، به‌ویژه مایکروسافت، ممکن است این زنجیره SSL را به دلیل طول یکی یا چند کلید RSA موجود در آن نامعتبر بدانند.',        'solution': 'گواهی در زنجیره با کلید RSA ضعیف را با یک کلید قوی‌تر جایگزین کنید و هر گواهی امضا شده توسط آن را دوباره صادر کنید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?0095f43e\nhttp://www.nessus.org/u?e1a5bacc'    },    '81606': {        'pluginName': 'SSL/TLS EXPORT_RSA <= 512-bit Cipher Suites Supported (FREAK)',        'cve': 'CVE-2015-0204',        'description': 'هاست راه دور از مجموعه‌های رمزنگاری EXPORT_RSA با کلیدهای کمتر یا برابر با 512 بیت پشتیبانی می‌کند. یک مهاجم می‌تواند یک مدول RSA 512 بیتی را در مدت زمان کوتاهی فاکتور کند.\n\nیک مهاجم در موقعیت مرد میانی ممکن است بتواند جلسه را به استفاده از مجموعه‌های رمزنگاری EXPORT_RSA کاهش دهد (به عنوان مثال CVE-2015-0204). بنابراین، توصیه می‌شود پشتیبانی از مجموعه‌های رمزنگاری ضعیف حذف شود.',        'solution': 'سرویس را برای حذف پشتیبانی از مجموعه‌های رمزنگاری EXPORT_RSA پیکربندی مجدد کنید.',        'severity': '2',        'see_also': 'https://www.smacktls.com/#freak\nhttps://www.openssl.org/news/secadv/20150108.txt\nhttp://www.nessus.org/u?b78da2c4'    },    '72959': {        'pluginName': 'HP System Management Homepage < 7.3 Multiple Vulnerabilities',        'cve': 'CVE-2013-4846, CVE-2013-6188',        'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی سرور وب راه دور ممکن است تحت تأثیر آسیب‌پذیری‌های زیر باشد:\n\n- نسخه‌های پیش از 7.3 تحت تأثیر یک آسیب‌پذیری افشای اطلاعات نامشخص قرار دارند. (CVE-2013-4846)\n\n- نسخه‌های 7.1 تا 7.2.2 تحت تأثیر یک آسیب‌پذیری جعل درخواست بین‌سایتی (CSRF) نامشخص هستند. (CVE-2013-6188)',        'solution': 'به HP System Management Homepage نسخه 7.3 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?2d45fc52\nhttps://www.securityfocus.com/archive/1/531406/30/0/threaded'    },    '76345': {        'pluginName': 'HP System Management Homepage < 7.2.4.1 / 7.3.3.1 OpenSSL Multiple Vulnerabilities',        'cve': 'CVE-2010-5298, CVE-2014-0076, CVE-2014-0195, CVE-2014-0198, CVE-2014-0221, CVE-2014-0224, CVE-2014-3470',        'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی سرور وب راه دور دارای پیاده‌سازی کتابخانه OpenSSL است که تحت تأثیر آسیب‌پذیری‌های زیر قرار دارد:\n\n- خطایی در تابع ssl3_read_bytes() وجود دارد که امکان تزریق داده‌ها به جلسات دیگر را فراهم می‌کند. توجه داشته باشید که این مشکل تنها در صورتی قابل بهره‌برداری است که \'SSL_MODE_RELEASE_BUFFERS\' فعال باشد. (CVE-2010-5298)\n\n- خطایی در پیاده‌سازی الگوریتم امضای دیجیتال منحنی بیضوی (ECDSA) وجود دارد که امکان افشای nonce از طریق حمله کانال جانبی کش \'FLUSH+RELOAD\' را فراهم می‌کند. (CVE-2014-0076)\n\n- شرایط سرریز بافر به دلیل مدیریت نادرست قطعات DTLS نامعتبر وجود دارد که می‌تواند منجر به اجرای کد دلخواه شود. توجه داشته باشید که این مشکل تنها OpenSSL را در حالت کلاینت یا سرور DTLS تحت تأثیر قرار می‌دهد. (CVE-2014-0195)\n\n- خطایی در تابع do_ssl3_write() وجود دارد که امکان ارجاع به اشاره‌گر NULL را فراهم می‌کند و منجر به شرایط انکار سرویس می‌شود. توجه داشته باشید که این مشکل تنها در صورتی قابل بهره‌برداری است که \'SSL_MODE_RELEASE_BUFFERS\' فعال باشد. (CVE-2014-0198)\n\n- خطایی در مدیریت دست‌دهی DTLS وجود دارد که می‌تواند منجر به حملات انکار سرویس شود. توجه داشته باشید که این مشکل تنها OpenSSL را در حالت کلاینت DTLS تحت تأثیر قرار می‌دهد. (CVE-2014-0221)\n\n- خطای نامشخصی وجود دارد که به مهاجم اجازه می‌دهد از مواد کلیدی ضعیف استفاده کند و حملات مرد میانی را ساده‌تر کند. (CVE-2014-0224)\n\n- خطای نامشخصی در رابطه با مجموعه‌های رمزنگاری ECDH ناشناس وجود دارد که حملات انکار سرویس را امکان‌پذیر می‌کند. توجه داشته باشید که این مشکل تنها کلاینت‌های TLS OpenSSL را تحت تأثیر قرار می‌دهد. (CVE-2014-3470)',        'solution': 'به HP System Management Homepage نسخه 7.2.4.1 (ویندوز 2003) یا 7.3.3.1 (لینوکس یا ویندوز) یا بالاتر ارتقا دهید.\n\nتوجه داشته باشید که نسخه 7.3.3.1 برای لینوکس x86 همچنان شامل OpenSSL v1.0.0d است.\n\nاطمینان حاصل کنید که هر محصولی که ممکن است با چنین نصبی ارتباط برقرار کند، به آخرین نسخه‌ها به‌روزرسانی شده باشد تا از آسیب‌پذیری CVE-2014-0224 تحت تأثیر قرار نگیرد.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?f7990895\nhttps://www.securityfocus.com/archive/1/532538/30/0/threaded\nhttps://www.securityfocus.com/archive/1/532642/30/0/threaded\nhttp://www.openssl.org/news/vulnerabilities.html#CVE-2010-5298\nhttps://www.openssl.org/news/vulnerabilities.html#2014-0076\nhttp://www.openssl.org/news/vulnerabilities.html#CVE-2014-0198\nhttps://www.openssl.org/news/vulnerabilities.html#CVE-2014-0221\nhttp://www.openssl.org/news/vulnerabilities.html#CVE-2014-0224\nhttp://www.openssl.org/news/vulnerabilities.html#CVE-2014-3470\nhttps://www.openssl.org/news/secadv/20140605.txt'    },    '85181': {        'pluginName': 'HP System Management Homepage < 7.2.5 / 7.4.1 Multiple Vulnerabilities (POODLE)',        'cve': 'CVE-2014-3508, CVE-2014-3509, CVE-2014-3511, CVE-2014-3513, CVE-2014-3566, CVE-2014-3567, CVE-2014-3568, CVE-2014-5139, CVE-2015-2133',        'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی سرور وب راه دور پیش از 7.2.5 یا 7.4.1 است و بنابراین تحت تأثیر آسیب‌پذیری‌های زیر قرار دارد:\n\n- آسیب‌پذیری افشای اطلاعات در OpenSSL به دلیل نشت اطلاعات از پشته توسط توابع چاپ زیبا وجود دارد. یک مهاجم راه دور می‌تواند از این طریق اطلاعات حساس را که از خروجی چاپ زیبا بازتاب داده می‌شود، افشا کند. (CVE-2014-3508)\n\n- شرایط مسابقه‌ای در OpenSSL هنگام مدیریت داده‌های فرمت نقطه منحنی بیضوی (EC) در یک جلسه ازسرگرفته‌شده ایجاد می‌شود. یک مهاجم راه دور می‌تواند از این طریق حافظه را خراب کند و منجر به شرایط انکار سرویس یا اجرای کد دلخواه شود. (CVE-2014-3509)\n\n- نقصی در OpenSSL در رابطه با مدیریت پیام‌های \'ClientHello\' قطعه‌قطعه‌شده وجود دارد که به یک مهاجم مرد میانی اجازه می‌دهد استفاده از TLS 1.0 را تحمیل کند، حتی اگر پروتکل‌های بالاتر توسط سرور و کلاینت پشتیبانی شوند. (CVE-2014-3511)\n\n- آسیب‌پذیری انکار سرویس در کد تجزیه افزونه DTLS SRTP در OpenSSL به دلیل مدیریت نادرست پیام‌های دست‌دهی وجود دارد. یک مهاجم راه دور می‌تواند با پیام دست‌دهی دستکاری‌شده، نشت حافظه ایجاد کند و منجر به شرایط انکار سرویس شود. (CVE-2014-3513)\n\n- آسیب‌پذیری افشای اطلاعات مرد میانی (MitM)، معروف به POODLE، به دلیل نحوه مدیریت بایت‌های پرکننده توسط SSL 3.0 هنگام رمزگشایی پیام‌های رمزگذاری‌شده با رمزهای بلوکی در حالت زنجیره بلوک رمز (CBC) وجود دارد. یک مهاجم MitM می‌تواند با 256 تلاش، یک بایت انتخاب‌شده از متن رمز را رمزگشایی کند، اگر بتواند برنامه قربانی را مجبور به ارسال مکرر داده‌های یکسان از طریق اتصالات SSL 3.0 جدید کند. (CVE-2014-3566)\n\n- آسیب‌پذیری انکار سرویس در OpenSSL به دلیل عدم تأیید صحیح یکپارچگی بلیط‌های جلسه وجود دارد. یک مهاجم راه دور می‌تواند با تعداد زیادی بلیط جلسه نامعتبر، نشت حافظه ایجاد کند و منجر به شرایط انکار سرویس شود. (CVE-2014-3567)\n\n- خطایی در OpenSSL در فرآیند پیکربندی ساخت و گزینه ساخت \'no-ssl3\' وجود دارد که به سرورها و کلاینت‌ها اجازه می‌دهد پیام‌های دست‌دهی SSL 3.0 ناامن را پردازش کنند. (CVE-2014-3568)\n\n- نقص ارجاع به اشاره‌گر NULL در OpenSSL هنگام مشخص شدن یک مجموعه رمز SRP بدون مذاکره صحیح با کلاینت وجود دارد. یک مهاجم راه دور که سرور مخربی را کنترل می‌کند، می‌تواند از این طریق کلاینت OpenSSL را خراب کند. (CVE-2014-3569)\n\n- آسیب‌پذیری اجرای کد از راه دور به دلیل شرایط سرریز بافر در ماژول ورود یکپارچه (SSO) وجود دارد. یک مهاجم راه دور با استفاده از پارامتر طولانی می‌تواند از این طریق کد دلخواه را در زمینه SYSTEM اجرا کند. (CVE-2015-2133)\n\nتوجه داشته باشید که این آسیب‌پذیری‌ها تنها نمونه‌های SMH اجرا شده روی هاست‌های ویندوز و لینوکس را تحت تأثیر قرار می‌دهند.',        'solution': 'به HP System Management Homepage (SMH) نسخه 7.2.5 یا 7.4.1 یا بالاتر ارتقا دهید.',        'severity': '1',        'see_also': 'http://www.nessus.org/u?8b982cec\nhttp://www.nessus.org/u?1f36637e\nhttps://www.zerodayinitiative.com/advisories/ZDI-15-262/\nhttps://www.imperialviolet.org/2014/10/14/poodle.html\nhttps://www.openssl.org/~bodo/ssl-poodle.pdf\nhttps://tools.ietf.org/html/draft-ietf-tls-downgrade-scsv-00'    },    '94654': {        'pluginName': 'HP System Management Homepage < 7.6 Multiple Vulnerabilities (HPSBMU03653) (httpoxy)',        'cve': 'CVE-2016-2105, CVE-2016-2106, CVE-2016-2107, CVE-2016-2109, CVE-2016-3739, CVE-2016-4070, CVE-2016-4071, CVE-2016-4072, CVE-2016-4342, CVE-2016-4343, CVE-2016-4393, CVE-2016-4394, CVE-2016-4395, CVE-2016-4396, CVE-2016-4537, CVE-2016-4538, CVE-2016-4539, CVE-2016-4540, CVE-2016-4541, CVE-2016-4542, CVE-2016-4543, CVE-2016-5385, CVE-2016-5387, CVE-2016-5388',        'description': 'طبق بنر آن، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی سرور وب راه دور پیش از 7.6 است و بنابراین تحت تأثیر آسیب‌پذیری‌های زیر قرار دارد:\n\n- شرایط سرریز بافر هیپ در OpenSSL در تابع EVP_EncodeUpdate() در فایل crypto/evp/encode.c هنگام مدیریت حجم زیادی از داده‌های ورودی وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از این طریق شرایط انکار سرویس ایجاد کند. (CVE-2016-2105)\n\n- شرایط سرریز بافر هیپ در OpenSSL در تابع EVP_EncryptUpdate() در فایل crypto/evp/evp_enc.c هنگام مدیریت حجم زیادی از داده‌های ورودی پس از فراخوانی قبلی با یک بلوک ناقص وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از این طریق شرایط انکار سرویس ایجاد کند. (CVE-2016-2106)\n\n- چندین نقص در OpenSSL در توابع aesni_cbc_hmac_sha1_cipher() و aesni_cbc_hmac_sha256_cipher() در فایل‌های crypto/evp/e_aes_cbc_hmac_sha1.c و crypto/evp/e_aes_cbc_hmac_sha256.c وجود دارد که زمانی که اتصال از رمز AES-CBC استفاده می‌کند و AES-NI توسط سرور پشتیبانی می‌شود، ایجاد می‌شود. یک مهاجم مرد میانی می‌تواند از این طریق حمله پدینگ اوراکل انجام دهد و ترافیک شبکه را رمزگشایی کند. (CVE-2016-2107)\n\n- چندین نقص نامشخص در OpenSSL در توابع d2i BIO هنگام خواندن داده‌های ASN.1 از BIO به دلیل کدگذاری نامعتبر که تخصیص حافظه زیادی را ایجاد می‌کند، وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از این طریق با تخلیه منابع، شرایط انکار سرویس ایجاد کند. (CVE-2016-2109)\n\n- آسیب‌پذیری دور زدن اعتبارسنجی گواهی در cURL و libcurl به دلیل اعتبارسنجی نادرست گواهی‌های TLS وجود دارد. یک مهاجم مرد میانی می‌تواند با استفاده از گواهی جعلی که معتبر به نظر می‌رسد، داده‌های ارسالی را افشا یا دستکاری کند. (CVE-2016-3739)\n\n- شرایط سرریز عدد صحیح در PHP در تابع php_raw_url_encode() در فایل ext/standard/url.c به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از این طریق تأثیر نامشخصی ایجاد کند. (CVE-2016-4070)\n\n- نقصی در PHP در تابع php_snmp_error() در فایل ext/snmp/snmp.c هنگام مدیریت مشخص‌کننده‌های رشته قالب وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با یک شیء SNMP دستکاری‌شده، شرایط انکار سرویس یا اجرای کد دلخواه ایجاد کند. (CVE-2016-4071)\n\n- خطای نوشتن حافظه نامعتبر در PHP هنگام مدیریت مسیر نام فایل‌های phar وجود دارد که به مهاجم اجازه می‌دهد تأثیر نامشخصی ایجاد کند. (CVE-2016-4072)\n\n- آسیب‌پذیری اجرای کد از راه دور در PHP در phar_object.c به دلیل مدیریت نادرست داده‌های فشرده‌نشده با طول صفر وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با فایل TAR، ZIP یا PHAR دستکاری‌شده، شرایط انکار سرویس یا اجرای کد دلخواه ایجاد کند. (CVE-2016-4342)\n\n- آسیب‌پذیری اجرای کد از راه دور در PHP در تابع phar_make_dirstream() در فایل ext/phar/dirstream.c به دلیل مدیریت نادرست فایل‌های ././@LongLink وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با فایل TAR دستکاری‌شده، شرایط انکار سرویس یا اجرای کد دلخواه ایجاد کند. (CVE-2016-4343)\n\n- آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی (XSS) به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با درخواست دستکاری‌شده، کد اسکریپت دلخواه را در جلسه مرورگر کاربر اجرا کند. (CVE-2016-4393)\n\n- آسیب‌پذیری دور زدن امنیت انتقال سخت‌گیرانه HTTP (HSTS) نامشخص وجود دارد که به مهاجمان احراز هویت‌شده راه دور اجازه می‌دهد اطلاعات حساس را افشا کنند. (CVE-2016-4394)\n\n- آسیب‌پذیری اجرای کد از راه دور به دلیل شرایط سرریز در کتابخانه mod_smh_config.so ناشی از اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر هنگام تجزیه پارامتر admin-group ارائه‌شده به نقطه پایانی /proxy/SetSMHData وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با درخواست دستکاری‌شده، شرایط انکار سرویس یا اجرای کد دلخواه ایجاد کند. (CVE-2016-4395)\n\n- آسیب‌پذیری اجرای کد از راه دور به دلیل شرایط سرریز در کتابخانه mod_smh_config.so ناشی از اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر هنگام تجزیه پارامتر TKN ارائه‌شده به نقطه پایانی /Proxy/SSO وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با درخواست دستکاری‌شده، شرایط انکار سرویس یا اجرای کد دلخواه ایجاد کند. (CVE-2016-4396)\n\n- خطای خواندن خارج از محدوده در PHP در تابع php_str2num() در bcmath.c هنگام مدیریت مقیاس‌های منفی وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با فراخوانی دستکاری‌شده، شرایط انکار سرویس یا افشای محتوای حافظه ایجاد کند. (CVE-2016-4537)\n\n- نقصی در PHP در تابع bcpowmod() در bcmath.c به دلیل اصلاح ساختارهای داده بدون در نظر گرفتن اینکه آیا کپی‌های متغیرهای جهانی _zero_، _one_ یا _two_ هستند، وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با فراخوانی دستکاری‌شده، شرایط انکار سرویس ایجاد کند. (CVE-2016-4538)\n\n- نقصی در PHP در تابع xml_parse_into_struct() در xml.c هنگام مدیریت محتوای XML دستکاری‌شده وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از این طریق شرایط انکار سرویس ایجاد کند. (CVE-2016-4539)\n\n- چندین خطای خواندن خارج از محدوده در PHP در فایل ext/intl/grapheme/grapheme_string.c هنگام مدیریت افست‌های منفی در توابع zif_grapheme_stripos() و zif_grapheme_strpos() وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از این طریق شرایط انکار سرویس یا افشای محتوای حافظه ایجاد کند. (CVE-2016-4540، CVE-2016-4541)\n\n- نقصی در PHP در تابع exif_process_IFD_TAG() در exif.c به دلیل ساختار نادرست آرگومان‌های spprintf وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با داده‌های هدر دستکاری‌شده، خطای خواندن خارج از محدوده ایجاد کند و منجر به شرایط انکار سرویس یا افشای محتوای حافظه شود. (CVE-2016-4542)\n\n- نقصی در PHP در تابع exif_process_IFD_in_JPEG() در exif.c به دلیل اعتبارسنجی نادرست اندازه‌های IFD وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با داده‌های هدر دستکاری‌شده، خطای خواندن خارج از محدوده ایجاد کند و منجر به شرایط انکار سرویس یا افشای محتوای حافظه شود. (CVE-2016-4543)\n\n- آسیب‌پذیری مرد میانی، معروف به \'httpoxy\'، در اجزای Apache Tomcat، Apache HTTP Server و PHP به دلیل عدم حل صحیح تعارضات فضای نام مطابق با بخش 4.1.18 RFC 3875 وجود دارد. متغیر محیطی HTTP_PROXY بر اساس داده‌های غیرقابل اعتماد کاربر در هدر \'Proxy\' درخواست‌های HTTP تنظیم می‌شود. متغیر محیطی HTTP_PROXY توسط برخی کتابخانه‌های کلاینت وب برای مشخص کردن سرور پراکسی راه دور استفاده می‌شود. یک مهاجم راه دور می‌تواند با هدر \'Proxy\' دستکاری‌شده در درخواست HTTP، ترافیک HTTP داخلی برنامه را به سرور پراکسی دلخواه هدایت کند، جایی که ممکن است مشاهده یا دستکاری شود. (CVE-2016-5385، CVE-2016-5387، CVE-2016-5388)\n\nتوجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به HP System Management Homepage (SMH) نسخه 7.6 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?b7e1b347\nhttps://httpoxy.org\nhttps://www.tenable.com/security/research/tra-2016-32\nhttps://www.zerodayinitiative.com/advisories/ZDI-16-587/'    },    '91222': {        'pluginName': 'HP System Management Homepage Multiple Vulnerabilities (HPSBMU03593)',        'cve': 'CVE-2007-6750, CVE-2011-4969, CVE-2015-3194, CVE-2015-3195, CVE-2015-3237, CVE-2015-7995, CVE-2015-8035, CVE-2016-0705, CVE-2016-0799, CVE-2016-2015, CVE-2016-2842',        'description': 'طبق بنر آن، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی سرور وب راه دور تحت تأثیر آسیب‌پذیری‌های زیر قرار دارد:\n\n- آسیب‌پذیری انکار سرویس در سرور HTTP آپاچی به دلیل عدم وجود ماژول mod_reqtimeout وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با اشباع درخواست‌های HTTP ناقص، خرابی دیمون را ایجاد کند. (CVE-2007-6750)\n\n- آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی (XSS) در jQuery هنگام استفاده از location.hash برای انتخاب عناصر وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با تگ دستکاری‌شده، کد اسکریپت یا HTML دلخواه را در جلسه مرورگر کاربر تزریق کند. (CVE-2011-4969)\n\n- نقص ارجاع به اشاره‌گر NULL در فایل rsa_ameth.c به دلیل مدیریت نادرست امضاهای ASN.1 که پارامتر PSS را ندارند، وجود دارد. یک مهاجم راه دور می‌تواند از این طریق روال تأیید امضا را خراب کند و شرایط انکار سرویس ایجاد کند. (CVE-2015-3194)\n\n- نقصی در پیاده‌سازی ASN1_TFLG_COMBINE در فایل tasn_dec.c در رابطه با مدیریت ساختارهای X509_ATTRIBUTE نادرست وجود دارد. یک مهاجم راه دور می‌تواند با ایجاد خرابی در رمزگشایی در برنامه PKCS#7 یا CMS، نشت حافظه ایجاد کند و شرایط انکار سرویس را به وجود آورد. (CVE-2015-3195)\n\n- خطای خواندن خارج از محدوده در cURL و libcurl در تابع smb_request_state() به دلیل بررسی نادرست محدوده‌ها وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با سرور SMB مخرب و مقادیر طول و افست دستکاری‌شده، اطلاعات حافظه حساس را افشا کند یا شرایط انکار سرویس ایجاد کند. (CVE-2015-3237)\n\n- نقصی در libxslt در تابع xsltStylePreCompute() در فایل preproc.c به دلیل عدم بررسی اینکه گره والد یک عنصر است، وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با فایل XML دستکاری‌شده، شرایط انکار سرویس ایجاد کند. (CVE-2015-7995)\n\n- شرایط حلقه بی‌نهایت در تابع xz_decomp() در فایل xzlib.c هنگام مدیریت محتوای XML فشرده‌شده xz به دلیل عدم تشخیص خطاهای فشرده‌سازی وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با داده‌های XML دستکاری‌شده، شرایط انکار سرویس ایجاد کند. (CVE-2015-8035)\n\n- خطای آزادسازی دوگانه به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر هنگام تجزیه کلیدهای خصوصی DSA نادرست وجود دارد. یک مهاجم راه دور می‌تواند از این طریق حافظه را خراب کند و منجر به شرایط انکار سرویس یا اجرای کد دلخواه شود. (CVE-2016-0705)\n\n- خطای خواندن خارج از محدوده در تابع fmtstr() در فایل crypto/bio/b_print.c هنگام چاپ رشته‌های بسیار طولانی به دلیل محاسبه نادرست طول رشته‌ها وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با رشته طولانی، شرایط انکار سرویس ایجاد کند، همان‌طور که با مقدار زیادی داده ASN.1 نشان داده شده است. (CVE-2016-0799)\n\n- نقص نامشخصی وجود دارد که به مهاجم محلی اجازه می‌دهد بر محرمانگی و یکپارچگی سیستم تأثیر بگذارد. جزئیات دیگری در دسترس نیست. (CVE-2016-2015)\n\n- نقصی در تابع doapr_outch() در فایل crypto/bio/b_print.c به دلیل عدم تأیید موفقیت تخصیص حافظه خاص وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با رشته طولانی، شرایط انکار سرویس ایجاد کند، همان‌طور که با مقدار زیادی داده ASN.1 نشان داده شده است. (CVE-2016-2842)',        'solution': 'به HP System Management Homepage نسخه 7.5.5 یا بالاتر ارتقا دهید.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?8d21af70'    },    '90150': {        'pluginName': 'HP System Management Homepage < 7.5.4 Multiple Vulnerabilities (Logjam)',        'cve': 'CVE-2015-1788, CVE-2015-1789, CVE-2015-1790, CVE-2015-1791, CVE-2015-1792, CVE-2015-1793, CVE-2015-3143, CVE-2015-3145, CVE-2015-3148, CVE-2015-4000, CVE-2015-4024, CVE-2016-1993, CVE-2016-1994, CVE-2016-1995, CVE-2016-1996',        'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی سرور وب راه دور پیش از 7.5.4 است و بنابراین تحت تأثیر آسیب‌پذیری‌های زیر قرار دارد:\n\n- آسیب‌پذیری انکار سرویس هنگام پردازش ساختار ECParameters به دلیل حلقه بی‌نهایت که هنگام مشخص شدن منحنی روی یک میدان باینری چندجمله‌ای نادرست رخ می‌دهد، وجود دارد. یک مهاجم راه دور می‌تواند از این طریق برای هر سیستمی که کلیدهای عمومی، درخواست‌های گواهی یا گواهی‌ها را پردازش می‌کند، از جمله کلاینت‌های TLS و سرورهای TLS با احراز هویت کلاینت فعال، انکار سرویس ایجاد کند. (CVE-2015-1788)\n\n- آسیب‌پذیری انکار سرویس به دلیل اعتبارسنجی نادرست محتوا و طول رشته ASN1_TIME توسط تابع X509_cmp_time() وجود دارد. یک مهاجم راه دور می‌تواند با گواهی و CRLهای نادرست با اندازه‌های مختلف، خطای تقسیم‌بندی ایجاد کند و شرایط انکار سرویس را به وجود آورد. کلاینت‌های TLS که CRLها را تأیید می‌کنند تحت تأثیر قرار می‌گیرند. کلاینت‌ها و سرورهای TLS با احراز هویت کلاینت فعال ممکن است در صورت استفاده از فراخوان‌های تأیید سفارشی تحت تأثیر قرار گیرند. (CVE-2015-1789)\n\n- نقص ارجاع به اشاره‌گر NULL در کد تجزیه PKCS#7 به دلیل مدیریت نادرست محتوای داخلی \'EncryptedContent\' مفقود وجود دارد. این امکان را به مهاجم راه دور می‌دهد که با لوب‌های PKCS#7 کدشده ASN.1 دستکاری‌شده با محتوای مفقود، شرایط انکار سرویس یا تأثیرات نامشخص دیگر ایجاد کند. (CVE-2015-1790)\n\n- خطای آزادسازی دوجانبه به دلیل شرایط نژاد (race condition) هنگام دریافت NewSessionTicket توسط کلاینت چندنخطی هنگام تلاش برای استفاده مجدد از بلیط قبلی رخ می‌دهد. (CVE-2015-1791)\n\n- آسیب‌پذیری انکار سرویس در کد CMS به دلیل حلقه بی‌نهایت هنگام تأیید پیام signedData وجود دارد. یک مهاجم راه دور می‌تواند از این طریق شرایط انکار سرویس ایجاد کند. (CVE-2015-1792)\n\n- آسیب‌پذیری دور زدن تأیید گواهی در زیرساختار Security:Encryption به دلیل نقص در تابع X509_verify_cert() در x509_vfy.c هنگام ایجاد زنجیره‌های گواهی جایگزین پس از شکست اولین تلاش برای ساخت چنین زنجیره‌ای وجود دارد. یک مهاجم راه دور می‌تواند با استفاده از گواهی برگ معتبر به‌عنوان مرجع گواهی (CA)، گواهی‌های نامعتبر صادر کند که تأیید را دور می‌زنند. (CVE-2015-1793)\n\n- آسیب‌پذیری دور زدن احراز هویت متقابل در libcurl به دلیل استفاده از اتصال احراز هویت‌شده موجود هنگام انجام درخواست HTTP NTLM بدون احراز هویت بعدی وجود دارد. یک مهاجم می‌تواند از این طریق مکانیزم‌های احراز هویت را دور بزند. (CVE-2015-3143)\n\n- آسیب‌پذیری انکار سرویس در libcurl به دلیل نقص در تابع sanitize_cookie_path() هنگام مدیریت عنصر مسیر کوکی که از یک نقل قول دوتایی تشکیل شده است، وجود دارد. یک مهاجم می‌تواند از این طریق برنامه را خراب کند. (CVE-2015-3145)\n\n- آسیب‌پذیری دور زدن احراز هویت متقابل در libcurl به دلیل نقص هنگام احراز هویت درخواست با \'Negotiate\' وجود دارد که می‌تواند باعث شود برنامه کل اتصال را به‌عنوان احراز هویت‌شده در نظر بگیرد، نه فقط آن درخواست خاص. یک مهاجم می‌تواند از این طریق مکانیزم‌های احراز هویت را برای درخواست‌های بعدی دور بزند. (CVE-2015-3148)\n\n- آسیب‌پذیری مرد میانی، معروف به Logjam، به دلیل نقص در پروتکل SSL/TLS وجود دارد. یک مهاجم راه دور می‌تواند از این نقص برای کاهش ارتباطات با استفاده از تبادل کلید Diffie-Hellman موقتی به رمزنگاری صادراتی 512 بیتی استفاده کند. (CVE-2015-4000)\n\n- نقصی در تابع multipart_buffer_headers() در rfc1867.c به دلیل مدیریت نادرست multipart/form-data در درخواست‌های HTTP وجود دارد. یک مهاجم راه دور می‌تواند از این نقص برای مصرف منابع CPU استفاده کند و شرایط انکار سرویس ایجاد کند. (CVE-2015-4024)\n\n- نقص نامشخصی وجود دارد که به مهاجم احراز هویت‌شده راه دور اجازه می‌دهد بر محافظت و یکپارچگی تأثیر بگذارد. (CVE-2016-1993)\n\n- آسیب‌پذیری افشای اطلاعات نامشخصی وجود دارد که به مهاجم احراز هویت‌شده راه دور اجازه می‌دهد به اطلاعات غیرمجاز دسترسی پیدا کند. (CVE-2016-1994)\n\n- آسیب‌پذیری اجرای کد از راه دور نامشخصی وجود دارد که به مهاجم راه دور بدون احراز هویت اجازه می‌دهد کنترل کامل سیستم را به دست آورد. (CVE-2016-1995)\n\n- نقص نامشخصی وجود دارد که به مهاجم محلی اجازه می‌دهد بر محافظت و یکپارچگی تأثیر بگذارد. (CVE-2016-1996)',        'solution': 'به HP System Management Homepage (SMH) نسخه 7.5.4 یا بالاتر ارتقا دهید.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?d91095a9\nhttps://weakdh.org/'    },    '70118': {        'pluginName': 'HP System Management Homepage ginkgosnmp.inc Command Injection',        'cve': 'CVE-2013-3576',        'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی سرور وب راه دور پیش از 7.2.2 است و بنابراین گزارش شده است که تحت تأثیر آسیب‌پذیری تزریق دستور قرار دارد.\n\nخطای اعتبارسنجی ورودی در فایل \'ginkgosnmp.inc\' در رابطه با آخرین بخش در مسیر URL درخواست‌شده وجود دارد. این ورودی بعداً در فراخوانی \'exec\' استفاده می‌شود و می‌تواند به مهاجم احراز هویت‌شده اجازه دهد دستورات دلخواه را اجرا کند.',        'solution': 'به HP System Management Homepage نسخه 7.2.2 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?3dbce491\nhttps://www.securityfocus.com/archive/1/528713/30/0/threaded'    },       '34477': {        'pluginName': 'MS08-067: Microsoft Windows Server Service Crafted RPC Request Handling Remote Code Execution (958644) (ECLIPSEDWING) (uncredentialed check)',        'cve': 'CVE-2008-4250',        'description': 'هاست ویندوز راه دور تحت تأثیر آسیب‌پذیری اجرای کد از راه دور در سرویس \'Server\' به دلیل مدیریت نادرست درخواست‌های RPC قرار دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با استفاده از یک درخواست RPC دستکاری‌شده، کد دلخواه را با امتیازات \'System\' اجرا کند.\n\nECLIPSEDWING یکی از چندین آسیب‌پذیری و اکسپلویت گروه Equation است که در تاریخ 14/04/2017 توسط گروهی به نام Shadow Brokers افشا شد.',        'solution': 'مایکروسافت مجموعه‌ای از وصله‌ها را برای ویندوز 2000، XP، 2003، ویستا و 2008 منتشر کرده است.',        'severity': '4',        'see_also': 'https://www.nessus.org/u?adf86aac'    },    '58811': {        'pluginName': 'HP System Management Homepage < 7.0 Multiple Vulnerabilities',        'cve': 'CVE-2009-0037, CVE-2010-0734, CVE-2010-1452, CVE-2010-1623, CVE-2010-2068, CVE-2010-2791, CVE-2010-3436, CVE-2010-4409, CVE-2010-4645, CVE-2011-0014, CVE-2011-0195, CVE-2011-0419, CVE-2011-1148, CVE-2011-1153, CVE-2011-1464, CVE-2011-1467, CVE-2011-1468, CVE-2011-1470, CVE-2011-1471, CVE-2011-1928, CVE-2011-1938, CVE-2011-1945, CVE-2011-2192, CVE-2011-2202, CVE-2011-2483, CVE-2011-3182, CVE-2011-3189, CVE-2011-3192, CVE-2011-3207, CVE-2011-3210, CVE-2011-3267, CVE-2011-3268, CVE-2011-3348, CVE-2011-3368, CVE-2011-3639, CVE-2011-3846, CVE-2012-0135, CVE-2012-1993',        'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی هاست راه دور پیش از 7.0 است و بنابراین گزارش شده است که تحت تأثیر آسیب‌پذیری‌های زیر قرار دارد:\n\n- خطایی در تابع \'generate-id\' در کتابخانه libxslt همراه وجود دارد که می‌تواند افشای آدرس‌های حافظه هیپ را امکان‌پذیر کند. (CVE-2011-0195)\n\n- خطای اعتبارسنجی ورودی نامشخص وجود دارد که می‌تواند حملات جعل درخواست بین‌سایتی را امکان‌پذیر کند. (CVE-2011-3846)\n\n- خطاهای نامشخص می‌توانند به مهاجمان اجازه دهند حملات انکار سرویس را از طریق بردارهای نامشخص انجام دهند. (CVE-2012-0135، CVE-2012-1993)\n\n- نسخه همراه PHP شامل چندین آسیب‌پذیری است. (CVE-2010-3436، CVE-2010-4409، CVE-2010-4645، CVE-2011-1148، CVE-2011-1153، CVE-2011-1464، CVE-2011-1467، CVE-2011-1468، CVE-2011-1470، CVE-2011-1471، CVE-2011-1938، CVE-2011-2202، CVE-2011-2483، CVE-2011-3182، CVE-2011-3189، CVE-2011-3267، CVE-2011-3268)\n\n- نسخه همراه آپاچی شامل چندین آسیب‌پذیری است. (CVE-2010-1452، CVE-2010-1623، CVE-2010-2068، CVE-2010-2791، CVE-2011-0419، CVE-2011-1928، CVE-2011-3192، CVE-2011-3348، CVE-2011-3368، CVE-2011-3639)\n\n- کتابخانه‌های OpenSSL در چندین مؤلفه همراه شامل چندین آسیب‌پذیری هستند. (CVE-2011-0014، CVE-2011-1468، CVE-2011-1945، CVE-2011-3207، CVE-2011-3210)\n\n- کتابخانه‌های Curl در چندین مؤلفه همراه شامل چندین آسیب‌پذیری هستند. (CVE-2009-0037، CVE-2010-0734، CVE-2011-2192)',        'solution': 'به HP System Management Homepage نسخه 7.0 یا بالاتر ارتقا دهید.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?106ec533'    },    '66541': {        'pluginName': 'HP System Management Homepage < 7.2.0.14 iprange Parameter Code Execution',        'cve': '',        'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی سرور وب راه دور پیش از 7.2.0.14 است و بنابراین گزارش شده است که تحت تأثیر آسیب‌پذیری اجرای کد مرتبط با پارامتر \'iprange\' در درخواست‌های ارسالی به \'/proxy/DataValidation\' قرار دارد.\n\nتوجه داشته باشید که بهره‌برداری موفقیت‌آمیز نیازمند فعال بودن دسترسی ناشناس است.',        'solution': 'به HP System Management Homepage نسخه 7.2.0.14 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?f2db75ce'    },    '59851': {        'pluginName': 'HP System Management Homepage < 7.1.1 Multiple Vulnerabilities',        'cve': 'CVE-2011-1944, CVE-2011-2821, CVE-2011-2834, CVE-2011-3379, CVE-2011-3607, CVE-2011-4078, CVE-2011-4108, CVE-2011-4153, CVE-2011-4317, CVE-2011-4415, CVE-2011-4576, CVE-2011-4577, CVE-2011-4619, CVE-2011-4885, CVE-2012-0021, CVE-2012-0027, CVE-2012-0031, CVE-2012-0036, CVE-2012-0053, CVE-2012-0057, CVE-2012-0830, CVE-2012-1165, CVE-2012-1823, CVE-2012-2012, CVE-2012-2013, CVE-2012-2014, CVE-2012-2015, CVE-2012-2016',        'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی هاست راه دور پیش از 7.1.1 است و بنابراین گزارش شده است که تحت تأثیر آسیب‌پذیری‌های زیر قرار دارد:\n\n- نسخه همراه کتابخانه libxml2 شامل چندین آسیب‌پذیری است. (CVE-2011-1944، CVE-2011-2821، CVE-2011-2834)\n\n- نسخه همراه PHP شامل چندین آسیب‌پذیری است. (CVE-2011-3379، CVE-2011-4153، CVE-2011-4885، CVE-2012-1823، CVE-2012-0057، CVE-2012-0830)\n\n- نسخه همراه سرور HTTP آپاچی شامل چندین آسیب‌پذیری است. (CVE-2011-3607، CVE-2011-4317، CVE-2011-4415، CVE-2012-0021، CVE-2012-0031، CVE-2012-0053)\n\n- مشکلی در اسکریپت \'include/iniset.php\' در نسخه وب‌میل RoundCube تعبیه‌شده وجود دارد که می‌تواند منجر به انکار سرویس شود. (CVE-2011-4078)\n\n- نسخه همراه OpenSSL شامل چندین آسیب‌پذیری است. (CVE-2011-4108، CVE-2011-4576، CVE-2011-4577، CVE-2011-4619، CVE-2012-0027، CVE-2012-1165)\n\n- نسخه همراه curl و libcurl کاراکترهای ویژه را هنگام استخراج مسیر از URL به درستی در نظر نمی‌گیرد. (CVE-2012-0036)\n\n- عدم وجود ویژگی autocomplete خاموش برای فیلدهای فرم نامشخص، دسترسی مهاجمان راه دور را با بهره‌برداری از ایستگاه کاری بدون نظارت آسان‌تر می‌کند. (CVE-2012-2012)\n\n- آسیب‌پذیری نامشخصی وجود دارد که می‌تواند به مهاجم راه دور اجازه دهد شرایط انکار سرویس ایجاد کند یا احتمالاً اطلاعات حساس را به دست آورد یا داده‌ها را تغییر دهد. (CVE-2012-2013)\n\n- آسیب‌پذیری نامشخصی مرتبط با اعتبارسنجی نادرست ورودی وجود دارد. (CVE-2012-2014)\n\n- آسیب‌پذیری نامشخصی به کاربران راه دور بدون احراز هویت اجازه می‌دهد امتیازات کسب کنند و اطلاعات حساس را به دست آورند. (CVE-2012-2015)\n\n- آسیب‌پذیری نامشخصی به کاربران محلی اجازه می‌دهد از طریق بردارهای ناشناخته اطلاعات حساس را به دست آورند. (CVE-2012-2016)',        'solution': 'به HP System Management Homepage نسخه 7.1.1 یا بالاتر ارتقا دهید.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?d07467b6\nhttps://www.securityfocus.com/archive/1/523320/30/0/threaded'    },    '90251': {        'pluginName': 'HP System Management Homepage < 7.2.6 Multiple Vulnerabilities (FREAK)',        'cve': 'CVE-2014-0015, CVE-2014-0138, CVE-2014-0139, CVE-2014-2522, CVE-2014-2641, CVE-2014-3569, CVE-2014-3570, CVE-2014-3571, CVE-2014-3572, CVE-2014-8275, CVE-2015-0204, CVE-2015-0205, CVE-2015-0206, CVE-2015-0207, CVE-2015-0208, CVE-2015-0209, CVE-2015-0285, CVE-2015-0286, CVE-2015-0287, CVE-2015-0288, CVE-2015-0289, CVE-2015-0290, CVE-2015-0291, CVE-2015-0292, CVE-2015-0293, CVE-2015-1788, CVE-2015-1790, CVE-2015-1791, CVE-2015-1792, CVE-2015-3143, CVE-2015-3145, CVE-2015-3148',        'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی سرور وب راه دور پیش از 7.2.6 است. بنابراین، تحت تأثیر چندین آسیب‌پذیری، از جمله آسیب‌پذیری‌های اجرای کد از راه دور، در چندین مؤلفه و کتابخانه‌های شخص ثالث قرار دارد:\n\n- HP SMH (XSRF)\n- libcurl\n- OpenSSL',        'solution': 'به HP System Management Homepage (SMH) نسخه 7.2.6 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?5bc0a4e1\nhttps://www.openssl.org/news/secadv/20150108.txt\nhttps://www.smacktls.com/#freak\nhttps://www.openssl.org/news/secadv/20150319.txt'    },    '69020': {        'pluginName': 'HP System Management Homepage < 7.2.1.0 Multiple Vulnerabilities (BEAST)',        'cve': 'CVE-2011-3389, CVE-2012-0883, CVE-2012-2110, CVE-2012-2311, CVE-2012-2329, CVE-2012-2335, CVE-2012-2336, CVE-2012-5217, CVE-2013-2355, CVE-2013-2356, CVE-2013-2357, CVE-2013-2358, CVE-2013-2359, CVE-2013-2360, CVE-2013-2361, CVE-2013-2362, CVE-2013-2363, CVE-2013-2364, CVE-2013-4821',        'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی سرور وب راه دور پیش از 7.2.1.0 است. بنابراین، تحت تأثیر آسیب‌پذیری‌های زیر قرار دارد:\n\n- آسیب‌پذیری افشای اطلاعات، معروف به BEAST، در پروتکل‌های SSL 3.0 و TLS 1.0 به دلیل نقص در نحوه انتخاب بردار اولیه (IV) هنگام کار در حالت‌های زنجیره بلوک رمز (CBC) وجود دارد. یک مهاجم مرد میانی می‌تواند با استفاده از حمله انتخاب مرزی بلوکی (BCBA) در جلسه HTTPS، همراه با کد جاوااسکریپت که از API WebSocket HTML5، API Java URLConnection یا API Silverlight WebClient استفاده می‌کند، داده‌های هدر HTTP متنی را به دست آورد. (CVE-2011-3389)\n\n- ابزار \'apachectl\' می‌تواند نام دایرکتوری با طول صفر را در LD_LIBRARY_PATH از طریق فایل \'envvars\' دریافت کند. یک مهاجم محلی با دسترسی به این ابزار می‌تواند از این طریق یک شیء مشترک پویا (DSO) مخرب را بارگذاری کند و منجر به اجرای کد دلخواه شود. (CVE-2012-0883)\n\n- خطاهای نامشخص متعدد می‌توانند حملات انکار سرویس از راه دور را امکان‌پذیر کنند. (CVE-2012-2110، CVE-2012-2329، CVE-2012-2336، CVE-2013-2357، CVE-2013-2358، CVE-2013-2359، CVE-2013-2360)\n\n- اصلاح برای CVE-2012-1823 مشکل پارامتر پرس‌وجو CGI را به‌طور کامل برطرف نمی‌کند. افشای کد منبع PHP و اجرای کد همچنان ممکن است. توجه داشته باشید که این آسیب‌پذیری تنها زمانی قابل بهره‌برداری است که PHP در پیکربندی‌های مبتنی بر CGI استفاده شود. آپاچی با \'mod_php\' پیکربندی قابل بهره‌برداری نیست. (CVE-2012-2311، CVE-2012-2335)\n\n- خطاهای نامشخص وجود دارند که می‌توانند دسترسی غیرمجاز را امکان‌پذیر کنند. (CVE-2012-5217، CVE-2013-2355)\n\n- خطاهای نامشخص وجود دارند که می‌توانند افشای اطلاعات حساس را امکان‌پذیر کنند. (CVE-2013-2356، CVE-2013-2363)\n\n- خطای نامشخصی وجود دارد که می‌تواند حملات اسکریپت‌نویسی بین‌سایتی را امکان‌پذیر کند. (CVE-2013-2361)\n\n- خطاهای نامشخص وجود دارند که می‌توانند به مهاجم محلی اجازه دهند شرایط انکار سرویس ایجاد کند. (CVE-2013-2362، CVE-2013-2364)\n\n- آسیب‌پذیری هنوز مشخص‌نشده‌ای وجود دارد که می‌تواند شرایط انکار سرویس ایجاد کند. (CVE-2013-4821)',        'solution': 'به HP System Management Homepage نسخه 7.2.1.0 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'https://www.zerodayinitiative.com/advisories/ZDI-13-204/\nhttp://www.nessus.org/u?2031110c\nhttps://www.securityfocus.com/archive/1/528723/30/0/threaded\nhttps://www.imperialviolet.org/2011/09/23/chromeandbeast.html\nhttps://www.openssl.org/~bodo/tls-cbc.txt'    },    '35362': {        'pluginName': 'MS09-001: Microsoft Windows SMB Vulnerabilities Remote Code Execution (958687) (uncredentialed check)',        'cve': 'CVE-2008-4834, CVE-2008-4835, CVE-2008-4114',        'description': 'هاست راه دور تحت تأثیر آسیب‌پذیری خرابی حافظه در SMB قرار دارد که ممکن است به مهاجم اجازه دهد کد دلخواه را اجرا کند یا انکار سرویس را علیه هاست راه دور انجام دهد.',        'solution': 'مایکروسافت مجموعه‌ای از وصله‌ها را برای ویندوز 2000، XP، 2003، ویستا و 2008 منتشر کرده است.',        'severity': '4',        'see_also': 'http://www.microsoft.com/technet/security/bulletin/ms09-001.mspx'    },    '73182': {        'pluginName': 'Microsoft Windows XP Unsupported Installation Detection',        'cve': '',        'description': 'هاست راه دور در حال اجرای مایکروسافت ویندوز XP است. پشتیبانی از این سیستم‌عامل توسط مایکروسافت در تاریخ 8 آوریل 2014 پایان یافت.\n\nعدم پشتیبانی به این معناست که هیچ وصله امنیتی جدیدی برای محصول توسط فروشنده منتشر نخواهد شد. در نتیجه، به احتمال زیاد حاوی آسیب‌پذیری‌های امنیتی است. علاوه بر این، مایکروسافت به احتمال زیاد گزارش‌های آسیب‌پذیری‌ها را بررسی یا تأیید نخواهد کرد.',        'solution': 'به نسخه‌ای از ویندوز که در حال حاضر پشتیبانی می‌شود ارتقا دهید.',        'severity': '4',        'see_also': 'http://www.nessus.org/u?2f80aef2\nhttp://www.nessus.org/u?321523eb\nhttps://blogs.technet.microsoft.com/filecab/2016/09/16/stop-using-smb1/\nhttp://www.nessus.org/u?8dcab5e4'    },    '184810': {        'pluginName': 'QNAP QTS Command Injection (QSA-23-35)',        'cve': 'CVE-2023-23369',        'description': 'نسخه QNAP QTS نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری ارجاع‌شده در مشاوره QSA-23-35 قرار دارد.\n\n- آسیب‌پذیری تزریق دستور سیستم‌عامل گزارش شده است که چندین نسخه سیستم‌عامل QNAP را تحت تأثیر قرار می‌دهد. در صورت بهره‌برداری، این آسیب‌پذیری می‌تواند به کاربران اجازه دهد دستورات را از طریق شبکه اجرا کنند. ما این آسیب‌پذیری را در نسخه‌های زیر برطرف کرده‌ایم: Multimedia Console 2.1.2 (04/05/2023) و بالاتر، Multimedia Console 1.4.8 (05/05/2023) و بالاتر، QTS 5.1.0.2399 ساخت 20230515 و بالاتر، QTS 4.3.6.2441 ساخت 20230621 و بالاتر، QTS 4.3.4.2451 ساخت 20230621 و بالاتر، QTS 4.3.3.2420 ساخت 20230621 و بالاتر، QTS 4.2.6 ساخت 20230621 و بالاتر، افزونه Media Streaming 500.1.1.2 (12/06/2023) و بالاتر، افزونه Media Streaming 500.0.0.11 (16/06/2023) و بالاتر (CVE-2023-23369)\n\nتوجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-35 را اعمال کنید.',        'severity': '4',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-35'    },    '161596': {        'pluginName': 'QNAP QTS Multiple Vulnerabilities in File Station (QSA-20-01)',        'cve': 'CVE-2018-19943, CVE-2018-19949, CVE-2018-19953',        'description': 'نسخه QNAP QTS نصب‌شده روی هاست راه دور تحت تأثیر چندین آسیب‌پذیری قرار دارد، به شرح زیر:\n\n- آسیب‌پذیری که به مهاجمان راه دور اجازه می‌دهد دستورات دلخواه را اجرا کنند. (CVE-2018-19949)\n\n- دو آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی (XSS) که به مهاجمان راه دور اجازه می‌دهند کد مخرب تزریق کنند. (CVE-2018-19943، CVE-2018-19953)\n\nتوجه داشته باشید که Nessus این بررسی را انجام نداده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به نسخه ثابت‌شده ارجاع‌شده در مشاوره QSA-20-01 ارتقا دهید.',        'severity': '4',        'see_also': 'https://www.qnap.com/en/security/advisory/qsa-20-01'    },    '159895': {        'pluginName': 'QNAP QTS / QuTS hero Command Injection (QSA-21-05)',        'cve': 'CVE-2020-2509',        'description': 'نسخه QNAP QTS یا QuTS hero روی هاست راه دور تحت تأثیر آسیب‌پذیری تزریق دستور است. در صورت بهره‌برداری، این آسیب‌پذیری به مهاجمان اجازه می‌دهد دستورات دلخواه را در برنامه‌ای به خطر افتاده اجرا کنند.\n\nتوجه داشته باشید که Nessus این بررسی را نداشته و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راهکار را اعمال کرده و به نسخه ثابت‌شده ارجاع‌شده در مشاوره QSA-21-05 ارتقا دهید.',        'severity': '4',        'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-05'    },    '134220': {        'pluginName': 'nginx < 1.17.7 Information Disclosure',        'cve': 'CVE-2019-20372',        'description': 'طبق هدر پاسخ سرور، نسخه نصب‌شده nginx پیش از 1.17.7 است. بنابراین، تحت تأثیر آسیب‌پذیری افشای اطلاعات قرار دارد.',        'solution': 'به nginx نسخه 1.17.7 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'http://www.nessus.org/u?fd026623'    },    '99130': {        'pluginName': 'ESXi 6.0 U1 < Build 5251621 / 6.0 U2 < Build 5251623 / 6.0 U3 < Build 5224934 Multiple Vulnerabilities (VMSA-2017-0006) (remote check)',        'cve': 'CVE-2017-4903, CVE-2017-4904, CVE-2017-4905',        'description': 'نسخه هاست VMware ESXi 6.۰ راه دور، نسخه ۶.۰ U1 پیش از ساخت ۵۲۵۱۶۲۱، ۶.۰ U2 پیش از ساخت ۵۲۵۱۶۲۳، یا ۶.۰ U3 پیش از ساخت ۵۲۲۴۹۳۴ است. بنابراین، تحت تأثیر چندین آسیب‌پذیری قرار دارد:\n\n- نقص در مقداردهی اولیه حافظه پشته وجود دارد که به مهاجم روی مهمان اجازه می‌دهد کد دلخواه را روی هاست اجرا کند. (CVE-۲۰۱۷-۴۹۰۳)\n\n- نقص نامشخصی در مقداردهی اولیه حافظه وجود دارد که به مهاجم روی مهمان اجازه می‌دهد کد دلخواه را روی هاست اجرا کند. (CVE-۲۰۱۷-۴۹۰۴)\n\n- نقص نامشخصی در مقداردهی اولیه حافظه وجود دارد که افشای اطلاعات حساس را امکان‌پذیر می‌کند. (CVE-۲۰۱۷-۴۹۰۵)',        'solution': 'وصله ESXi600-201703401-SG، ESXi600-201703002 یا ESXi600-207003 را طبق مشاوره فروشنده اعمال کنید.',        'severity': '3',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2017-0006.html\nhttp://www.nessus.org/u?29e8975b\nhttp://www.nessus.org/u?0ac633b1'    },    '102698': {        'pluginName': 'ESXi 6.0 < Build 5485776\nMultiple Vulnerabilities (VMSA-2017-0015)\n(remote check)',        'cve': 'CVE-2016-2183, CVE-2016-7055, CVE-2016-1000110, CVE-2017-3730, CVE-2017-3731, CVE-2017-3732, CVE-2017-4925',        'description': 'نسخه هاست VMware ESXi 6.۰ راه دور پیش از ساخت ۵۲۲۴۵۲۹ است. بنابراین، تحت تأثیر چندین آسیب‌پذیری در ابزارهای VMware و بسته‌های همراه شده OpenSSL و Python، و همچنین آسیب‌پذیری ارجاع به نوی اشاره‌گر NULL مرتبط با مدیریت درخواست‌های RPC قرار دارد که می‌تواند به مهاجم اجازه دهد یک ماشین مجازی را خراب کند.',        'solution': 'وصله ESXi600-201706101-SG را طبق مشاوره فروشنده اعمال کنید.',        'severity': '3',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2017-0015.html\nhttp://www.nessus.org/u?e03fa029'    },    '111759': {        'pluginName': 'ESXi 5.5 / 6.0 / 6.5 / 6.7 Speculative Execution Side Channel Vulnerability (Foreshadow) (VMSA-2018-0020) (remote check)',        'cve': 'CVE-2018-3646',        'description': 'هاست VMware ESXi راه دور نسخه ۵.۵، ۶.۰، ۶.۵ یا ۶.۷ است و فاقد یک وصله امنیتی است. بنابراین، آسیب‌پذیر در برابر حمله کانال جانبی اجرای فرضی، معروف به L1 Terminal Fault (L1TF است. مهاجمی که با موفقیت از L1TF بهره‌برداری کند، ممکن است بتواند داده‌های ممتاز را در مرزهای اعتماد بخواند.',        'solution': 'وصله مناسب را طبق ارجاع در مشاوره فروشنده اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2018-0020.html\nhttps://foreshadowattack.eu/'    },    '118466': {        'pluginName': 'ESXi 6.0 / 6.۱ / 7.0 Out-of-Bounds Read Vulnerability (VMSA-2018-0026)\n(Remote Check)',        'cve': 'CVE-2018-6974\n',        'description': 'هاست VMware ESXi راه دور نسخه ۶.۰، ۶.۵ یا ۶.۰ است و فاقد یک وصله امنیتی است. بنابراین، تحت تأثیر آسیب‌پذیری خواندن خارج از محدوده در دستگاه‌های SVGA قرار دارد. مهاجمی با دسترسی به سیستم مهمان ممکن است با بهره‌گیری از این آسیب‌پذیری، بتواند کد را روی هاست اجرا کند.\n',        'severity': '3',        'solution': 'وصله مناسب را طبق ارجاع در مشاوره فروشنده اعمال کنید.\n\n',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2018-0026.html\n'    },    '105486': {        'pluginName': 'ESXi 5.5 / 6.0 / 0.6.5 / 6.7 Multiple Vulnerabilities (VMSA-2017-0021) (VMSA-2018-0002) (Spectre) (remote check)',        'cve': 'CVE-2017-4940, CVE-2017-4941, CVE-2017-5715, CVE-2017-5753',        'description': 'هاست VMware ESXi راه دور نسخه ۵.۵، ۶.۰ یا ۵/0 است و فاقد یک وصله امنیتی است. بنابراین، تحت تأثیر چندین آسیب‌پذیری قرار دارد که می‌تواند اجرای کد را در یک ماشین مجازی از طریق جلسه VNC احراز هویت‌شده و همچنین افشای اطلاعات از یک ماشین مجازی به ماشین مجازی دیگر روی همان هاست را امکان‌پذیر کند.',        'solution': 'وصله مناسب را طبق ارجاع در مشاوره فروشنده اعمال کنید.',        'severity': '3',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2017-0021.html\nhttps://www.talosintelligence.com/vulnerability_reports/TALOS-2017-0369\nhttps://www.vmware.com/security/advisories/VMSA-2018-0002.html\nhttps://meltdownattack.com/'    },    '118885': {        'pluginName': 'ESXi 6.0 / 6.5 / 6.7 Multiple Vulnerabilities (VMSA-2018-0027) (Remote Check)',        'cve': 'CVE-2018-6981, CVE-2018-6982',        'description': 'هاست VMware ESXi راه دور نسخه ۶.۰، ۶.۵ یا ۶.۷ است و فاقد یک وصله امنیتی است. بنابراین، تحت تأثیر چندین آسیب‌پذیری قرار دارد. بهره‌گیری از شدید‌ترین این آسیب‌پذیری‌ها می‌تواند به مهاجم اجازه دهد کد دلخواه را با سطح دسترسی کاربر غیرممتاز در سیستم مهمان روی هاست اجرا کند.\n\nتوجه داشته باشید: CVE-2018-6982 تنها به نصب‌های ESXi 6.۵ و ۶.۷ اعمال می‌شود.\n نصب‌های ESXi 6.6 تحت تأثیر قرار نمی‌گیرند.',        'solution': 'وصله مناسب را طبق ارجاع در مشاوره فروشنده اعمال کنید.',        'severity': '3',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2018-0027.html'    },    '123518': {        'pluginName': 'ESXi 6.0 / 6.5 / 6.7 Multiple Vulnerabilities (VMSA-2019-0005) (Remote Check)',        'cve': 'CVE-2019-5518, CVE-2019-5519',        'description': 'هاست VMware ESXi راه دور نسخه ۶.۰، ۶.۵ یا ۶.۷ است و فاقد یک وصله امنیتی است. بنابراین، تحت تأثیر چندین آسیب‌پذیری قرار دارد، شامل:\n\n- آسیب‌پذیری خواندن/نوشتن خارج از محدوده و آسیب‌پذیری زمان بررسی زمان استفاده (TOCTOU) در کنترلر USB مجازی ۱.۱ UHCI (Universal Host Controller Interface). بهره‌برداری از این مسائل نیازمند دسترسی مهاجم به یک ماشین مجازی با کنترلر USB مجازی است. این مسائل ممکن است به مهمان اجازه دهد کد را روی هاست اجرا کند. (CVE-2019-5518, CVE-2019-5519)',        'solution': 'وصله مناسب را طبق ارجاع در مشاوره فروشنده اعمال کنید.',        'severity': '2',        'see_also': 'https://www.vmware.com/security/advisories/VMSA-2019-0005.html'    },    '10547': {        'pluginName': 'Microsoft Windows LAN Manager SNMP LanMan Services Disclosure',        'cve': 'CVE-1999-0499',        'description': 'امکان گرفتن لیست خدمات LanMan روی هاست راه دور با ارسال درخواست‌های SNMP با OID 10547.1.1 وجود دارد.\n\nمهاجم ممکن است از این اطلاعات برای کسب دانش بیشتر درباره هاست هدف استفاده کند.',        'solution': 'اگر از سرویس SNMP استفاده نمی‌کنید، آن را روی هاست راه دور غیرفعال کنید یا بسته‌های UDP ورودی به این پورت را فیلتر کنید.',        'severity': '1',        'see_also': ''    },    '10546': {        'pluginName': 'Microsoft Windows LAN Manager SNMP LanMan Users Disclosure',        'cve': 'CVE-1999-0499',        'description': 'امکان گرفتن لیست کاربران LanMan روی هاست راه دور با ارسال درخواست‌های SNMP با OID 10546-001 وجود دارد.\n\nمهاجم ممکن است از این اطلاعات برای کسب دانش بیشتر درباره هاست هدف استفاده کند.',        'solution': 'اگر از سرویس SNMP استفاده نمی‌کنید، آن را روی هاست راه دور غیرفعال کنید یا بسته‌های UDP ورودی به این پورت را فیلتر کنید.',        'severity': '2',        'see_also': ''    },        '10548': {        'pluginName': 'Microsoft Windows LAN Manager SNMP LanMan Shares Disclosure',        'cve': 'CVE-1999-0499',        'description': 'امکان دریافت لیست اشتراک‌های LanMan روی هاست راه دور با ارسال درخواست‌های SNMP با OID 1.3.6.1.4.1.77.1.2.27.1.1 وجود دارد.\n\nمهاجم ممکن است از این اطلاعات برای کسب دانش بیشتر درباره هاست هدف استفاده کند.',        'solution': 'اگر از سرویس SNMP استفاده نمی‌کنید، آن را روی هاست راه دور غیرفعال کنید یا بسته‌های UDP ورودی به این پورت را فیلتر کنید.',        'severity': '2',        'see_also': ''    },    '122927': {        'pluginName': 'Windows Deployment Services TFTP Server Remote Code Execution Vulnerability',        'cve': 'CVE-2019-0603',        'description': 'آسیب‌پذیری اجرای کد از راه دور در نحوه مدیریت اشیاء در حافظه توسط سرور TFTP سرویس‌های استقرار ویندوز وجود دارد. یک مهاجم راه دور می‌تواند با استفاده از یک درخواست دستکاری‌شده، کد دلخواه را با امتیازات بالا روی سیستم هدف اجرا کند.',        'solution': 'به‌روزرسانی‌های امنیتی مناسب ذکرشده در لینک See Also را نصب کنید.',        'severity': '3',        'see_also': 'http://www.nessus.org/u?ae99134e'    },    '190681': {        'pluginName': 'QNAP QTS Vulnerability in QTS (QSA-24-01)',        'cve': 'CVE-2023-32967',        'description': 'نسخه QNAP QTS نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری ارجاع‌شده در مشاوره QSA-24-01 قرار دارد.\n\n- آسیب‌پذیری احراز هویت نادرست گزارش شده است که چندین نسخه سیستم‌عامل QNAP را تحت تأثیر قرار می‌دهد. در صورت بهره‌برداری، این آسیب‌پذیری می‌تواند به کاربران احراز هویت‌شده اجازه دهد محدودیت‌های دسترسی مورد نظر را از طریق شبکه دور بزنند.\n\nتوجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-24-01 را اعمال کنید.',        'severity': '2',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-24-01'    },    '190550': {        'pluginName': 'QNAP QTS / QuTS hero Vulnerability in QTS, QuTS hero (QSA-23-30)',        'cve': 'CVE-2023-39297',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری ارجاع‌شده در مشاوره QSA-23-30 قرار دارد.\n\n- آسیب‌پذیری تزریق دستور سیستم‌عامل گزارش شده است که چندین نسخه سیستم‌عامل QNAP را تحت تأثیر قرار می‌دهد. در صورت بهره‌برداری، این آسیب‌پذیری می‌تواند به کاربران احراز هویت‌شده اجازه دهد دستورات را از طریق شبکه اجرا کنند.\n\nتوجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-30 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-30'    },    '190552': {        'pluginName': 'QNAP QTS / QuTS hero Vulnerability in QTS, QuTS hero (QSA-23-47)',        'cve': 'CVE-2023-45025',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر آسیب‌پذیری ارجاع‌شده در مشاوره QSA-23-47 قرار دارد.\n\n- آسیب‌پذیری تزریق دستور سیستم‌عامل گزارش شده است که چندین نسخه سیستم‌عامل QNAP را تحت تأثیر قرار می‌دهد. در صورت بهره‌برداری، این آسیب‌پذیری می‌تواند به کاربران اجازه دهد دستورات را از طریق شبکه اجرا کنند.\n\nتوجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-23-47 را اعمال کنید.',        'severity': '4',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-47'    },    '190361': {        'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities in QTS, QuTS hero, and QuTScloud (QSA-24-05)',        'cve': 'CVE-2023-47567, CVE-2023-47568',        'description': 'نسخه QNAP QTS / QuTS hero نصب‌شده روی هاست راه دور تحت تأثیر چندین آسیب‌پذیری ارجاع‌شده در مشاوره QSA-24-05 قرار دارد.\n\nتوجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'راه‌حل ارجاع‌شده در مشاوره QSA-24-05 را اعمال کنید.',        'severity': '3',        'see_also': 'https://www.qnap.com/en/security-advisory/QSA-24-05'    },    '142742': {        'pluginName': 'Adobe Connect < 11.0.5 XSS (APSB20-69)',        'cve': 'CVE-2020-24442, CVE-2020-24443',        'description': 'نسخه Adobe Connect در حال اجرا روی هاست راه دور پیش از 11.0.5 است. بنابراین، تحت تأثیر چندین آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی (XSS) به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر قبل از بازگشت به کاربران قرار دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با متقاعد کردن کاربر به کلیک روی یک URL دستکاری‌شده، از این آسیب‌پذیری‌ها بهره‌برداری کند تا کد اسکریپت دلخواه را در جلسه مرورگر کاربر اجرا کند.\n\nتوجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به Adobe Connect نسخه 11.0.5 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'https://helpx.adobe.com/security/products/connect/apsb20-69.html'    },    '147419': {        'pluginName': 'Adobe Connect <= 11.0.5 Multiple Vulnerabilities (APSB21-19)',        'cve': 'CVE-2021-21079, CVE-2021-21080, CVE-2021-21081, CVE-2021-21085',        'description': 'نسخه Adobe Connect در حال اجرا روی هاست راه دور 11.0.5 یا قدیمی‌تر است. بنابراین، تحت تأثیر چندین آسیب‌پذیری قرار دارد، از جمله:\n\n- چندین آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی بازتابی به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر قبل از بازگشت به کاربران. یک مهاجم راه دور می‌تواند با متقاعد کردن کاربر به کلیک روی یک URL دستکاری‌شده، از این آسیب‌پذیری‌ها بهره‌برداری کند تا کد اسکریپت دلخواه را در جلسه مرورگر کاربر اجرا کند. (CVE-2021-21079، CVE-2021-21080، CVE-2021-21081)\n\n- آسیب‌پذیری اجرای کد دلخواه به دلیل اعتبارسنجی نادرست ورودی. (CVE-2021-21085)\n\nتوجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به Adobe Connect نسخه 11.2 یا بالاتر ارتقا دهید.',        'severity': '3',        'see_also': 'https://helpx.adobe.com/security/products/connect/apsb21-19.html'    },    '150440': {        'pluginName': 'Adobe Connect <11.2.2 Privilege Escalation (APSB21-36)',        'cve': 'CVE-2021-28579',        'description': 'نسخه Adobe Connect در حال اجرا روی هاست راه دور 11.2.1 یا قدیمی‌تر است. بنابراین، تحت تأثیر آسیب‌پذیری ارتقای امتیاز قرار دارد. این آسیب‌پذیری به دلیل محدودیت‌های دسترسی نادرست وجود دارد. یک مهاجم راه دور می‌تواند محدودیت‌های امنیتی پیاده‌سازی‌شده را دور بزند و دسترسی غیرمجاز به برنامه به دست آورد.\n\nتوجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.',        'solution': 'به Adobe Connect نسخه 11.2.2 یا بالاتر ارتقا دهید.',        'severity': '2',        'see_also': 'https://helpx.adobe.com/security/products/connect/apsb21-36.html'    },        "152487": {        "pluginName": "Adobe Connect < 11.2.3 Privilege Escalation (APSB21-66)",        "cve": "CVE-2021-36061, CVE-2021-36062, CVE-2021-36063",        "description": "نسخه Adobe Connect در حال اجرا روی هاست راه دور 11.2.2 یا قدیمی‌تر است. بنابراین، تحت تأثیر چندین آسیب‌پذیری قرار دارد:\n\n- نقض اصول طراحی امن، منجر به دور زدن ویژگی امنیتی شده است. (CVE-2021-36061)\n\n- اسکریپت‌نویسی بین‌سایتی (XSS بازتابی)، منجر به اجرای کد دلخواه شده است. (CVE-2021-36062, CVE-2021-36063)\n\nتوجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.",        "solution": "به Adobe Connect نسخه 11.2.3 یا بالاتر ارتقا دهید.",        "severity": "2",        "see_also": "https://helpx.adobe.com/security/products/connect/apsb21-66.html"    },    "154144": {        "pluginName": "Adobe Connect < 11.2.3 Multiple Vulnerabilities (APSB21-91)",        "cve": "CVE-2021-40719, CVE-2021-40721",        "description": "نسخه Adobe Connect در حال اجرا روی هاست راه دور 11.2.2 یا قدیمی‌تر است. بنابراین، تحت تأثیر چندین آسیب‌پذیری قرار دارد:\n\n- آسیب‌پذیری ناامن در سریال‌سازی در Adobe Connect وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند از این آسیب‌پذیری برای اجرای کد دلخواه روی هاست هدف بهره‌برداری کند. (CVE-2021-40719)\n\n- آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی (XSS) بازتابی در Adobe Connect به دلیل اعتبارسنجی نادرست ورودی ارائه‌شده توسط کاربر قبل از بازگشت به کاربران وجود دارد. یک مهاجم راه دور بدون احراز هویت می‌تواند با متقاعد کردن کاربر به کلیک روی یک URL دستکاری‌شده، از این آسیب‌پذیری بهره‌برداری کند تا کد اسکریپت دلخواه را در جلسه مرورگر کاربر اجرا کند. (CVE-2021-40721)\n\nتوجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش‌شده برنامه وابسته است.",        "solution": "به Adobe Connect نسخه 11.2.3 یا بالاتر ارتقا دهید.",        "severity": "2",        "see_also": "https://helpx.adobe.com/security/products/connect/apsb21-91.html"    },    "51892": {        "pluginName": "OpenSSL SSL_OP_NETSCAPE_REUSE_CIPHER_CHANGE_BUG Session Resume Ciphersuite Downgrade Issue",        "cve": "CVE-2010-4180",        "description": "نسخه OpenSSL روی هاست راه دور نشان داده شده است که اجازه از سرگیری جلسه با رمزنگاری ضعیف‌تر از آنچه در زمان شروع جلسه استفاده شده بود را می‌دهد. این بدان معناست که یک مهاجم که شروع یک اتصال SSL را مشاهده کند (به عنوان مثال، با جاسوسی)، می‌تواند حافظه نهان جلسه OpenSSL را دستکاری کند تا از سرگیری‌های بعدی آن جلسه از رمزنگاری ضعیف‌تر انتخاب‌شده توسط مهاجم استفاده کند.\n\nتوجه داشته باشید که سایر پیاده‌سازی‌های SSL نیز ممکن است تحت تأثیر این آسیب‌پذیری قرار گیرند.",        "solution": "به OpenSSL نسخه 0.9.8q / 1.0.0.c یا بالاتر ارتقا دهید یا با فروشنده خود برای دریافت وصله تماس بگیرید.",        "severity": "2",        "see_also": "https://www.openssl.org/news/secadv/20101202.txt"    },    "89058": {        "pluginName": "SSL DROWN Attack Vulnerability (Decrypting RSA with Obsolete and Weakened eNcryption)",        "cve": "CVE-2016-0800",        "description": "هاست راه دور از SSLv2 پشتیبانی می‌کند و بنابراین ممکن است تحت تأثیر آسیب‌پذیری‌ای باشد که امکان حمله اوراکل پدینگ Bleichenbacher بین‌پروتکلی معروف به DROWN (رمزگشایی RSA با رمزنگاری منسوخ و ضعیف) را فراهم می‌کند. این آسیب‌پذیری به دلیل نقص در پیاده‌سازی نسخه 2 لایه سوکت‌های امن (SSLv2) وجود دارد و امکان رمزگشایی ترافیک TLS ضبط‌شده را فراهم می‌کند. یک مهاجم مرد میانی می‌تواند با استفاده از ترافیک ضبط‌شده قبلی، رمزنگاری ضعیف و مجموعه‌ای از اتصالات دستکاری‌شده به سرور SSLv2 که از همان کلید خصوصی استفاده می‌کند، از این آسیب‌پذیری برای رمزگشایی اتصال TLS بهره‌برداری کند.",        "solution": "SSLv2 و مجموعه‌های رمزنگاری درجه صادراتی را غیرفعال کنید. اطمینان حاصل کنید که کلیدهای خصوصی در هیچ‌جا با نرم‌افزار سروری که از اتصالات SSLv2 پشتیبانی می‌کند استفاده نمی‌شوند.",        "severity": "2",        "see_also": "https://drownattack.com/\nhttps://drownattack.com/drown-attack-paper.pdf"    },    "34694": {        "pluginName": "HP System Management Homepage < 2.1.15.210 Unspecified XSS",        "cve": "CVE-2008-4411",        "description": "هاست راه دور به نظر می‌رسد در حال اجرای HP System Management Homepage (SMH)، یک رابط مدیریت مبتنی بر وب برای سرورهای ProLiant و Integrity است.\n\nنسخه HP SMH نصب‌شده روی هاست راه دور در اعتبارسنجی ورودی کاربر به یک پارامتر و اسکریپت نامشخص قبل از استفاده از آن برای تولید HTML پویا شکست می‌خورد. یک مهاجم راه دور ممکن است بتواند از این مشکل برای اجرای کد HTML و اسکریپت دلخواه توسط مرورگر کاربر در زمینه وب‌سایت تحت تأثیر بهره‌برداری کند.",        "solution": "به HP System Management Homepage نسخه 2.1.15.210 یا بالاتر ارتقا دهید.",        "severity": "2",        "see_also": "http://www.nessus.org/u?ea065b75\nhttps://seclists.org/bugtraq/2008/Oct/68"    },    "38832": {        "pluginName": "HP System Management Homepage < 3.0.1.73 Multiple Flaws",        "cve": "CVE-2008-5077, CVE-2008-5814, CVE-2009-1418",        "description": "طبق شماره نسخه خودگزارش‌شده، نصب HP System Management Homepage روی هاست راه دور قدیمی‌تر از 3.0.1.73 است. چنین نسخه‌هایی گزارش شده است که تحت تأثیر چندین نقص قرار دارند:\n\n- ضعفی در PHP می‌تواند برای انجام حملات اسکریپت‌نویسی بین‌سایتی بهره‌برداری شود، به شرطی که دستورالعمل PHP 'display_errors' فعال باشد. (CVE-2008-5814)\n\n- آسیب‌پذیری در نسخه‌های OpenSSL پیش از 0.9.8i می‌تواند برای دور زدن اعتبارسنجی زنجیره گواهی بهره‌برداری شود. (CVE-2008-5077)\n\n- نسخه‌های ویندوز و لینوکس SMH تحت تأثیر آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی قرار دارند. (CVE-2009-1418)",        "solution": "به HP System Management Homepage نسخه 3.0.1.73 یا بالاتر ارتقا دهید.",        "severity": "2",        "see_also": "http://www.nessus.org/u?5252a6f9\nhttp://www.nessus.org/u?e2a507a8"    },    "46015": {        "pluginName": "HP System Management Homepage < 6.0.0.96 / 6.0.0-95 Multiple Vulnerabilities",        "cve": "CVE-2008-1468, CVE-2008-4226, CVE-2008-5557, CVE-2008-5814, CVE-2009-1377, CVE-2009-1378, CVE-2009-1379, CVE-2009-1386, CVE-2009-1387, CVE-2009-4185, CVE-2010-1034",        "description": "طبق شماره نسخه خودگزارش‌شده، نصب HP System Management Homepage روی هاست راه دور قدیمی‌تر از 6.0.0.96 / 6.0.0-95 است. چنین نسخه‌هایی ممکن است تحت تأثیر آسیب‌پذیری‌های زیر قرار گیرند:\n\n- آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی (XSS) به دلیل عدم اعتبارسنجی ورودی رمزگذاری‌شده UTF-7. مرورگرها تنها در صورتی تحت تأثیر قرار می‌گیرند که رمزگذاری روی انتخاب خودکار تنظیم شده باشد. (CVE-2008-1468)\n\n- سرریز عدد صحیح در کتابخانه libxml2 که می‌تواند منجر به سرریز هیپ شود. (CVE-2008-4226)\n\n- سرریز بافر در افزونه mbstring PHP. (CVE-2008-5557)\n\n- XSS نامشخص در PHP زمانی که 'display_errors' فعال باشد. (CVE-2008-5814)\n\n- چندین آسیب‌پذیری انکار سرویس در DTLS OpenSSL. (CVE-2009-1377, CVE-2009-1378, CVE-2009-1379, CVE-2009-1386, CVE-2009-1387)\n\n- آسیب‌پذیری اسکریپت‌نویسی بین‌سایتی به دلیل عدم اعتبارسنجی ورودی به پارامتر 'servercert' در '/proxy/smhu/getuiinfo'. (CVE-2009-4185)\n\n- آسیب‌پذیری نامشخص که می‌تواند به مهاجم اجازه دسترسی به اطلاعات حساس، تغییر داده‌ها یا ایجاد شرایط انکار سرویس را بدهد. (CVE-2010-1034)",        "solution": "به HP System Management Homepage نسخه 6.0.0.96 (ویندوز) / 6.0.0-95 (لینوکس) یا بالاتر ارتقا دهید.",        "severity": "4",        "see_also": "http://www.nessus.org/u?857eff38\nhttps://seclists.org/bugtraq/2010/Apr/205\nhttps://seclists.org/bugtraq/2010/Feb/47\nhttp://www.nessus.org/u?2eb58026\nhttp://www.nessus.org/u?205d52bb"    },    "46677": {        "pluginName": "HP System Management Homepage < 6.1.0.102 / 6.1.0-103 Multiple Vulnerabilities",        "cve": "CVE-2009-3555",        "description": "طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) در حال اجرا روی هاست راه دور ممکن است تحت تأثیر آسیب‌پذیری‌های زیر قرار گیرد:\n\n- مدیریت نادرست مذاکرات مجدد جلسه، که می‌تواند توسط یک حمله مرد میانی برای درج متن ساده دلخواه بهره‌برداری شود. (CVE-2009-3555)\n\n- آسیب‌پذیری نامشخص در نسخه 2.0.18 مؤلفه Namazu، که توسط نسخه ویندوز SMH استفاده می‌شود.",        "solution": "به HP System Management Homepage نسخه 6.1.0.102 (ویندوز) / 6.1.0-103 (لینوکس) یا بالاتر ارتقا دهید.",        "severity": "2",        "see_also": "https://seclists.org/bugtraq/2010/May/139\nhttp://www.nessus.org/u?4e8707ba"    },    "49272": {        "pluginName": "HP System Management Homepage < 6.2 Multiple Vulnerabilities",        "cve": "CVE-2009-3555, CVE-2009-4017, CVE-2009-4018, CVE-2009-4143, CVE-2010-1586, CVE-2010-2068, CVE-2010-3009, CVE-2010-3011, CVE-2010-3012, CVE-2010-3283, CVE-2010-3284",        "description": "طبق شماره نسخه خودگزارش‌شده، نصب HP System Management Homepage روی هاست راه دور قدیمی‌تر از 6.2 است. چنین نسخه‌هایی گزارش شده است که تحت تأثیر آسیب‌پذیری‌های زیر قرار دارند:\n\n- مدیریت نادرست مذاکرات مجدد جلسه، که می‌تواند در حمله مرد میانی برای درج متن ساده دلخواه بهره‌برداری شود. (CVE-2009-3555)\n\n- مهاجم ممکن است بتواند با استفاده از درخواست POST با محتوای 'multipart/form-data' فایل‌ها را آپلود کند، حتی اگر اسکریپت هدف به‌طور خاص از آپلود فایل پشتیبانی نکند. (CVE-2009-4017)\n\n- تابع 'proc_open' در PHP می‌تواند برای دور زدن دستورات 'safe_mode_allowed_env_vars' و 'safe_mode_protected_env_vars' مورد سوءاستفاده قرار گیرد. (CVE-2009-4018)\n\n- PHP به‌طور مناسب داده‌های جلسه را در رابطه با خرابی وقفه '$_SESSION' و دستور 'session.save_path' محافظت نمی‌کند. (CVE-2009-4143)\n\n- برنامه امکان تغییر مسیر URL دلخواه را فراهم می‌کند. (CVE-2010-1586 و CVE-2010-3283)\n\n- آسیب‌پذیری افشای اطلاعات در mod_proxy_ajp، mod_reqtimeout و mod_proxy_http آپاچی در رابطه با شرایط超时 وجود دارد. توجه داشته باشید که این مشکل تنها SMH روی ویندوز را تحت تأثیر قرار می‌دهد. (CVE-2010-2068)\n\n- آسیب‌پذیری افشای اطلاعات هنوز مشخص‌نشده ممکن است به کاربر مجاز اجازه دسترسی به اطلاعات حساس را بدهد، که به نوبه خود می‌تواند برای کسب دسترسی ریشه در نصب‌های لینوکس SMH بهره‌برداری شود. (CVE-2010-3009)\n\n- مشکل تقسیم پاسخ HTTP هنوز مشخص‌نشده وجود دارد. (CVE-2010-3011)\n\n- مشکل اسکریپت‌نویسی بین‌سایتی هنوز مشخص‌نشده وجود دارد. (CVE-2010-3012)\n\n- آسیب‌پذیری هنوز مشخص‌نشده می‌تواند منجر به افشای اطلاعات حساس از راه دور شود. (CVE-2010-3284)",        "solution": "به HP System Management Homepage نسخه 6.2.0 یا بالاتر ارتقا دهید.",        "severity": "3",        "see_also": "https://www.securityfocus.com/archive/1/513684/30/0/threaded\nhttps://www.securityfocus.com/archive/1/513771/30/0/threaded\nhttps://www.securityfocus.com/archive/1/513840/30/0/threaded\nhttps://www.securityfocus.com/archive/1/513917/30/0/threaded\nhttps://www.securityfocus.com/archive/1/513918/30/0/threaded\nhttps://www.securityfocus.com/archive/1/513920/30/0/threaded"    },    "53532": {        "pluginName": "HP System Management Homepage < 6.3 Multiple Vulnerabilities",        "cve": "CVE-2010-1917, CVE-2010-2531, CVE-2010-2939, CVE-2010-2950, CVE-2010-3709, CVE-2010-4008, CVE-2010-4156, CVE-2011-1540, CVE-2011-1541",        "description": "طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی‌شده روی هاست راه دور قدیمی‌تر از 6.3 است. چنین نسخه‌هایی گزارش شده است که تحت تأثیر آسیب‌پذیری‌های زیر قرار دارند:\n\n- خطایی در تابع 'fnmatch' در نسخه همراه PHP وجود دارد که می‌تواند منجر به اتمام پشته شود. (CVE-2010-1917)\n\n- آسیب‌پذیری افشای اطلاعات در تابع 'var_export' در نسخه همراه PHP وجود دارد که می‌تواند هنگام مدیریت شرایط خطای خاص فعال شود. (CVE-2010-2531)\n\n- آسیب‌پذیری آزادسازی دوگانه در تابع 'ssl3_get_key_exchange()' در کتابخانه شخص ثالث OpenSSL می‌تواند برای خراب کردن برنامه مورد سوءاستفاده قرار گیرد. (CVE-2010-2939)\n\n- آسیب‌پذیری رشته فرمت در افزونه phar در نسخه همراه PHP می‌تواند منجر به افشای محتوای حافظه و احتمالاً اجرای کد دلخواه از طریق URI 'phar://' دستکاری‌شده شود. (CVE-2010-2950)\n\n- ارجاع به اشاره‌گر NULL در 'ZipArchive::getArchiveComment' در نسخه همراه PHP می‌تواند برای خراب کردن برنامه مورد سوءاستفاده قرار گیرد. (CVE-2010-3709)\n\n- نسخه همراه libxml2 ممکن است هنگام پردازش عبارات XPath نادرست از مکان‌های حافظه نامعتبر بخواند، که منجر به خرابی برنامه می‌شود. (CVE-2010-4008)\n\n- خطایی در تابع 'mb_strcut()' در نسخه همراه PHP می‌تواند با ارسال پارامتر 'length' بزرگ برای افشای اطلاعات حساس بالقوه از هیپ بهره‌برداری شود. (CVE-2010-4156)\n\n- آسیب‌پذیری اجرای کد از راه دور هنوز مشخص‌نشده می‌تواند به کاربر احراز هویت‌شده اجازه اجرای کد دلخواه با امتیازات سیستمی را بدهد. (CVE-2011-1540)\n\n- آسیب‌پذیری دسترسی غیرمجاز هنوز مشخص‌نشده می‌تواند منجر به به خطر افتادن کامل سیستم شود. (CVE-2011-1541)",        "solution": "به HP System Management Homepage نسخه 6.3 یا بالاتر ارتقا دهید.",        "severity": "4",        "see_also": "https://www.securityfocus.com/archive/1/517597/30/0/threaded"    },  	'10919':{
		'pluginName':'بازبررسی پورت باز',
		'description':'یکی از چندین پورت که قبلاً باز بودند اکنون بسته یا غیرفعال هستند. این موضوع می‌تواند نشان‌دهنده تغییرات در شبکه یا فایروال باشد.',
		'solution':'مراحل حل این مشکل شامل افزایش checks_read_timeout و/یا کاهش max_checks است.',
	},
	'19506':{
		'pluginName':'اطلاعات اسکن Nessus',
		'description':'این پلاگین برای هر میزبان تست شده، اطلاعات مربوط به خود اسکن را نمایش می‌دهد شامل: نسخه Nessus، تاریخ و زمان اسکن، مدت زمان اسکن و سایر تنظیمات اسکن.',
		'solution':'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'45590':{
		'pluginName':'شمارش پلتفرم مشترک (CPE)',
		'description':'این پلاگین با استفاده از اطلاعات به‌دست آمده از اسکن Nessus، گزارش CPE (Common Platform Enumeration) را ارائه می‌دهد. CPE یک روش استاندارد برای نام‌گذاری و شناسایی پلتفرم‌های IT، نرم‌افزارها و بسته‌هاست.',
		'solution':'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'54615':{
		'pluginName':'نوع دستگاه',
		'description':'بر اساس سیستم‌عامل راه دور، امکان تشخیص نوع سیستم راه دور وجود دارد (مانند سرور، ایستگاه کاری، روتر، سوئیچ و غیره). این اطلاعات برای درک بهتر زیرساخت شبکه مفید است.',
		'solution':'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'11936':{
		'pluginName':'شناسایی سیستم‌عامل',
		'description':'با استفاده از ترکیبی از پروب‌های راه دور (مانند TCP/IP، SMB، HTTP، NTP، SNMP و غیره)، امکان تشخیص سیستم‌عامل و نسخه آن روی هاست راه دور وجود دارد. این اطلاعات برای ارزیابی امنیتی و مدیریت شبکه حیاتی است.',
		'solution':'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'33817':{
		'pluginName':'تخمین بار تست‌های عمومی CGI (همه تست‌ها)',
		'description':'این اسکریپت حداکثر تعداد درخواست‌هایی را که توسط تست‌های عمومی وب انجام خواهد شد محاسبه می‌کند. این اطلاعات برای تنظیم پارامترهای اسکن و جلوگیری از اشباع سرور هدف مفید است.',
		'solution':'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'86420':{
		'pluginName':'آدرس‌های MAC اترنت',
		'description':'این پلاگین آدرس‌های MAC کشف‌شده را از طریق پروب‌های راه دور (مانند SNMP و NetBIOS) و همچنین از طریق اطلاعات محلی جمع‌آوری می‌کند. آدرس MAC شناسه منحصربه‌فرد کارت شبکه است.',
		'solution':'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'50345':{
		'pluginName':'هدر پاسخ HTTP X-Frame-Options گم‌شده یا اجازه‌دهنده',
		'description':'وب‌سرور راه دور در برخی پاسخ‌ها هدر X-Frame-Options مجاز یا نامناسب تنظیم کرده یا اصلاً این هدر را تنظیم نکرده است. این موضوع امکان انجام حملات Clickjacking را فراهم می‌کند که مهاجم می‌تواند از آن برای فریب کاربران و انجام اقدامات ناخواسته استفاده کند.',
		'solution':'تنظیم هدر X-Frame-Options به درستی برای تمام منابع درخواستی. مقدار مناسب DENY یا SAMEORIGIN است.',
	},
	'50344':{
		'pluginName':'هدر پاسخ HTTP Content-Security-Policy frame-ancestors گم‌شده یا اجازه‌دهنده',
		'description':'وب‌سرور راه دور در برخی پاسخ‌ها هدر Content-Security-Policy (CSP) frame-ancestors مجاز یا نامناسب تنظیم کرده یا اصلاً این هدر را تنظیم نکرده است. این موضوع امکان انجام حملات Clickjacking را فراهم می‌کند.',
		'solution':'تنظیم هدر Content-Security-Policy frame-ancestors غیرمجاز برای تمام منابع درخواستی. مقدار مناسب none است.',
	},
	'91815':{
		'pluginName':'نقشه سایت برنامه وب',
		'description':' The remote web server contains linkable content that can be used to gather information about a targe...',
		'solution':' n/a...',
	},
	'91634':{
		'pluginName':'اطلاعات هدایت پروتکل انتقال متن فوق‌برند (HTTP)',
		'description':' The remote web server issues an HTTP redirect when requesting the root directory of the web server. ...',
		'solution':' Analyze the redirect(s) to verify that this is valid operation for your web server and/or applicatio...',
	},
	'24260':{
		'pluginName':'اطلاعات پروتکل انتقال متن فوق‌برند (HTTP)',
		'description':' This test gives some information about the remote HTTP protocol - the version used, whether HTTP Kee...',
		'solution':' n/a...',
	},
	'40773':{
		'pluginName':'شناسایی پارامترهای CGI بالقوه حساس برنامه وب',
		'description':'بر اساس نام‌های آن‌ها، برخی پارامترهای CGI ممکن است داده‌های حساس را کنترل کنند (مانند ID، امتیازات، دستورات). این پارامترها می‌توانند اطلاعات حساس را فاش کنند یا امکان دسترسی غیرمجاز را فراهم کنند.',
		'solution':'اطمینان حاصل کنید که داده‌های حساس توسط پارامترهای CGI فاش نمی‌شوند. علاوه بر این، از پارامترهای CGI برای انتقال اطلاعات حساس استفاده نکنید.',
	},
	'43111':{
		'pluginName':'متدهای HTTP مجاز (برای هر دایرکتوری)',
		'description':'با فراخوانی متد OPTIONS، امکان تعیین متدهای HTTP مجاز برای هر دایرکتوری وجود دارد.',
		'solution':'در صورت عدم نیاز، متدهای غیرضروری HTTP را غیرفعال کنید.',
	},
	'10107':{
		'pluginName':'نوع و نسخه سرور HTTP',
		'description':'این پلاگین تلاش می‌کند نوع و نسخه وب‌سرور راه دور را تشخیص دهد.',
		'solution':'اطلاعات نسخه سرور را در هدرهای HTTP مخفی کنید.',
	},
	'10386':{
		'pluginName':'بررسی عدم بازگشت کد خطای 404 وب‌سرور',
		'description':'وب‌سرور راه دور به گونه‌ای پیکربندی شده که کد خطای 404 Not Found را برای منابع موجود نبودن بازنمی‌گرداند.',
		'solution':'وب‌سرور را طوری پیکربندی کنید که کدهای خطای مناسب را بازگرداند.',
	},
	'10662':{
		'pluginName':'آینه‌سازی وب',
		'description':'این پلاگین آینه‌ای از وب‌سایت(های) راه دور ایجاد کرده و فهرست CGI هایی که استفاده می‌شوند را استخراج می‌کند.',
		'solution':'دسترسی به فایل‌های حساس و اسکریپت‌ها را محدود کنید.',
	},
	'11032':{
		'pluginName':'شمارش دایرکتوری وب‌سرور',
		'description':'این پلاگین تلاش می‌کند وجود دایرکتوری‌های معمول مختلف را در وب‌سرور راه دور تعیین کند.',
		'solution':'دسترسی به دایرکتوری‌های غیرضروری را محدود کنید.',
	},
	'10281':{
		'pluginName':'شناسایی سرور Telnet',
		'description':'میزبان راه دور سرور Telnet را اجرا می‌کند، یک سرور ترمینال راه دور.',
		'solution':'اگر از این سرویس استفاده نمی‌کنید، آن را غیرفعال کنید.',
	},
	'22964':{
		'pluginName':'شناسایی سرویس',
		'description':'Nessus توانست سرویس راه دور را از طریق بنر یا پیام خطای آن شناسایی کند.',
		'solution':'بنرهای سرویس را طوری پیکربندی کنید که اطلاعات حساس فاش نکنند.',
	},
	'10287':{
		'pluginName':'اطلاعات Traceroute',
		'description':'Traceroute به میزبان راه دور انجام می‌دهد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'25220':{
		'pluginName':'پشتیبانی از تایم‌استمپ TCP/IP',
		'description':'میزبان راه دور تایم‌استمپ‌های TCP را مطابق RFC1323 پیاده‌سازی کرده است. یک عارضه جانبی این ویژگی امکان تخمین زمان uptime سیستم است.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'103865':{
		'pluginName':'اطلاعات دستگاه ONVIF',
		'description':'Nessus توانست با ارسال درخواست GetDeviceInfo، اطلاعاتی درباره دستگاه فعال ONVIF استخراج کند.',
		'solution':'در صورت امکان احراز هویت یا فیلترینگ IP را فعال کنید. اگر از ONVIF استفاده نمی‌کنید، آن را غیرفعال کنید.',
	},
	'103868':{
		'pluginName':'دریافت فهرست کاربران دستگاه ONVIF',
		'description':'Nessus توانست با ارسال درخواست SOAP GetUsers، فهرست کاربران را از دستگاه فعال ONVIF استخراج کند.',
		'solution':'در صورت امکان احراز هویت یا فیلترینگ IP را فعال کنید. اگر از ONVIF استفاده نمی‌کنید، آن را غیرفعال کنید.',
	},
	'104275':{
		'pluginName':'URI جریان ONVIF',
		'description':'Nessus توانست با ارسال GetProfiles و GetStreamUri، URI(های) جریان ویدیوی دستگاه راه دور را بازیابی کند.',
		'solution':'در صورت امکان احراز هویت یا فیلترینگ IP را فعال کنید. اگر از ONVIF استفاده نمی‌کنید، آن را غیرفعال کنید.',
	},
	'103866':{
		'pluginName':'سرویس‌های دستگاه ONVIF',
		'description':'Nessus توانست با ارسال GetCapabilities، سرویس‌های فعال ONVIF روی دستگاه راه دور را نقشه‌برداری کند.',
		'solution':'در صورت امکان فیلترینگ IP را فعال کنید. اگر از ONVIF استفاده نمی‌کنید، آن را غیرفعال کنید.',
	},
	'103869':{
		'pluginName':'شناسایی پروتکل Open Network Video Interface Forum (ONVIF)',
		'description':'دستگاه راه دور به درخواست NetworkVideoTransmitter WS-Discovery پاسخ داد. بنابراین از ONVIF پشتیبانی می‌کند.',
		'solution':'در صورت تمایل دسترسی به این پورت را فیلتر کنید.',
	},
	'10114':{
		'pluginName':'افشای تاریخ راه دور با درخواست ICMP Timestamp',
		'description':'میزبان راه دور به درخواست ICMP timestamp پاسخ می‌دهد. این به مهاجم اجازه می‌دهد تاریخ سیستم را بداند.',
		'solution':'درخواست‌های ICMP timestamp (13) و پاسخ‌های خروجی ICMP timestamp (14) را فیلتر کنید.',
	},
	'11219':{
		'pluginName':'اسکنر SYN Nessus',
		'description':'این پلاگین یک اسکنر پورت SYN نیمه‌باز است. حتی در مقابل فایروال نیز باید نسبتاً سریع باشد.',
		'solution':'هدف خود را با فیلتر IP محافظت کنید.',
	},
	'35716':{
		'pluginName':'شناسایی سازنده کارت Ethernet',
		'description':' Each ethernet MAC address starts with a 24-bit Organizationally Unique Identifier (OUI). These OUIs ...',
		'solution':' n/a...',
	},
	'20094':{
		'pluginName':'شناسایی ماشین مجازی VMware',
		'description':' According to the MAC address of its network adapter, the remote host is a VMware virtual machine....',
		'solution':' Since it is physically accessible through the network, ensure that its configuration matches your or...',
	},
	'33139':{
		'pluginName':'WS-Management Server Detection',
		'description':' The remote web server supports the Web Services for Management (WS-Management) specification, a gene...',
		'solution':' Limit incoming traffic to this port if desired....',
	},
	'117886':{
		'pluginName':'ارزیابی وصله امنیتی سیستم‌عامل در دسترس نیست',
		'description':' OS Security Patch Assessment is not available on the remote host. This does not necessarily indicate...',
		'solution':' n/a...',
	},
	'110723':{
		'pluginName':'Target Credential Status by Authentication Protocol - No Credentials Provided',
		'description':' Nessus was not able to successfully authenticate directly to the remote target on an available authe...',
		'solution':' n/a...',
	},
	'53513':{
		'pluginName':'Link-Local Multicast Name Resolution (LLMNR) Detection',
		'description':' The remote device answered to a Link-local Multicast Name Resolution (LLMNR) request.  This protocol...',
		'solution':' Make sure that use of this software conforms to your organization acceptable use and security poli...',
	},
	'100871':{
		'pluginName':'Microsoft Windows SMB Versions Supported (remote check)',
		'description':' Nessus was able to obtain the version of SMB running on the remote host by sending an authentication...',
		'solution':' n/a...',
	},
	'135860':{
		'pluginName':'WMI در دسترس نیست',
		'description':' WMI (Windows Management Instrumentation) is not available on the remote host over DCOM. WMI queries ...',
		'solution':' n/a...',
	},
	'43815':{
		'pluginName':'شمارش آدرس‌های IP متعدد NetBIOS',
		'description':'با ارسال یک جستجوی ویژه NetBIOS، Nessus توانست استفاده از آدرس‌های IP متعدد را شناسایی کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'10785':{
		'pluginName':'افشای اطلاعات سیستم راه دور Microsoft Windows SMB NativeLanManager',
		'description':'Nessus توانست نام و نسخه سیستم‌عامل راه دور (Windows و/یا Samba) را به دست آورد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'10150':{
		'pluginName':'افشای اطلاعات میزبان راه دور Windows NetBIOS / SMB',
		'description':'میزبان راه دور روی پورت UDP 137 یا پورت TCP 445 گوش می‌دهد و به NetBIOS nbtscan یا SMB پاسخ می‌دهد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'10736':{
		'pluginName':'شمارش سرویس‌های DCE',
		'description':'با ارسال درخواست Lookup به portmapper (TCP 135 یا epmapper PIPE) امکان شمارش سرویس‌ها فراهم شد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'11011':{
		'pluginName':'شناسایی سرویس Microsoft Windows SMB',
		'description':'سرویس راه دور CIFS (Common Internet File System) یا Server Message Block (SMB) را درک می‌کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'106716':{
		'pluginName':'پشتیبانی از دایلکت‌های Microsoft Windows SMB2 و SMB3 (بررسی راه دور)',
		'description':'Nessus توانست مجموعه دایلکت‌های SMB2 و SMB3 در حال اجرا روی میزبان راه دور را با ارسال درخواست به دست آورد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'96982':{
		'pluginName':'فعال بودن پروتکل Server Message Block (SMB) نسخه 1 (بررسی بدون اعتبار)',
		'description':'میزبان ویندوز راه دور از پروتکل Server Message Block نسخه 1 (SMBv1) پشتیبانی می‌کند. مایکروسافت توصیه می‌کند این پروتکل غیرفعال شود.',
		'solution':'SMBv1 را طبق دستورالعمل‌های تامین‌کننده در Microsoft KB2696547 غیرفعال کنید. همچنین ترافیک SMB را در فایروال مسدود کنید.',
	},
	'26917':{
		'pluginName':'رجیستری Microsoft Windows SMB : Nessus نمی‌تواند به رجیستری ویندوز دسترسی پیدا کند',
		'description':'امکان اتصال به PIPE\winreg روی میزبان راه دور وجود نداشت. اگر قصد استفاده از Nessus برای بررسی دارید، باید دسترسی مناسب تنظیم شود.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'50350':{
		'pluginName':'شناسایی سیستم‌عامل ناموفق',
		'description':'با استفاده از ترکیبی از پروب‌های راه دور (TCP/IP، SMB، HTTP، NTP، SNMP و غیره)، اطلاعاتی جمع‌آوری شد اما شناسایی دقیق سیستم‌عامل ممکن نبود.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'58184':{
		'pluginName':'شناسایی رابط PJL پرینتر HP',
		'description':'میزبان راه دور پرینتری است که اجازه به دست آوردن اطلاعات از طریق PJL را می‌دهد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'11933':{
		'pluginName':'پرینترها را اسکن نکنید',
		'description':'میزبان راه دور به نظر پرینتر شبکه، دستگاه چندکاره یا سایر دستگاه‌های شکننده می‌رسد. چنین دستگاه‌هایی ممکن است به دلیل اسکن آسیب ببینند.',
		'solution':'اگر نگران چنین رفتاری نیستید، تنظیم “Scan Network Printers” را تحت بخش Advanced فعال کنید.',
	},
	'14274':{
		'pluginName':'اسکنر SNMP Nessus',
		'description':'این پلاگین اسکن SNMP روی ماشین راه دور اجرا می‌کند تا پورت‌های باز را پیدا کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'19689':{
		'pluginName':'شناسایی وب‌سرور تعبیه‌شده',
		'description':'وب‌سرور راه دور نمی‌تواند CGI های ارائه شده توسط کاربر را میزبانی کند. اسکن CGI روی این سرور غیرفعال خواهد شد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'35712':{
		'pluginName':'شناسایی UPnP وب‌سرور',
		'description':'Nessus توانست با جستجو در این وب‌سرور، اطلاعاتی درباره دستگاه فعال UPnP استخراج کند.',
		'solution':'در صورت تمایل ترافیک ورودی به این پورت را فیلتر کنید.',
	},
	'35711':{
		'pluginName':'شناسایی پروتکل Universal Plug and Play (UPnP)',
		'description':'دستگاه راه دور به درخواست SSDP M-SEARCH پاسخ داد. بنابراین از Universal Plug and Play پشتیبانی می‌کند.',
		'solution':'در صورت تمایل دسترسی به این پورت را فیلتر کنید.',
	},
	'70544':{
		'pluginName':'پشتیبانی از مجموعه رمزهای SSL Cipher Block Chaining',
		'description':'میزبان راه دور از استفاده رمزهای SSL که در حالت Cipher Block Chaining (CBC) کار می‌کنند پشتیبانی می‌کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'57041':{
		'pluginName':'پشتیبانی از مجموعه رمزهای SSL Perfect Forward Secrecy',
		'description':'میزبان راه دور از استفاده رمزهای SSL که رمزنگاری Perfect Forward Secrecy (PFS) ارائه می‌دهند پشتیبانی می‌کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'156899':{
		'pluginName':'مجموعه رمزهای توصیه‌شده SSL/TLS',
		'description':'میزبان راه دور پورت‌های باز SSL/TLS دارد که مجموعه رمزهای غیرتوصیه‌شده را تبلیغ می‌کنند. توصیه می‌شود فقط رمزهای قوی فعال شوند.',
		'solution':'فقط پشتیبانی از مجموعه رمزهای توصیه‌شده را فعال کنید.',
	},
	'21643':{
		'pluginName':'پشتیبانی از مجموعه رمزهای SSL',
		'description':'این پلاگین تشخیص می‌دهد که کدام رمزهای SSL توسط سرویس راه دور برای رمزنگاری ارتباطات پشتیبانی می‌شوند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'47864':{
		'pluginName':'نسخه سیسکو IOS',
		'description':'میزبان راه دور IOS، سیستم‌عاملی برای روترهای سیسکو را اجرا می‌کند. امکان خواندن نسخه IOS وجود دارد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'94761':{
		'pluginName':'اطلاعات گواهینامه مرجع ریشه گواهی SSL',
		'description':'سرویس راه دور از زنجیره گواهینامه SSL استفاده می‌کند که شامل مرجع گواهی ریشه خودامضا است.',
		'solution':'اطمینان حاصل کنید که استفاده از این گواهینامه مرجع گواهی ریشه با سیاست‌های امنیتی سازمان شما مطابقت دارد.',
	},
	'10863':{
		'pluginName':'اطلاعات گواهینامه SSL',
		'description':'این پلاگین به تمام پورت‌های مرتبط با SSL متصل شده و تلاش می‌کند گواهینامه‌های X.509 را استخراج و نمایش دهد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'56984':{
		'pluginName':'نسخه‌های پشتیبانی شده SSL / TLS',
		'description':'این پلاگین تشخیص می‌دهد که کدام نسخه‌های SSL و TLS توسط سرویس راه دور برای رمزنگاری ارتباطات پشتیبانی می‌شوند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'40448':{
		'pluginName':'شناسایی پروتکل‌های پشتیبانی شده SNMP',
		'description':'داده‌های تنظیمات SNMP که قبلاً جمع‌آوری شده را با آزمایش نسخه‌های SNMP غیر از بالاترین نسخه پشتیبانی شده گسترش می‌دهد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'10884':{
		'pluginName':'شناسایی سرور پروتکل زمان شبکه (NTP)',
		'description':'سرور NTP روی پورت 123 گوش می‌دهد. اگر به صورت ایمن پیکربندی نشده باشد، ممکن است اطلاعاتی درباره سیستم فراهم کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'10663':{
		'pluginName':'شناسایی سرور DHCP',
		'description':'این اسکریپت با سرور DHCP راه دور (اگر وجود داشته باشد) تماس گرفته و تلاش می‌کند اطلاعاتی درباره شبکه بازیابی کند.',
		'solution':'فیلترینگ اعمال کنید تا این اطلاعات از شبکه دور نگه داشته شوند و هرگونه گزینه‌ای که استفاده نمی‌شود را حذف کنید.',
	},
	'10551':{
		'pluginName':'شمارش رابط‌های شبکه با درخواست SNMP',
		'description':'با ارسال درخواست‌های SNMP با community string مناسب، امکان به دست آوردن فهرست رابط‌های شبکه نصب شده روی میزبان راه دور وجود دارد.',
		'solution':'اگر از SNMP استفاده نمی‌کنید، سرویس SNMP روی میزبان راه دور را غیرفعال کنید یا بسته‌های UDP ورودی به پورت 161 را فیلتر کنید.',
	},
	'10800':{
		'pluginName':'افشای اطلاعات سیستم با جستجوی SNMP',
		'description':'با ارسال درخواست‌های SNMP با community string مناسب، امکان به دست آوردن اطلاعات سیستم درباره میزبان راه دور وجود دارد.',
		'solution':'اگر از SNMP استفاده نمی‌کنید، سرویس SNMP روی میزبان راه دور را غیرفعال کنید یا بسته‌های UDP ورودی به پورت 161 را فیلتر کنید.',
	},
	'185519':{
		'pluginName':'شناسایی سرور SNMP',
		'description':'سرویس راه دور یک agent SNMP است که داده‌های مدیریتی درباره دستگاه فراهم می‌کند.',
		'solution':'اگر نیازی به این سرویس نیست آن را غیرفعال کنید یا اگر سرویس لازم است، دسترسی را فقط به میزبان‌های داخلی محدود کنید.',
	},
	'35296':{
		'pluginName':'شناسایی نسخه پروتکل SNMP',
		'description':'با ارسال درخواست get-next-request SNMP، امکان تعیین نسخه پروتکل سرویس SNMP راه دور وجود دارد.',
		'solution':'اگر از SNMP استفاده نمی‌کنید، سرویس SNMP روی میزبان راه دور را غیرفعال کنید یا بسته‌های UDP ورودی به پورت 161 را فیلتر کنید.',
	},
	'121010':{
		'pluginName':'شناسایی پروتکل TLS نسخه 1.1',
		'description':'سرویس راه دور اتصالات رمزنگاری شده با TLS 1.1 را می‌پذیرد. TLS 1.1 از الگوریتم‌های رمزنگاری مدرن پشتیبانی نمی‌کند.',
		'solution':'پشتیبانی از TLS 1.2 و/یا 1.3 را فعال کنید و پشتیبانی از TLS 1.1 را غیرفعال کنید.',
	},
	'42822':{
		'pluginName':'شناسایی Strict Transport Security (STS)',
		'description':'وب‌سرور راه دور Strict Transport Security (STS) را پیاده‌سازی کرده است. هدف STS اطمینان از این است که ارتباطات همیشه از طریق HTTPS صورت گیرد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'42980':{
		'pluginName':'انقضای گواهینامه SSL - اعتبار آینده',
		'description':'گواهینامه SSL برای سرویس فعال SSL راه دور هنوز معتبر نیست.',
		'solution':'اطمینان حاصل کنید که ساعت سیستم میزبان سرور Nessus همگام است. اگر همگام است، گواهینامه جدید خریداری کنید.',
	},
	'105161':{
		'pluginName':'شناسایی Cisco Smart Install',
		'description':'ویژگی Cisco Smart Install (SMI) روی میزبان راه دور فعال است. اگر نقش SMI Client فعال باشد، ممکن است امکان دسترسی غیرمجاز وجود داشته باشد.',
		'solution':'اگر نیازی نیست، ویژگی Smart Install را غیرفعال کنید.',
	},
	'10881':{
		'pluginName':'نسخه‌های پروتکل SSH پشتیبانی شده',
		'description':'این پلاگین نسخه‌های پروتکل SSH که توسط دیمون SSH راه دور پشتیبانی می‌شوند را تعیین می‌کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'149334':{
		'pluginName':'پذیرش احراز هویت رمز عبور SSH',
		'description':'سرور SSH روی میزبان راه دور احراز هویت رمز عبور را می‌پذیرد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'153588':{
		'pluginName':'فعال بودن الگوریتم‌های SSH SHA-1 HMAC',
		'description':'سرور SSH راه دور برای فعال کردن الگوریتم‌های SHA-1 HMAC پیکربندی شده است. اگرچه NIST به طور رسمی SHA-1 را منسوخ کرده است.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'70657':{
		'pluginName':'الگوریتم‌ها و زبان‌های پشتیبانی شده SSH',
		'description':'این اسکریپت تشخیص می‌دهد که کدام الگوریتم‌ها و زبان‌ها توسط سرویس راه دور برای رمزنگاری، احراز هویت و فشرده‌سازی پشتیبانی می‌شوند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'10267':{
		'pluginName':'اطلاعات نوع و نسخه سرور SSH',
		'description':'با ارسال درخواست احراز هویت خالی، امکان به دست آوردن اطلاعات درباره سرور SSH راه دور وجود دارد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'40665':{
		'pluginName':'شناسایی صفحه وب محافظت شده',
		'description':'وب‌سرور راه دور برای صفحات زیر احراز هویت HTTP نیاز دارد. چندین طرح احراز هویت پشتیبانی می‌شود.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'51080':{
		'pluginName':'وب‌سرور از احراز هویت بنیادی روی HTTPS استفاده می‌کند',
		'description':'وب‌سرور راه دور شامل صفحات وبی است که توسط احراز هویت بنیادی روی HTTPS محافظت شده‌اند.',
		'solution':'اطمینان حاصل کنید که استفاده از احراز هویت HTTP Basic با سیاست‌های امنیتی سازمان شما مطابقت دارد.',
	},
	'84821':{
		'pluginName':'شمارش پروتکل‌های پشتیبانی شده TLS ALPN',
		'description':'میزبان راه دور از افزونه TLS ALPN پشتیبانی می‌کند. این پلاگین پروتکل‌هایی که افزونه تبلیغ می‌کند را شمارش می‌کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'136318':{
		'pluginName':'شناسایی پروتکل TLS نسخه 1.2',
		'description':'سرویس راه دور اتصالات رمزنگاری شده با TLS 1.2 را می‌پذیرد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'87242':{
		'pluginName':'شمارش پروتکل‌های پشتیبانی شده TLS NPN',
		'description':'میزبان راه دور از افزونه TLS NPN (Transport Layer Security Next Protocol Negotiation) پشتیبانی می‌کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'62564':{
		'pluginName':'پروتکل‌های بعدی TLS پشتیبانی شده',
		'description':'این اسکریپت تشخیص می‌دهد که کدام پروتکل‌ها توسط سرویس راه دور برای کپسوله شدن توسط اتصالات TLS تبلیغ می‌شوند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'31422':{
		'pluginName':'شناسایی NAT معکوس/پروکسی میانی',
		'description':'NAT معکوس تکنولوژی است که به چندین کامپیوتر اجازه می‌دهد سرویس‌های عمومی را روی پورت‌های مختلف از طریق یک IP عمومی واحد ارائه دهند.',
		'solution':'اطمینان حاصل کنید که این تنظیم توسط سیاست امنیتی شما مجاز است.',
	},
	'11819':{
		'pluginName':'شناسایی دیمون TFTP',
		'description':'میزبان راه دور دیمون TFTP (Trivial File Transfer Protocol) را اجرا می‌کند. TFTP اغلب توسط روترها و تجهیزات شبکه برای بارگیری فریم‌ویر استفاده می‌شود.',
		'solution':'اگر از این سرویس استفاده نمی‌کنید، آن را غیرفعال کنید.',
	},
	'85805':{
		'pluginName':'شناسایی HTTP/2 متن باز',
		'description':'میزبان راه دور سرور HTTP را اجرا می‌کند که از HTTP/2 بر روی TCP متن باز (h2c) پشتیبانی می‌کند.',
		'solution':'در صورت تمایل ترافیک ورودی به این پورت را محدود کنید.',
	},
	'155705':{
		'pluginName':'شناسایی وب QNAP QTS/QES/QuTS hero',
		'description':'رابط وب QNAP QTS/QES/QuTS hero روی میزبان راه دور را شناسایی می‌کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'42823':{
		'pluginName':'Strict Transport Security (STS) غیرمطابق',
		'description':'وب‌سرور راه دور Strict Transport Security را پیاده‌سازی کرده است. اما به تمام الزامات مشخص شده در RFC 6797 عمل نمی‌کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'10302':{
		'pluginName':'افشای اطلاعات وب‌سرور robots.txt',
		'description':'میزبان راه دور شامل فایلی به نام robots.txt است که برای جلوگیری از بازدید ربات‌های وب از بخش‌های خاص سایت در نظر گرفته شده است.',
		'solution':'محتویات فایل robots.txt سایت را بررسی کنید، به جای ورودی‌ها در فایل robots.txt از تگ‌های Robots META استفاده کنید.',
	},
	'138330':{
		'pluginName':'شناسایی پروتکل TLS نسخه 1.3',
		'description':'سرویس راه دور اتصالات رمزنگاری شده با TLS 1.3 را می‌پذیرد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'45410':{
		'pluginName':'عدم تطابق commonName گواهینامه SSL',
		'description':'سرویسی که روی میزبان راه دور اجرا می‌شود گواهینامه SSL ارائه می‌دهد که commonName (CN) آن با نام میزبان مطابقت ندارد.',
		'solution':'اگر ماشین نام‌های متعددی دارد، اطمینان حاصل کنید که کاربران از طریق نام میزبان DNS موجود در گواهینامه به سرویس متصل می‌شوند.',
	},
	'66717':{
		'pluginName':'شناسایی mDNS (شبکه محلی)',
		'description':'سرویس راه دور پروتکل Bonjour (که به نام ZeroConf یا mDNS نیز شناخته می‌شود) را درک می‌کند که به کاربر غیرمجاز از راه دور اجازه می‌دهد اطلاعاتی دریافت کند.',
		'solution':'در صورت تمایل ترافیک ورودی به پورت UDP 5353 را فیلتر کنید.',
	},
	'104887':{
		'pluginName':'نسخه Samba',
		'description':'Nessus توانست با ارسال درخواست احراز هویت، نسخه samba را از سیستم‌عامل راه دور به دست آورد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'66334':{
		'pluginName':'گزارش وصله',
		'description':'میزبان راه دور فاقد یک یا چند وصله امنیتی است. این پلاگین جدیدترین نسخه هر بسته نرم‌افزاری نصب شده را لیست می‌کند.',
		'solution':'وصله‌های فهرست شده در زیر را نصب کنید.',
	},
	'39520':{
		'pluginName':'شناسایی وصله امنیتی Backported (SSH)',
		'description':'وصله‌های امنیتی ممکن است به سرور SSH راه دور backport شده باشند بدون اینکه شماره نسخه آن تغییر کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'181418':{
		'pluginName':'شناسایی OpenSSH',
		'description':'سرور SSH مبتنی بر OpenSSH روی میزبان راه دور شناسایی شد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'64394':{
		'pluginName':'Portable SDK for UPnP Devices (libupnp) < 1.6.18 Multiple Stack-based Buffer Overflows RCE',
		'description':'بر اساس بنر آن، نسخه Portable SDK for UPnP Devices (libupnp) اجرا شده روی میزبان راه دور قدیمی‌تر از 1.6.18 است. این نسخه دارای آسیب‌پذیری‌های متعدد سرریز بافر مبتنی بر پشته است که امکان اجرای کد از راه دور را فراهم می‌کند.',
		'solution':'به‌روزرسانی به نسخه libupnp 1.6.18 یا بالاتر. اگر libupnp به عنوان کتابخانه شخص ثالث توسط برنامه دیگری استفاده می‌شود، با فروشنده آن برنامه تماس بگیرید.',
	},
	'34850':{
		'pluginName':'Web Server Uses Basic Authentication Without HTTPS',
		'description':'وب‌سرور راه دور شامل صفحات وب است که توسط احراز هویت \'Basic\' روی پروتکل متن ساده محافظت شده‌اند. این موضوع امکان شنود اطلاعات احراز هویت را فراهم می‌کند.',
		'solution':'اطمینان حاصل کنید که احراز هویت HTTP روی HTTPS منتقل می‌شود.',
	},
	'10674':{
		'pluginName':'افشای نسخه راه دور Microsoft SQL Server با جستجوی UDP',
		'description':'Microsoft SQL server دارای عملکردی است که کاربران راه دور می‌توانند از سرور پایگاه داده درباره نسخه جستجو کنند.',
		'solution':'اگر تنها یک نمونه SQL روی میزبان راه دور نصب شده، فیلتر کردن ترافیک ورودی به پورت 1434/udp را در نظر بگیرید.',
	},
	'141118':{
		'pluginName':'وضعیت اعتبار هدف بر اساس پروتکل احراز هویت - اعتبار معتبر ارائه شده',
		'description':'Nessus توانست تشخیص دهد که اعتبار معتبر برای پروتکل احراز هویت موجود روی هدف ارائه شده است.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'152743':{
		'pluginName':'دستورات کشف نرم‌افزار Unix در دسترس نیست',
		'description':'Nessus با مشکلاتی در اجرای دستورات روی میزبان هدف مواجه شده که برای یافتن نرم‌افزارهای نصب نشده از طریق مدیر بسته استفاده می‌شوند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'117887':{
		'pluginName':'ارزیابی وصله امنیتی سیستم‌عامل در دسترس است',
		'description':'Nessus توانست با ورود به میزبان راه دور و اجرای دستورات، سطح وصله‌های امنیتی سیستم‌عامل را تعیین کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'110095':{
		'pluginName':'مسائل اعتبار هدف بر اساس پروتکل احراز هویت - هیچ مسئله‌ای یافت نشد',
		'description':'اعتبار معتبر برای پروتکل احراز هویت روی هدف راه دور ارائه شد و Nessus هیچ مشکلی را شناسایی نکرد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'45433':{
		'pluginName':'اطلاعات حافظه (از طریق DMI)',
		'description':'با استفاده از رابط SMBIOS (که به نام DMI نیز شناخته می‌شود)، امکان بازیابی اطلاعات درباره حافظه سیستم راه دور وجود داشت.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'45432':{
		'pluginName':'اطلاعات پردازنده (از طریق DMI)',
		'description':'Nessus توانست اطلاعاتی درباره سخت‌افزار سیستم راه دور بازیابی کند، مانند نوع پردازنده، سرعت و سازنده آن.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'35351':{
		'pluginName':'شمارش اطلاعات سیستم (از طریق DMI)',
		'description':'با استفاده از رابط SMBIOS (که به نام DMI نیز شناخته می‌شود)، امکان بازیابی اطلاعات درباره سیستم راه دور وجود داشت.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'34098':{
		'pluginName':'اطلاعات BIOS (SSH)',
		'description':'با استفاده از SMBIOS و UEFI، امکان به دست آوردن اطلاعات BIOS وجود داشت.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'179200':{
		'pluginName':'شمارش پیکربندی مسیریابی شبکه از طریق SSH',
		'description':' Nessus was able to retrieve network routing information the remote host....',
		'solution':' n/a...',
	},
	'201456':{
		'pluginName':'پایان عمر Canonical Ubuntu Linux (18.04.x)',
		'description':'بر اساس نسخه آن، Canonical Ubuntu Linux نسخه 18.04.x است. بنابراین دیگر نگهداری نمی‌شود و پشتیبانی امنیتی ندارد.',
		'solution':'به نسخه‌ای از Canonical Ubuntu Linux که در حال حاضر پشتیبانی می‌شود ارتقا دهید.',
	},
	'200807':{
		'pluginName':'کتابخانه urllib3 Python کمتر از 1.26.19، کمتر از 2.2.2 (CVE-2024-37891)',
		'description':'urllib3 یک کتابخانه کلاینت HTTP کاربرپسند برای Python است. هنگام استفاده از پشتیبانی پروکسی urllib3 با ProxyManager، ممکن است آسیب‌پذیری امنیتی وجود داشته باشد.',
		'solution':'به نسخه urllib3 1.26.19، 2.2.2 یا بالاتر ارتقا دهید.',
	},
	'168980':{
		'pluginName':'شمارش متغیرهای PATH',
		'description':'متغیرهای PATH کاربر فعلی اسکن را شمارش می‌کند.',
		'solution':'اطمینان حاصل کنید که دایرکتوری‌های فهرست شده اینجا با سیاست شرکتی مطابقت دارند.',
	},
	'171410':{
		'pluginName':'شناسایی روش تخصیص IP',
		'description':'روش تخصیص آدرس IP (استاتیک/پویا) را شمارش می‌کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'193143':{
		'pluginName':'اطلاعات منطقه زمانی Linux',
		'description':'Nessus توانست اطلاعات منطقه زمانی را از میزبان Linux راه دور جمع‌آوری کند.',
		'solution':'هیچ اقدامی لازم نیست.',
	},
	'156000':{
		'pluginName':'Apache Log4j نصب شده (Linux / Unix)',
		'description':'یک یا چند نمونه از Apache Log4j، یک API لاگ‌گیری، روی میزبان Linux / Unix راه دور نصب شده است.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'182774':{
		'pluginName':'Curl نصب شده (Linux / Unix)',
		'description':'Curl (که به عنوان curl و cURL نیز شناخته می‌شود) روی میزبان Linux / Unix راه دور نصب شده است.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'182848':{
		'pluginName':'libcurl نصب شده (Linux / Unix)',
		'description':'libcurl روی میزبان Linux / Unix راه دور نصب شده است. اطلاعات اضافی: مسیرهای بیشتری ممکن است در آینده اضافه شوند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'168007':{
		'pluginName':'OpenSSL نصب شده (Linux)',
		'description':'OpenSSL روی میزبان Linux راه دور شناسایی شد. timeout پلاگین را می‌توان روی مقدار سفارشی غیر از پیش‌فرض تنظیم کرد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'151883':{
		'pluginName':'Libgcrypt نصب شده (Linux/UNIX)',
		'description':'Libgcrypt، یک کتابخانه رمزنگاری، روی میزبان راه دور یافت شد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'189731':{
		'pluginName':'Vim نصب شده (Linux)',
		'description':'Vim روی میزبان Linux راه دور نصب شده است.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'192709':{
		'pluginName':'Tukaani XZ Utils نصب شده (Linux / Unix)',
		'description':'Tukaani XZ Utils روی میزبان Linux / Unix راه دور نصب شده است. XZ Utils شامل چندین جزء است شامل ابزارهای فشرده‌سازی و کتابخانه‌ها.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'186361':{
		'pluginName':'VMWare Tools یا Open VM Tools نصب شده (Linux)',
		'description':'VMWare Tools یا Open VM Tools روی میزبان Linux راه دور شناسایی شد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'56468':{
		'pluginName':'زمان آخرین راه‌اندازی سیستم',
		'description':'با استفاده از اعتبارات ارائه شده، Nessus توانست تعیین کند که میزبان آخرین بار چه زمانی راه‌اندازی شده است.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'25203':{
		'pluginName':'شمارش رابط‌های IPv4 از طریق SSH',
		'description':'Nessus توانست با اتصال به میزبان راه دور از طریق SSH، رابط‌های شبکه پیکربندی شده با آدرس‌های IPv4 را شمارش کند.',
		'solution':'هرگونه رابط IPv4 استفاده نشده را غیرفعال کنید.',
	},
	'25202':{
		'pluginName':'شمارش رابط‌های IPv6 از طریق SSH',
		'description':'Nessus توانست با اتصال به میزبان راه دور از طریق SSH، رابط‌های شبکه پیکربندی شده با آدرس‌های IPv6 را شمارش کند.',
		'solution':'اگر واقعاً از IPv6 استفاده نمی‌کنید، آن را غیرفعال کنید. ورنه هرگونه رابط IPv6 استفاده نشده را غیرفعال کنید.',
	},
	'33276':{
		'pluginName':'شمارش آدرس‌های MAC از طریق SSH',
		'description':'Nessus توانست با اتصال به میزبان راه دور از طریق SSH با اعتبارات ارائه شده، آدرس‌های MAC را شمارش کند.',
		'solution':'هرگونه رابط استفاده نشده را غیرفعال کنید.',
	},
	'170170':{
		'pluginName':'شمارش پیکربندی رابط شبکه از طریق SSH',
		'description':'Nessus توانست داده‌های رابط شبکه روی میزبان راه دور را تجزیه و تحلیل کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'123678':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-3931-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'125141':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-3981-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'125724':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری کرنل Linux (USN-4007-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری مرجع شده قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'125998':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4017-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'126374':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : به‌روزرسانی کرنل Linux (USN-4041-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'126948':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4068-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'127889':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4094-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'128475':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4115-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'128680':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : رگرسیون کرنل Linux (USN-4115-2)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'129049':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4135-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'129490':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4144-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'130151':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4162-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'130965':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4185-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'131013':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری و رگرسیون کرنل Linux (USN-4185-3)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'131564':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4210-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'132691':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4227-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'133294':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4255-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'133800':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4287-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'134660':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4302-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'135269':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4318-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'136088':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4345-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'136710':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4363-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'137300':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4390-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'137849':{
		'pluginName':'Ubuntu 18.04 LTS / 20.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-4404-2)',
		'description':' The remote Ubuntu 18.04 LTS / 20.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'138139':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4414-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'138835':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4426-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'140183':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4485-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'140450':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS : Linux kernel آسیب‌پذیری (USN-4489-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS host has a package installed that is affected by...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'140722':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4526-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'141448':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4578-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'141541':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-4591-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS host has a package installed that is affected by...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'142721':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS : Linux kernel آسیب‌پذیری (USN-4627-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS host has a package installed that is affected by...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'143445':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4660-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'144112':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : رگرسیون کرنل Linux (USN-4660-2)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'144749':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4680-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'144869':{
		'pluginName':'Ubuntu 18.04 LTS / 20.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-4689-2)',
		'description':' The remote Ubuntu 18.04 LTS / 20.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'145234':{
		'pluginName':'Ubuntu 18.04 LTS / 20.04 LTS : Linux kernel به‌روزرسانی (USN-4689-4)',
		'description':' The remote Ubuntu 18.04 LTS / 20.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'145007':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS : Linux kernel آسیب‌پذیری (USN-4694-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS host has a package installed that is affected by...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'145518':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : Linux kernel آسیب‌پذیری (USN-4710-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'147983':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4749-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'147992':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4877-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'147972':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4883-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'148108':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4890-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'148493':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4907-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'148691':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-4916-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'149410':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-4946-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'150155':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-4979-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'150952':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5003-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'151920':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5018-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'152640':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5044-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'153177':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5073-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'153569':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS : Linux kernel آسیب‌پذیری (USN-5086-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS host has a package installed that is affected by...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'153797':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5094-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'154273':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5114-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'154972':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5136-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'155747':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5164-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'156484':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5209-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'157352':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5268-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'158249':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5298-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'158728':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5319-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'159143':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5339-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'159372':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری (USN-5357-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by a vulnerabi...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'160065':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5385-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'161060':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5418-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'161809':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS / 22.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5443-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS / 22.04 LTS host has a package installed that is...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'161954':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5466-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'162394':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS / 22.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5485-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS / 22.04 LTS host has a package installed that is...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'162552':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS : Linux kernel آسیب‌پذیری (USN-5493-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS host has a package installed that is affected by...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'163111':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5515-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'164013':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-5560-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'164587':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری کرنل Linux (USN-5591-3)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری مرجع شده قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'165286':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5621-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'166008':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-5669-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'167770':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5727-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'168349':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-5757-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'169692':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5790-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'170011':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-5804-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS host has a package installed that is affected by...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'171263':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-5854-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'172134':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-5920-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'173654':{
		'pluginName':'Ubuntu 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-5984-1)',
		'description':'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'174459':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-6029-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'174907':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS : Linux kernel آسیب‌پذیری (USN-6047-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS host has a package installed that is affected by...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'175884':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-6081-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'176565':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-6130-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'178654':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel regression (USN-6191-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is affected by a vulnerabi...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'178913':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب‌پذیری‌ها (USN-6252-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'180532':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب‌پذیری‌ها (USN-6342-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'181899':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب‌پذیری‌ها (USN-6396-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'183457':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب‌پذیری‌ها (USN-6440-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'186083':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب‌پذیری‌ها (USN-6494-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'189608':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب‌پذیری‌ها (USN-6604-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is affected by multiple vu...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'190855':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-6647-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'192222':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-6701-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'193593':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : Linux kernel آسیب‌پذیری‌ها (USN-6740-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has a package installed that is affected by...',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'197215':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-6777-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'201860':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-6866-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'204834':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-6926-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'206075':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-6972-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'33851':{
		'pluginName':'Network daemons not managed by the package system',
		'description':' Some daemon processes on the remote host are associated with programs that have been installed manua...',
		'solution':' Use packages supplied by the operating system vendor whenever possible. And make sure that manual s...',
	},
	'207588':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : آسیب‌پذیری‌های کرنل Linux (USN-7028-1)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارد.',
		'solution':'بسته کرنل تحت تأثیر را به‌روزرسانی کنید.',
	},
	'157358':{
		'pluginName':'دستگاه‌های ماونت شده Linux',
		'description':'اطلاعات دستگاه‌های ماونت شده روی ماشین هدف را در زمان اسکن با استفاده از دستورات زیر گزارش می‌دهد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'110483':{
		'pluginName':'اطلاعات پروسه‌های در حال اجرا Unix / Linux',
		'description':'گزارش تولید شده جزئیات پروسه‌های در حال اجرا روی ماشین هدف را در زمان اسکن نمایش می‌دهد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'95928':{
		'pluginName':'شمارش فهرست کاربران Linux',
		'description':'با استفاده از اعتبارات ارائه شده، Nessus توانست کاربران و گروه‌های محلی روی میزبان راه دور را شمارش کند.',
		'solution':'هیچ اقدامی لازم نیست.',
	},
	'83303':{
		'pluginName':'Unix / Linux - اطلاعات کاربران محلی : رمزهای عبور هرگز منقضی نمی‌شوند',
		'description':'با استفاده از اعتبارات ارائه شده، Nessus توانست کاربران محلی فعال را فهرست کند که رمز عبورشان هرگز منقضی نمی‌شود.',
		'solution':'به کاربران اجازه دهید یا آنها را ملزم کنید که رمز عبورشان را به طور منظم تغییر دهند.',
	},
	'25221':{
		'pluginName':'شمارش شنونده‌های راه دور (Linux / AIX)',
		'description':'با ورود به میزبان راه دور با اعتبارات ارائه شده، Nessus توانست نام سرویس‌هایی که روی پورت‌های مختلف گوش می‌دهند را به دست آورد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'22869':{
		'pluginName':'شمارش نرم‌افزار (SSH)',
		'description':'Nessus توانست با فراخوانی دستورات مناسب، فهرست نرم‌افزارهای نصب شده روی میزبان راه دور را تهیه کند.',
		'solution':'هرگونه نرم‌افزاری که با سیاست استفاده قابل قبول و امنیتی سازمان شما مطابقت ندارد را حذف کنید.',
	},
	'163326':{
		'pluginName':'Tenable Nessus نصب شده (Linux)',
		'description':'Tenable Nessus روی میزبان Linux راه دور نصب شده است.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'178778':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Avahi آسیب‌پذیری (USN-6129-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'176714':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : Python آسیب‌پذیری (USN-6139-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'176745':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS : nghttp2 آسیب‌پذیری (USN-6142-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'177108':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : Vim آسیب‌پذیری‌ها (USN-6154-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'177352':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Requests آسیب‌پذیری (USN-6155-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های python-requests و/یا python3-requests تحت تأثیر را به‌روزرسانی کنید.',
	},
	'183410':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : GLib آسیب‌پذیری‌ها (USN-6165-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'177431':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : libcap2 آسیب‌پذیری (USN-6166-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'177453':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : libx11 آسیب‌پذیری (USN-6168-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'178445':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Bind آسیب‌پذیری (USN-6183-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'178326':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : CUPS آسیب‌پذیری (USN-6184-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'181839':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : AccountsService آسیب‌پذیری (USN-6190-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'177901':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : OpenLDAP آسیب‌پذیری (USN-6197-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'177900':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : GNU Screen آسیب‌پذیری (USN-6198-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارد.',
		'solution':'بسته screen تحت تأثیر را به‌روزرسانی کنید.',
	},
	'178283':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : LibTIFF آسیب‌پذیری‌ها (USN-6229-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'181247':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : curl آسیب‌پذیری‌ها (USN-6237-3)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'179075':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : OpenSSH آسیب‌پذیری (USN-6242-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'178940':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : Open VM Tools آسیب‌پذیری (USN-6257-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'178948':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS : Open-iSCSI آسیب‌پذیری‌ها (USN-6259-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های iscsiuio و/یا open-iscsi تحت تأثیر را به‌روزرسانی کنید.',
	},
	'179306':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS : Vim آسیب‌پذیری‌ها (USN-6270-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'179597':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS : OpenSSH به‌روزرسانی (USN-6279-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'183789':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : MySQL آسیب‌پذیری (USN-6288-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'179893':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : LibTIFF آسیب‌پذیری‌ها (USN-6290-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'180004':{
		'pluginName':'Ubuntu 18.04 ESM / 20.04 LTS / 22.04 LTS : Vim آسیب‌پذیری‌ها (USN-6302-1)',
		'description':'میزبان Ubuntu 18.04 ESM / 20.04 LTS / 22.04 LTS راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'180321':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS : elfutils آسیب‌پذیری‌ها (USN-6322-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'180472':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : BusyBox آسیب‌پذیری‌ها (USN-6335-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'181129':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Python آسیب‌پذیری (USN-6354-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'181883':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : CUPS آسیب‌پذیری (USN-6361-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'181838':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Open VM Tools آسیب‌پذیری (USN-6365-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های open-vm-tools، open-vm-tools-desktop و/یا open-vm-tools-dev تحت تأثیر را به‌روزرسانی کنید.',
	},
	'181451':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS : gawk آسیب‌پذیری (USN-6373-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر قرار دارد.',
		'solution':'بسته gawk تحت تأثیر را به‌روزرسانی کنید.',
	},
	'181560':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : GNU binutils آسیب‌پذیری‌ها (USN-6381-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'181765':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : CUPS آسیب‌پذیری (USN-6391-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'183232':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Python آسیب‌پذیری (USN-6394-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'181944':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Python آسیب‌پذیری (USN-6400-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'182420':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : LibTomMath آسیب‌پذیری (USN-6402-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های libtommath-dev، libtommath0 و/یا libtommath1 تحت تأثیر را به‌روزرسانی کنید.',
	},
	'182843':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : libx11 آسیب‌پذیری‌ها (USN-6407-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'182531':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : GNU binutils آسیب‌پذیری‌ها (USN-6413-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'182789':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Bind آسیب‌پذیری (USN-6421-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'182769':{
		'pluginName':'Ubuntu 18.04 ESM / 20.04 LTS / 22.04 LTS : Vim آسیب‌پذیری‌ها (USN-6420-1)',
		'description':'میزبان Ubuntu 18.04 ESM / 20.04 LTS / 22.04 LTS راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'182891':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : LibTIFF آسیب‌پذیری (USN-6428-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'182932':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : curl آسیب‌پذیری (USN-6429-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'183384':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : OpenSSL آسیب‌پذیری‌ها (USN-6435-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'183834':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : ncurses آسیب‌پذیری (USN-6451-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'183889':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : Vim آسیب‌پذیری‌ها (USN-6452-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'186613':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Open VM Tools آسیب‌پذیری‌ها (USN-6463-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های open-vm-tools، open-vm-tools-desktop و/یا open-vm-tools-dev تحت تأثیر را به‌روزرسانی کنید.',
	},
	'184161':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Kerberos آسیب‌پذیری (USN-6467-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'185342':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : urllib3 آسیب‌پذیری‌ها (USN-6473-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های python-urllib3 و/یا python3-urllib3 تحت تأثیر را به‌روزرسانی کنید.',
	},
	'185569':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : procps-ng آسیب‌پذیری (USN-6477-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'186016':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : Avahi آسیب‌پذیری‌ها (USN-6487-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'187680':{
		'pluginName':'Ubuntu 18.04 ESM : GnuTLS آسیب‌پذیری (USN-6499-2)',
		'description':'میزبان Ubuntu 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری مرجع شده قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'186225':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS : LibTIFF آسیب‌پذیری‌ها (USN-6512-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'186226':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : Python آسیب‌پذیری‌ها (USN-6513-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'189108':{
		'pluginName':'Ubuntu 18.04 ESM : PostgreSQL آسیب‌پذیری‌ها (USN-6538-2)',
		'description':'میزبان Ubuntu 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'186676':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : GNU C Library آسیب‌پذیری‌ها (USN-6541-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'186711':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : GNU Tar آسیب‌پذیری (USN-6543-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':' Update the affected tar and / or tar-scripts packages....',
	},
	'186991':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : Vim آسیب‌پذیری‌ها (USN-6557-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور دارای بسته‌های نصب شده است که تحت تأثیر قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'187955':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : OpenSSH آسیب‌پذیری‌ها (USN-6560-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'201049':{
		'pluginName':'Ubuntu 18.04 LTS : SQLite آسیب‌پذیری (USN-6566-2)',
		'description':' The remote Ubuntu 18.04 LTS host has packages installed that are affected by a vulnerability as refe...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'188054':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : MySQL آسیب‌پذیری‌ها (USN-6583-1)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'192577':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : PAM آسیب‌پذیری (USN-6588-2)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that are affected by...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'189998':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM : libssh آسیب‌پذیری‌ها (USN-6592-2)',
		'description':'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته‌های نصب شده است که تحت تأثیر آسیب‌پذیری‌های متعددی قرار دارند.',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'189537':{
		'pluginName':'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.10 : Jinja2 آسیب‌پذیری‌ها (USN-6599-1)',
		'description':' The remote Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.10 host has packages installed ...',
		'solution':' Update the affected python-jinja2 and / or python3-jinja2 packages....',
	},
	'190449':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : OpenSSL آسیب‌پذیری‌ها (USN-6632-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS host has packages installed that are affected by multiple vu...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'190598':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : shadow آسیب‌پذیری (USN-6640-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has package...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'190689':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : curl آسیب‌پذیری (USN-6641-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS host has packages installed that are affected by a vulnerabi...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'190713':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 23.10 : LibTIFF آسیب‌پذیری‌ها (USN-6644-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 23.10 host has packages installed ...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'191794':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : libxml2 آسیب‌پذیری (USN-6658-2)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that are affected by...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'191054':{
		'pluginName':'Ubuntu 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : OpenSSL به‌روزرسانی (USN-6663-1)',
		'description':' The remote Ubuntu 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has packages installed that are aff...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'191066':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : less آسیب‌پذیری (USN-6664-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has a package installed...',
		'solution':' Update the affected less package....',
	},
	'191499':{
		'pluginName':'Ubuntu 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : python-cryptography آسیب‌پذیری‌ها (USN-6673-1)',
		'description':' The remote Ubuntu 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has packages installed that are aff...',
		'solution':' Update the affected python-cryptography and / or python3-cryptography packages....',
	},
	'191736':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : ncurses آسیب‌پذیری (USN-6684-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that are affected by...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'192219':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : Vim آسیب‌پذیری (USN-6698-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has package...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'192404':{
		'pluginName':'Ubuntu 18.04 LTS : OpenSSL آسیب‌پذیری‌ها (USN-6709-1)',
		'description':' The remote Ubuntu 18.04 LTS host has packages installed that are affected by multiple vulnerabilitie...',
		'solution':' Update the affected libssl1.0-dev, libssl1.0.0 and / or openssl1.0 packages....',
	},
	'192630':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : curl آسیب‌پذیری (USN-6718-2)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS host has packages installed that are affected by a vulnerabi...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'193082':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : Bind آسیب‌پذیری‌ها (USN-6723-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that are affected by...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'193362':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : klibc آسیب‌پذیری‌ها (USN-6736-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has package...',
		'solution':' Update the affected klibc-utils, libklibc and / or libklibc-dev packages....',
	},
	'193704':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : LXD آسیب‌پذیری (USN-6738-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS host has packages installed that are affected by a vulnerabi...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'193905':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : nghttp2 آسیب‌پذیری‌ها (USN-6754-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has packages installed ...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'194474':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS. : less آسیب‌پذیری (USN-6756-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS. hos...',
		'solution':' Update the affected less package....',
	},
	'194950':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : GNU C Library آسیب‌پذیری‌ها (USN-6762-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that are affected by...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'197569':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : idna آسیب‌پذیری (USN-6780-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS host has package...',
		'solution':' Update the affected pypy-idna, python-idna and / or python3-idna packages....',
	},
	'198044':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : Jinja2 آسیب‌پذیری (USN-6787-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS host...',
		'solution':' Update the affected python-jinja2 and / or python3-jinja2 packages....',
	},
	'198244':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : GNU C Library آسیب‌پذیری‌ها (USN-6804-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS host has package...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'200128':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : GDK-PixBuf آسیب‌پذیری (USN-6806-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS host has package...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'200307':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : LibTIFF آسیب‌پذیری (USN-6827-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS host...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'200879':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : CUPS آسیب‌پذیری (USN-6844-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS host has package...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'201126':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : CUPS regression (USN-6844-2)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS host has package...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'201110':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : Wget آسیب‌پذیری (USN-6852-2)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارد.',
		'solution':' Update the affected wget package....',
	},
	'202187':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : Python آسیب‌پذیری‌ها (USN-6891-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has package...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'204962':{
		'pluginName':'Ubuntu 18.04 LTS : Bind آسیب‌پذیری‌ها (USN-6909-2)',
		'description':' The remote Ubuntu 18.04 LTS host has packages installed that are affected by multiple vulnerabilitie...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'206015':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : curl آسیب‌پذیری (USN-6944-2)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that are affected by...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'205195':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : Kerberos آسیب‌پذیری‌ها (USN-6947-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS host has pac...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'205444':{
		'pluginName':'Ubuntu 14.04 LTS / 18.04 LTS / 20.04 LTS : Libcroco آسیب‌پذیری‌ها (USN-6958-1)',
		'description':' The remote Ubuntu 14.04 LTS / 18.04 LTS / 20.04 LTS host has packages installed that are affected by...',
		'solution':' Update the affected libcroco-tools, libcroco3 and / or libcroco3-dev packages....',
	},
	'206590':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : Twisted آسیب‌پذیری‌ها (USN-6988-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS host has pac...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'206625':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : Vim آسیب‌پذیری‌ها (USN-6993-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS host has pac...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'206788':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : LibTIFF آسیب‌پذیری (USN-6997-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS host has packages instal...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'207059':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 24.04 LTS : Expat آسیب‌پذیری‌ها (USN-7000-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 24.04 LTS host has packages instal...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'207058':{
		'pluginName':'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : Setuptools آسیب‌پذیری (USN-7002-1)',
		'description':' The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS host has pac...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'207462':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS : Python آسیب‌پذیری‌ها (USN-7015-2)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS host has packages installed that are...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'207976':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS : Python آسیب‌پذیری (USN-7015-3)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS host has packages installed that are...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'207439':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : Git آسیب‌پذیری‌ها (USN-7023-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS host has packages installed that are affected by multiple vu...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'207800':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS : ca-certificates به‌روزرسانی (USN-7034-2)',
		'description':'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب‌پذیری قرار دارد.',
		'solution':' Update the affected ca-certificates package....',
	},
	'207799':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : APR آسیب‌پذیری (USN-7038-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS host has packages instal...',
		'solution':' Update the affected libapr1, libapr1-dev and / or libapr1t64 packages....',
	},
	'207823':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS : ConfigObj آسیب‌پذیری (USN-7040-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS host has packages installed that are...',
		'solution':' Update the affected python-configobj and / or python3-configobj packages....',
	},
	'207994':{
		'pluginName':'Ubuntu 18.04 LTS : CUPS آسیب‌پذیری (USN-7041-2)',
		'description':' The remote Ubuntu 18.04 LTS host has packages installed that are affected by a vulnerability as refe...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'207996':{
		'pluginName':'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : Vim آسیب‌پذیری (USN-7048-1)',
		'description':' The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS host has packages instal...',
		'solution':'بسته‌های تحت تأثیر را به‌روزرسانی کنید.',
	},
	'198218':{
		'pluginName':'Ubuntu Pro Subscription Detection',
		'description':' The remote Ubuntu host has an active Ubuntu Pro subscription....',
		'solution':' n/a...',
	},
	'55472':{
		'pluginName':'Device Hostname',
		'description':' This plugin reports a device's hostname collected via SSH or WMI....',
		'solution':' n/a...',
	},
	'97993':{
		'pluginName':'OS Identification and Installed Software Enumeration over SSH v2 (Using New SSH Library)',
		'description':' Nessus was able to login to the remote host using SSH or local commands and extract the list of inst...',
		'solution':' n/a...',
	},
	'10147':{
		'pluginName':'Nessus Server Detection',
		'description':' A Nessus daemon is listening on the remote port....',
		'solution':' Ensure that the remote Nessus installation has been authorized....',
	},
	'64582':{
		'pluginName':'Netstat Connection Information',
		'description':' The remote host has listening ports or established connections that Nessus was able to extract from ...',
		'solution':' n/a...',
	},
	'14272':{
		'pluginName':'Netstat Portscanner (SSH)',
		'description':' Nessus was able to run 'netstat' on the remote host to enumerate the open ports. If 'netstat' is not...',
		'solution':' n/a...',
	},
	'24786':{
		'pluginName':'Nessus Windows Scan Not Performed with Admin Privileges',
		'description':' The Nessus scanner testing the remote host has been given SMB credentials to log into the remote hos...',
		'solution':' Reconfigure your scanner to use credentials with administrative privileges....',
	},
	'39521':{
		'pluginName':'Backported Security Patch Detection (WWW)',
		'description':' Security patches may have been 'backported' to the remote HTTP server without changing its version n...',
		'solution':' n/a...',
	},
	'84574':{
		'pluginName':'Backported Security Patch Detection (PHP)',
		'description':' Security patches may have been 'backported' to the remote PHP install without changing its version n...',
		'solution':' n/a...',
	},
	'47830':{
		'pluginName':'CGI Generic Injectable Parameter',
		'description':' Nessus was able to to inject innocuous strings into CGI parameters and read them back in the HTTP re...',
		'solution':' n/a...',
	},
	'100669':{
		'pluginName':'Web Application Cookies Are Expired',
		'description':' The remote web application sets various cookies throughout a user's unauthenticated and authenticate...',
		'solution':' Each cookie should be carefully reviewed to determine if it contains sensitive data or is relied upo...',
	},
	'85602':{
		'pluginName':'Web Application Cookies Not Marked Secure',
		'description':' The remote web application sets various cookies throughout a user's unauthenticated and authenticate...',
		'solution':' Each cookie should be carefully reviewed to determine if it contains sensitive data or is relied upo...',
	},
	'48204':{
		'pluginName':'Apache HTTP Server Version',
		'description':' The remote host is running the Apache HTTP Server, an open source web server. It was possible to rea...',
		'solution':' n/a...',
	},
	'18261':{
		'pluginName':'Apache Banner Linux Distribution Disclosure',
		'description':' Nessus was able to extract the banner of the Apache web server and determine which Linux distributio...',
		'solution':' If you do not wish to display this information, edit 'httpd.conf' and set the directive 'ServerToken...',
	},
	'193176':{
		'pluginName':'Grafana Labs 9.5 < 9.5.18, 10.0 < 10.0.13, 10.1 < 10.1.9, 10.2 < 10.2.6, 10.3 < 10.3.5 (CVE-2024-1313)',
		'description':' The version of Grafana Labs installed on the remote host is prior to 9.5.18, 10.0.13, 10.1.9, 10.2.6...',
		'solution':' Upgrade to Grafana Labs version 9.5.18, 10.0.13, 10.1.9, 10.2.6, 10.3.5 or later....',
	},
	'192023':{
		'pluginName':'Grafana Labs 10.0.x < 10.0.12 / 10.1.x < 10.1.8 / 10.2.x < 10.2.5 / 10.3.x < 10.3.4 / 8.5.x < 9.5.7 (CVE-2024-1442)',
		'description':' The version of Grafana Labs installed on the remote host is prior to 10.0.12, 10.1.8, 10.2.5, 10.3.4...',
		'solution':' Upgrade to Grafana Labs version 10.0.12 / 10.1.8 / 10.2.5 / 10.3.4 / 9.5.7 or later....',
	},
	'208027':{
		'pluginName':'Grafana Labs Incorrect Permission (cve-2024-8118)',
		'description':' The version of Grafana Labs installed on the remote host is prior to 10.3.10, 10.4.9, 11.0.5, 11.1.6...',
		'solution':' Upgrade to Grafana Labs version 10.3.10 / 10.4.9 / 11.0.5 / 11.1.6 / 11.2.1 or later....',
	},
	'181419':{
		'pluginName':'Grafana Labs Web Detection',
		'description':' The web UI for Grafana Labs was detected on the remote host. Note : The application can be reconfig...',
		'solution':' n/a...',
	},
	'48243':{
		'pluginName':'PHP Version Detection',
		'description':' Nessus was able to determine the version of PHP available on the remote web server....',
		'solution':' n/a...',
	},
	'35786':{
		'pluginName':'Zabbix Web Interface Detection',
		'description':' The remote web server is running the web interface for Zabbix, an open source distributed monitoring...',
		'solution':' Make sure the use of this program is in accordance with your organization acceptable use and secur...',
	},
	'49704':{
		'pluginName':'External URLs',
		'description':' Nessus gathered HREF links to external sites by crawling the remote web server....',
		'solution':' n/a...',
	},
	'42057':{
		'pluginName':'Web Server Allows Password Auto-Completion',
		'description':' The remote web server contains at least one HTML form field that has an input of type 'password' whe...',
		'solution':' Add the attribute 'autocomplete=off' to these fields to prevent browsers from caching credentials....',
	},
	'26194':{
		'pluginName':'Web Server Transmits Cleartext Credentials',
		'description':' The remote web server contains several HTML form fields containing an input of type 'password' which...',
		'solution':' Make sure that every sensitive form transmits content over HTTPS....',
	},
	'84502':{
		'pluginName':'HSTS Missing From HTTPS Server',
		'description':' The remote HTTPS server is not enforcing HTTP Strict Transport Security (HSTS). HSTS is an optional ...',
		'solution':' Configure the remote web server to use HSTS....',
	},
	'69826':{
		'pluginName':'HTTP Cookie 'secure' Property Transport Mismatch',
		'description':' The remote web server sends out cookies to clients with a 'secure' property that does not match the ...',
		'solution':' n/a...',
	},
	'46180':{
		'pluginName':'Additional DNS Hostnames',
		'description':' Hostnames different from the current hostname have been collected by miscellaneous plugins. Nessus h...',
		'solution':' If you want to test them, re-scan using the special vhost syntax, such as : www.example.com[192.0.3...',
	},
	'10940':{
		'pluginName':'Remote Desktop Protocol Service Detection',
		'description':' The Remote Desktop Protocol allows a user to remotely obtain a graphical login (and therefore act as...',
		'solution':' Disable the service if you do not use it, and do not allow this service to run across the Internet....',
	},
	'22073':{
		'pluginName':'Oracle Database Detection',
		'description':' The remote host is running an Oracle database server.  It may be possible to extract the version nu...',
		'solution':' Restrict access to the database to allowed IPs only....',
	},
	'10658':{
		'pluginName':'Oracle Database tnslsnr Service Remote Version Disclosure',
		'description':' The remote host is running the Oracle tnslsnr service, a network interface to Oracle databases.  Thi...',
		'solution':' Filter incoming traffic to this port so that only authorized hosts can connect to it....',
	},
	'65792':{
		'pluginName':'VNC Server Unencrypted Communication Detection',
		'description':' This script checks the remote VNC server protocol version and the available 'security types' to dete...',
		'solution':' n/a...',
	},
	'19288':{
		'pluginName':'VNC Server Security Type Detection',
		'description':' This script checks the remote VNC server protocol version and the available 'security types'....',
		'solution':' n/a...',
	},
	'10342':{
		'pluginName':'VNC Software Detection',
		'description':' The remote host is running VNC (Virtual Network Computing), which uses the RFB (Remote Framebuffer) ...',
		'solution':' Make sure use of this software is done in accordance with your organization security policy and fi...',
	},
	'10437':{
		'pluginName':'NFS Share Export List',
		'description':' This plugin retrieves the list of NFS exported shares....',
		'solution':' Ensure each share is intended to be exported....',
	},
	'53335':{
		'pluginName':'RPC portmapper (TCP)',
		'description':' The RPC portmapper is running on this port.  The portmapper allows someone to get the port number o...',
		'solution':' n/a...',
	},
	'11111':{
		'pluginName':'RPC Services Enumeration',
		'description':' By sending a DUMP request to the portmapper, it was possible to enumerate the ONC RPC services runni...',
		'solution':' n/a...',
	},
	'10223':{
		'pluginName':'RPC portmapper Service Detection',
		'description':' The RPC portmapper is running on this port. The portmapper allows someone to get the port number of...',
		'solution':' n/a...',
	},
	'11422':{
		'pluginName':'Web Server Unconfigured - Default Install Page Present',
		'description':' The remote web server uses its default welcome page. Therefore, it's probable that this server is no...',
		'solution':' Disable this service if you do not use it....',
	},
	'66173':{
		'pluginName':'RDP Screenshot',
		'description':' This script attempts to connect to the remote host via RDP (Remote Desktop Protocol) and attempts to...',
		'solution':' n/a...',
	},
	'64814':{
		'pluginName':'Terminal Services Use SSL/TLS',
		'description':' The remote Terminal Services is configured to use SSL/TLS....',
		'solution':' n/a...',
	},
	'175142':{
		'pluginName':'SLP Find Attributes',
		'description':' The remote server understands Service Location Protocol (SLP), a protocol that allows network applic...',
		'solution':' Limit incoming traffic to this port if desired....',
	},
	'23778':{
		'pluginName':'SLP Server Detection (UDP)',
		'description':' The remote server understands Service Location Protocol (SLP), a protocol that allows network applic...',
		'solution':' Limit incoming traffic to this port if desired....',
	},
	'57396':{
		'pluginName':'VMware vSphere Detect',
		'description':' VMware vSphere, an enterprise server virtualization platform, is running on the remote host....',
		'solution':' n/a...',
	},
	'23777':{
		'pluginName':'SLP Server Detection (TCP)',
		'description':' The remote server understands Service Location Protocol (SLP), a protocol that allows network applic...',
		'solution':' Limit incoming traffic to this port if desired....',
	},
	'20301':{
		'pluginName':'VMware ESX/GSX Server detection',
		'description':' According to its banner, the remote host appears to be running a VMware server authentication daemon...',
		'solution':' n/a...',
	},
	'11874':{
		'pluginName':'Microsoft IIS 404 Response Service Pack Signature',
		'description':' The Patch level (Service Pack) of the remote IIS server appears to be lower than the current IIS ser...',
		'solution':' Ensure that the server is running the latest stable Service Pack....',
	},
	'10092':{
		'pluginName':'FTP Server Detection',
		'description':' It is possible to obtain the banner of the remote FTP server by connecting to a remote port....',
		'solution':' n/a...',
	},
	'17975':{
		'pluginName':'Service Detection (GET request)',
		'description':' It was possible to identify the remote service by its banner or by looking at the error message it s...',
		'solution':' n/a...',
	},
	'10942':{
		'pluginName':'Citrix Server Detection',
		'description':' Citrix servers allow a Windows user to remotely obtain a graphical login (and therefore act as a loc...',
		'solution':' Make sure that the server is configured to utilize strong encryption....',
	},
	'11002':{
		'pluginName':'DNS Server Detection',
		'description':' The remote service is a Domain Name System (DNS) server, which provides a mapping between hostnames ...',
		'solution':' Disable this service if it is not needed or restrict access to internal hosts only if the service is...',
	},
	'86067':{
		'pluginName':'SSL Certificate Signed Using SHA-1 Algorithm',
		'description':' The remote service uses an SSL certificate chain that has been signed with SHA-1, a cryptographicall...',
		'solution':' n/a...',
	},
	'51891':{
		'pluginName':'SSL Session Resume Supported',
		'description':' This script detects whether a host allows resuming SSL sessions by performing a full SSL handshake t...',
		'solution':' n/a...',
	},
	'11738':{
		'pluginName':'RADIUS Server Detection',
		'description':' The remote host is running a RADIUS server....',
		'solution':' n/a...',
	},
	'69482':{
		'pluginName':'Microsoft SQL Server STARTTLS Support',
		'description':' The remote Microsoft SQL Server service supports the use of encryption initiated during pre-login to...',
		'solution':' n/a...',
	},
	'108761':{
		'pluginName':'MSSQL Host Information in NTLM SSP',
		'description':' Nessus can obtain information about the host by examining the NTLM SSP challenge issued during NTLM ...',
		'solution':' n/a...',
	},
	'10144':{
		'pluginName':'Microsoft SQL Server TCP/IP Listener Detection',
		'description':' The remote host is running MSSQL, a database server from Microsoft. It is possible to extract the ve...',
		'solution':' Restrict access to the database to allowed IPs only....',
	},
	'39470':{
		'pluginName':'CGI Generic Tests Timeout',
		'description':' Some generic CGI tests ran out of time during the scan. The results may be incomplete....',
		'solution':' Consider increasing the 'maximum run time (minutes)' preference for the 'Web Applications Settings' ...',
	},
	'148307':{
		'pluginName':'ManageEngine OpManager Smart Update Manager RCE',
		'description':' The OpManager running on the remote host is affected by an unauthenticated remote code execution vul...',
		'solution':' For builds 12.5.204 - 12.5.217, upgrade to OpManager Version 12.5.218 or later. For builds 12.1.000 ...',
	},
	'85582':{
		'pluginName':'Web Application Potentially Vulnerable to Clickjacking',
		'description':' The remote web server does not set an X-Frame-Options response header or a Content-Security-Policy '...',
		'solution':' Return the X-Frame-Options or Content-Security-Policy (with the 'frame-ancestors' directive) HTTP he...',
	},
	'81377':{
		'pluginName':'ManageEngine OpManager Detection',
		'description':' OpManager, a network and data center administration tool, is installed on the remote web server....',
		'solution':' n/a...',
	},
	'39446':{
		'pluginName':'Apache Tomcat Detection',
		'description':' Nessus was able to detect a remote Apache Tomcat web server....',
		'solution':' n/a...',
	},
	'10622':{
		'pluginName':'PPTP Detection',
		'description':' The remote host is running a PPTP (Point-to-Point Tunneling Protocol) server.  It allows users to se...',
		'solution':' Make sure use of this software is in agreement with your organization security policy....',
	},
	40406':{
		'pluginName':'CGI Generic Tests HTTP Errors',
		'description':' Nessus ran into trouble while running its generic CGI tests against the remote web server (for examp...',
		'solution':' Rescan with a longer network timeout or less parallelism for example, by changing the following opti...',
	},
	'106628':{
		'pluginName':'lighttpd HTTP Server Detection',
		'description':' Nessus was able to detect the lighttpd HTTP server by looking at the HTTP banner on the remote host....',
		'solution':' n/a...',
	},
	'49705':{
		'pluginName':'Web Server Harvested Email Addresses',
		'description':' Nessus harvested HREF mailto: links and extracted email addresses by crawling the remote web server....',
		'solution':' n/a...',
	},
	'42410':{
		'pluginName':'Microsoft Windows NTLMSSP Authentication Request Remote Network Name Disclosure',
		'description':' The remote host listens on tcp port 445 and replies to SMB requests. By sending an NTLMSSP authenti...',
		'solution':' n/a...',
	},
	'50845':{
		'pluginName':'OpenSSL Detection',
		'description':' Based on its response to a TLS request with a specially crafted server name extension, it seems that...',
		'solution':' n/a...',
	},
	'62563':{
		'pluginName':'SSL Compression Methods Supported',
		'description':' This script detects which compression methods are supported by the remote service for SSL connection...',
		'solution':' n/a...',
	},
	'122534':{
		'pluginName':'VMWare STARTTLS Support',
		'description':' The remote VMWare server supports the use of encryption initiated during pre-login to switch from a ...',
		'solution':' n/a...',
	},
	'21186':{
		'pluginName':'AJP Connector Detection',
		'description':' The remote host is running an AJP (Apache JServ Protocol) connector, a service by which a standalone...',
		'solution':' n/a...',
	},
	'33942':{
		'pluginName':'Cisco Secure Access Control Server Detection',
		'description':' The remote host appears to be running Cisco Secure Access Control Server, an access policy control p...',
		'solution':' Limit incoming traffic to this port if desired....',
	},
	'10397':{
		'pluginName':'Microsoft Windows SMB LanMan Pipe Server Listing Disclosure',
		'description':' It was possible to obtain the browse list of the remote Windows system by sending a request to the L...',
		'solution':' n/a...',
	},
	'42981':{
		'pluginName':'SSL Certificate Expiry - Future Expiry',
		'description':' The SSL certificate associated with the remote service will expire soon....',
		'solution':' Purchase or generate a new SSL certificate in the near future to replace the existing one....',
	},
	'83298':{
		'pluginName':'SSL Certificate Chain Contains Certificates Expiring Soon',
		'description':' The remote host has an SSL certificate chain with one or more SSL certificates that are going to exp...',
		'solution':' Renew any soon to expire SSL certificates....',
	},
	'11154':{
		'pluginName':'Unknown Service Detection: Banner Retrieval',
		'description':' Nessus was unable to identify a service on the remote host even though it returned a banner of some ...',
		'solution':' n/a...',
	},
	'11153':{
		'pluginName':'Service Detection (HELP Request)',
		'description':' It was possible to identify the remote service by its banner or by looking at the error message it s...',
		'solution':' n/a...',
	},
	'106658':{
		'pluginName':'JQuery Detection',
		'description':' Nessus was able to detect JQuery on the remote host....',
		'solution':' n/a...',
	},
	'56471':{
		'pluginName':'SSL Certificate Chain Not Sorted',
		'description':' At least one of the X.509 certificates sent by the remote host is not in order.  Some certificate au...',
		'solution':' Reorder the certificates in the certificate chain....',
	},
	'56472':{
		'pluginName':'SSL Certificate Chain Contains Unnecessary Certificates',
		'description':' At least one of the X.509 certificates sent by the remote host is not required to form a path from t...',
		'solution':' Remove unnecessary certificates from the certificate chain....',
	},
	'91263':{
		'pluginName':'SSL/TLS Service Requires Client Certificate',
		'description':' The remote service encrypts communications using SSL/TLS and requires a client certificate in order ...',
		'solution':' n/a...',
	},
	'35297':{
		'pluginName':'SSL Service Requests Client Certificate',
		'description':' The remote service encrypts communications using SSL/TLS, requests a client certificate, and may req...',
		'solution':' n/a...',
	},
	'22319':{
		'pluginName':'MSRPC Service Detection',
		'description':' The remote host is running a Windows RPC service. This service replies to the RPC Bind Request with ...',
		'solution':' n/a...',
	},
	'25701':{
		'pluginName':'LDAP Crafted Search Request Server Information Disclosure',
		'description':' By sending a search request with a filter set to 'objectClass=*', it is possible to extract informat...',
		'solution':' n/a...',
	},
	'20870':{
		'pluginName':'LDAP Server Detection',
		'description':' The remote host is running a Lightweight Directory Access Protocol (LDAP) server. LDAP is a protocol...',
		'solution':' n/a...',
	},
	'10043':{
		'pluginName':'Chargen UDP Service Remote DoS',
		'description':' When contacted, chargen responds with some random characters (something like all the characters in t...',
		'solution':' - Under Unix systems, comment out the 'chargen' line in /etc/inetd.conf   and restart the inetd proc...',
	},
	'10052':{
		'pluginName':'Daytime Service Detection',
		'description':' The remote host is running a 'daytime' service.  This service is designed to give the local time of ...',
		'solution':' - On Unix systems, comment out the 'daytime' line in /etc/inetd.conf   and restart the inetd process...',
	},
	'43829':{
		'pluginName':'Kerberos Information Disclosure',
		'description':' Nessus was able to retrieve the realm name and/or server time of the remote Kerberos server....',
		'solution':' n/a...',
	},
	'17651':{
		'pluginName':'Microsoft Windows SMB : Obtains the Password Policy',
		'description':' Using the supplied credentials it was possible to extract the password policy for the remote Windows...',
		'solution':' n/a...',
	},
	'105042':{
		'pluginName':'Zabbix Server 'active checks' Command Injection',
		'description':' The Zabbix server running on the remote host is affected by a remote command injection vulnerability...',
		'solution':' Upgrade to Zabbix version 3.4.0 / 3.2.7 / 3.0.10 / 2.2.19 or later....',
	},
	'22526':{
		'pluginName':'Zabbix Server Detection',
		'description':' The remote host is running a Zabbix server.  Zabbix is an open source network monitoring application...',
		'solution':' Limit incoming traffic to this port if desired....',
	},
	'99523':{
		'pluginName':'Microsoft Windows Server 2003 IIS 6.0 WebDAV PROPFIND Request Handling RCE (EXPLODINGCAN)',
		'description':' The remote host is running Windows Server 2003 and Internet Information Services (IIS) 6.0 with WebD...',
		'solution':' Windows Server 2003 and IIS 6.0 are no longer maintained or supported by Microsoft. Upgrade to a cur...',
	},
	'89058':{
		'pluginName':'SSL DROWN Attack Vulnerability (Decrypting RSA with Obsolete and Weakened eNcryption)',
		'description':' The remote host supports SSLv2 and therefore may be affected by a vulnerability that allows a cross-...',
		'solution':' Disable SSLv2 and export grade cryptography cipher suites. Ensure that private keys are not used any...',
	},
	'129585':{
		'pluginName':'HTTP Host Information via NTLM SSP over HTTP(S)',
		'description':' Nessus can obtain information about the host by examining the NTLM SSP challenge issued during NTLM ...',
		'solution':' n/a...',
	},
	'108804':{
		'pluginName':'Microsoft Exchange Server Detection (Uncredentialed)',
		'description':' One or more Microsoft Exchange servers are listening on the remote host....',
		'solution':' n/a...',
	},
	'12113':{
		'pluginName':'Web Server PROPFIND Method Internal IP Disclosure',
		'description':' The remote installation of IIS leaks a private IP address through the WebDAV interface.  This may ex...',
		'solution':' Consult Microsoft's KB article for steps to resolve the issue....',
	},
	'12234':{
		'pluginName':'Terminal Services Web Detection',
		'description':' The remote host appears to be configured to facilitate the client download of an ActiveX Terminal Se...',
		'solution':' Password protect access to the  notsweb' resource....',
	},
	'10263':{
		'pluginName':'SMTP Server Detection',
		'description':' The remote host is running a mail (SMTP) server on this port.  Since SMTP servers are the targets o...',
		'solution':' Disable this service if you do not use it, or filter incoming traffic to this port....',
	},
	'18528':{
		'pluginName':'SMTP Server Connection Check',
		'description':' Nessus was able to connect to the remote SMTP server and issue the HELO command....',
		'solution':' n/a...',
	},
	'11424':{
		'pluginName':'WebDAV Detection',
		'description':' WebDAV is an industry standard extension to the HTTP specification.
It adds a capability for authori...',
		'solution':' http://support.microsoft.com/default.aspx?kbid=241520...',
	},
	'57333':{
		'pluginName':'NNTP Authentication Methods',
		'description':' The remote NNTP server advertises that it supports authentication....',
		'solution':' Review the list of methods and whether they're available over an encrypted channel....',
	},
	'17204':{
		'pluginName':'News Server (NNTP) Anonymous Read / Write Access',
		'description':' The remote server seems open to remote users.  Some people prefer open public NNTP servers to be abl...',
		'solution':' Enforce authentication or filter connections from outside....',
	},
	'11033':{
		'pluginName':'News Server (NNTP) Information Disclosure',
		'description':' By probing the remote NNTP server, Nessus is able to collect information about it, such as whether i...',
		'solution':' Disable this server if it is not used....',
	},
	'122257':{
		'pluginName':'iLO 2 <= 2.23 Denial of Service Vulnerability',
		'description':' A denial of service (DoS) vulnerability exists in Integrated Lights-Out (iLO) 2 due to incorrect han...',
		'solution':' Upgrade firmware of iLO 2 to 2.25 or later....',
	},
	'20285':{
		'pluginName':'HP Integrated Lights-Out (iLO) Detection',
		'description':' The remote host is an HP Integrated Lights-Out (iLO) server. These servers are embedded systems inte...',
		'solution':' Filter incoming traffic to this host if you do not use it....',
	},
	'90525':{
		'pluginName':'Cisco IOS Multiple OpenSSL Vulnerabilities (CSCut46130)',
		'description':' The remote Cisco IOS device is missing a vendor-supplied security patch and has an IOS service confi...',
		'solution':' Upgrade to the relevant fixed version referenced in Cisco bug ID CSCut46130....',
	},
	'93899':{
		'pluginName':'Cisco IOS Multicast Routing Multiple DoS (cisco-sa-20160928-msdp)',
		'description':' According to its self-reported version number and configuration, the remote Cisco IOS device is affe...',
		'solution':' Upgrade to the relevant fixed version referenced in Cisco security advisory cisco-sa-20160928-msdp....',
	},
	'73341':{
		'pluginName':'Cisco IOS Software Internet Key Exchange Version 2 (IKEv2) Denial of Service (cisco-sa-20140326-ikev2)',
		'description':' According to its self-reported version, the version of Cisco IOS running on the remote host is affec...',
		'solution':' Apply the relevant patch referenced in Cisco Security Advisory cisco-sa-20140326-ikev2....',
	},
	'88988':{
		'pluginName':'Cisco IOS Multiple OpenSSL Vulnerabilities (CSCup22590)',
		'description':' The remote Cisco IOS device is missing a vendor-supplied security patch and has an IOS service confi...',
		'solution':' Upgrade to the relevant fixed version referenced in Cisco bug ID CSCup22590....',
	},
	'77153':{
		'pluginName':'Cisco IOS Software EnergyWise DoS (cisco-sa-20140806-energywise',
		'description':' According to its self-reported version, the version of Cisco IOS running on the remote host is affec...',
		'solution':' Apply the relevant patch referenced in the Cisco Security Advisory....',
	},
	'82574':{
		'pluginName':'Cisco IOS IKEv2 DoS (cisco-sa-20150325-ikev2)',
		'description':' According to its self-reported version, the Cisco IOS software running on the remote device is affec...',
		'solution':' Apply the relevant patch referenced in the Cisco Security Advisory....',
	},
	'86246':{
		'pluginName':'Cisco IOS IPv6 Snooping DoS (cisco-sa-20150923-fhs)',
		'description':' The remote Cisco IOS device missing vendor-supplied security patches, and is configured for IPv6 sno...',
		'solution':' Upgrade to the relevant fixed version referenced in Cisco bug IDs CSCuo04400 and CSCus19794. Altern...',
	},
	'11367':{
		'pluginName':'شناسایی سرویس Discard',
		'description':'میزبان راه دور سرویس discard را اجرا می‌کند. این سرویس معمولاً یک سوکت شنونده راه‌اندازی می‌کند و هر داده‌ای که به آن ارسال شود را دور می‌اندازد.',
		'solution':'در سیستم‌های Unix، خط discard را در /etc/inetd.conf کامنت کنید و پروسه inetd را مجدداً راه‌اندازی کنید.',
	},
	'39466':{
		'pluginName':'CGI عمومی XSS (تست سریع)',
		'description':'وب‌سرور راه دور میزبان اسکریپت‌های CGI است که رشته‌های درخواست با محتویات مخرب را به طور مناسب پاکسازی نمی‌کنند.',
		'solution':'دسترسی به برنامه آسیب‌پذیر را محدود کنید. برای وصله یا ارتقا با فروشنده تماس بگیرید.',
	},
	'55904':{
		'pluginName':'CGI عمومی Script Injection (تست سریع)',
		'description':'وب‌سرور راه دور میزبان یک یا چند اسکریپت CGI است که رشته‌های درخواست را به طور مناسب پاکسازی نمی‌کنند.',
		'solution':'دسترسی به برنامه آسیب‌پذیر را محدود کنید. برای وصله یا ارتقا با فروشنده تماس بگیرید.',
	},
	'49067':{
		'pluginName':'CGI عمومی HTML Injection (تست سریع)',
		'description':'وب‌سرور راه دور میزبان اسکریپت‌های CGI است که رشته‌های درخواست با محتویات مخرب را به طور مناسب پاکسازی نمی‌کنند.',
		'solution':'یا دسترسی به برنامه آسیب‌پذیر را محدود کنید یا برای به‌روزرسانی با فروشنده تماس بگیرید.',
	},
	'121516':{
		'pluginName':'شناسایی JBoss Remoting',
		'description':'میزبان راه دور سرویس JBoss Remoting را اجرا می‌کند که یک فریم‌ورک عمومی برای ارتباط راه دور فراهم می‌کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'12053':{
		'pluginName':'حل نام دامنه کامل میزبان (FQDN)',
		'description':'Nessus توانست نام دامنه کامل (FQDN) میزبان راه دور را حل کند.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'46215':{
		'pluginName':'عدم تطابق نام میزبان و آدرس IP',
		'description':'نام این ماشین یا حل نمی‌شود یا به آدرس IP متفاوتی حل می‌شود. این ممکن است مشکلاتی ایجاد کند.',
		'solution':'DNS معکوس یا فایل host را اصلاح کنید.',
	},
	'165678':{
		'pluginName':'Cisco IOS Software آسیب‌پذیری DoS پروتکل صنعتی عمومی (cisco-sa-iosxe-cip-dos-9rTbKLt9)',
		'description':'آسیب‌پذیری در پردازش بسته‌های ناقص پروتکل صنعتی عمومی (CIP) که به روتر ارسال می‌شوند.',
		'solution':'به نسخه ثابت مربوط که در Cisco bug ID CSCwa96810 ارجاع شده ارتقا دهید.',
	},
	'148223':{
		'pluginName':'Cisco IOS Software آسیب‌پذیری DoS مدیریت منابع ARP (cisco-sa-arp-mtfhBfjE)',
		'description':'آسیب‌پذیری در مدیریت Address Resolution Protocol (ARP) نرم‌افزار Cisco IOS که می‌تواند به مهاجم اجازه حمله DoS دهد.',
		'solution':'به نسخه ثابت مربوط که در Cisco bug ID CSCvv75175 ارجاع شده ارتقا دهید.',
	},
	'142959':{
		'pluginName':'Cisco IOS Software آسیب‌پذیری DoS پروتکل PROFINET (cisco-sa-ios-profinet-dos-65qYG3W5)',
		'description':'بر اساس نسخه و پیکربندی گزارش شده، نرم‌افزار Cisco IOS که روی میزبان راه دور اجرا می‌شود دارای آسیب‌پذیری DoS است.',
		'solution':'به نسخه ثابت مربوط که در Cisco bug ID CSCvr54115 ارجاع شده ارتقا دهید.',
	},
	'141231':{
		'pluginName':'Cisco IOS Software آسیب‌پذیری DoS در MP BGP EVPN (cisco-sa-ios-bgp-evpn-dos-LNfYJxfF)',
		'description':'بر اساس نسخه گزارش شده، IOS تحت تأثیر آسیب‌پذیری انکار سرویس (DoS) در پیاده‌سازی MP BGP EVPN قرار دارد.',
		'solution':'به نسخه ثابت مربوط که در Cisco bug IDs CSCvr81264 و CSCvr83128 ارجاع شده ارتقا دهید.',
	},
	'132048':{
		'pluginName':'Cisco IOS Software آسیب‌پذیری نشت حافظه ایجنت PnP (cisco-sa-20180926-pnp-memleak)',
		'description':'بر اساس نسخه گزارش شده، Cisco IOS تحت تأثیر آسیب‌پذیری نشت حافظه در ایجنت Software Plug and Play قرار دارد.',
		'solution':'به نسخه ثابت مربوط که در Cisco bug ID CSCvi30136 ارجاع شده ارتقا دهید.',
	},
	'132634':{
		'pluginName':'تلاش‌های اتصال SSLv2 منسوخ',
		'description':'این پلاگین هرگونه اتصال SSLv2 که به عنوان بخشی از اسکن تلاش شده را شمارش و گزارش می‌دهد.',
		'solution':'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.',
	},
	'15588':{
		'pluginName':'شناسایی ترافیک HTTP روی پورت SSL وب‌سرور',
		'description':'Nessus کشف کرده که با HTTP متن باز روی پورت SSL ارتباط برقرار می‌کند. Nessus این موضوع را به طور خودکار اصلاح کرده است.',
		'solution':'تست‌های SSL را در تنظیمات Services فعال کنید، یا اگر این گزینه قبلاً فعال است timeout را افزایش دهید.',
	},

	'40448':{
		'pluginName':'شناسایی پروتکل‌های پشتیبانی شده SNMP',
		'description':'این پلاگین پروتکل‌های SNMP پشتیبانی شده توسط میزبان راه دور را شناسایی می‌کند. SNMP (Simple Network Management Protocol) برای مدیریت و نظارت بر تجهیزات شبکه استفاده می‌شود. نسخه‌های مختلف SNMP دارای سطوح امنیتی متفاوتی هستند.',
		'solution':'اطمینان حاصل کنید که تنها نسخه‌های امن SNMP (نسخه 3) فعال باشند و نسخه‌های قدیمی‌تر (v1, v2c) غیرفعال شوند. همچنین از community string های قوی استفاده کنید.',
	},
	'40406':{
		'pluginName':'خطاهای HTTP در تست‌های عمومی CGI',
		'description':'هنگام اجرای تست‌های عمومی CGI روی وب سرور راه دور، Nessus با مشکلاتی مواجه شده است. این ممکن است نشان‌دهنده مشکلات در پیکربندی وب سرور، محدودیت‌های شبکه، یا وجود مکانیزم‌های محافظتی باشد.',
		'solution':'اسکن مجدد با timeout شبکه طولانی‌تر یا کاهش موازی‌سازی. همچنین بررسی لاگ‌های وب سرور برای شناسایی علت دقیق خطاها و رفع مشکلات پیکربندی.',
	},
}
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

vulns_rus = {   '57608': {   'pluginName': 'SMB Service بدون نیاز به امضای پیام',
                 'description': '\u202bدر میزبان\u200cها، سرویس SMB نیازی به امضای پیام\u200cها ندارد. مهاجم راه دور، '
                                'بدون احراز هویت، می\u200cتواند از این مورد برای انجام حملات نوع "مرد میانی" روی سرور '
                                'SMB استفاده کند. همچنین این میزبان\u200cها می\u200cتوانند در حملات NTLM/SMB Relay '
                                'مورد استفاده قرار گیرند.\u202c',
                 'solution': '\u202bفعال\u200cسازی امضای اجباری پیام\u200cهای SMB در تنظیمات میزبان. در ویندوز، این '
                             'مورد در تنظیمات policy با عنوان «Microsoft network server: Digitally sign communications '
                             '(always)» قابل یافت است. در Samba این پارامتر «server signing» نام دارد.\u202c',
                 'see_also': 'https://support.microsoft.com/en-us/help/887429/overview-of-server-message-block-signing\n'
                             'https://docs.microsoft.com/en-us/previous-versions/orphan-topics/ws.11/cc731957(v=ws.11)?redirectedfrom=MSDN\n'
                             'https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc786681(v=ws.10)?redirectedfrom=MSDN\n'
                             'https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html\n'
                             'https://library.netapp.com/ecmdocs/ECMP1196993/html/GUID-084BBC00-EBD4-4899-AD85-9628368D3AF2.html'},
    '58453': {   'pluginName': 'پیکربندی ناامن سرویس Remote Desktop',
                 'description': '\u202bسرویس\u200cهای Remote Desktop بدون احراز هویت سطح شبکه (NLA) پیکربندی '
                                'شده\u200cاند. NLA از پروتکل CredSSP برای انجام احراز هویت قوی سرور با استفاده از '
                                'TLS/SSL یا Kerberos استفاده می\u200cکند، که از حملات نوع "مرد میانی" جلوگیری '
                                'می\u200cکند. همچنین NLA با احراز هویت کاربر پیش از برقراری کامل ارتباط RDP، از سیستم '
                                'از کاربران و نرم\u200cافزارهای مخرب محافظت می\u200cکند.\u202c',
                 'solution': '\u202bفعال\u200cسازی احراز هویت سطح شبکه (NLA) روی سرور RDP. این گزینه معمولاً در بخش '
                             '«Remote» از تنظیمات «System» در ویندوز در دسترس است.\u202c',
                 'see_also': 'https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc732713(v=ws.11)'},
    '20007': {   'pluginName': 'استفاده از نسخه\u200cهای آسیب\u200cپذیر SSL',
                 'severity': '2',
                 'description': '\u202bدر میزبان از SSL 2.0 و/یا SSL 3.0 استفاده می\u200cشود. این نسخه\u200cهای SSL '
                                'دارای آسیب\u200cپذیری هستند. مهاجم می\u200cتواند از این ضعف\u200cها برای انجام حملات '
                                '"مرد میانی" یا رمزگشایی تبادل داده بین سرویس آسیب\u200cپذیر و مشتریان استفاده '
                                'کند.\u202c',
                 'solution': '\u202bتوصیه می\u200cشود SSL 2.0 و 3.0 غیرفعال شوند. به جای آن از TLS 1.2 (با cipher '
                             'suite های تأیید شده) یا بالاتر استفاده گردد.\u202c',
                 'see_also': 'https://www.schneier.com/academic/paperfiles/paper-ssl.pdf\n'
                             'https://www.openssl.org/~bodo/ssl-poodle.pdf'},
    'ssl_weak': {   'pluginName': 'استفاده از پروتکل TLS و/یا SSL ناامن',
                    'severity': '1',
                    'description': '\u202bمیزبان از cipher های ضعیف در SSL استفاده می\u200cکند. استفاده از '
                                   'پروتکل\u200cهای رمزنگاری قدیمی و ناامن امکان انجام حملاتی مانند POODLE، Lucky13، '
                                   'SWEET32 و/یا رمزگشایی ترافیک را به مهاجم می\u200cدهد.\u202c',
                    'solution': '\u202bبه\u200cروزرسانی پروتکل رمزنگاری به TLS 1.2 یا بالاتر. حذف استفاده از cipher '
                                'های ضعیف (مانند 3DES، RC4). استفاده از cipher های امن مانند AES-GCM برای '
                                'ارتباط.\u202c'},
    'ssl_wrong': {   'pluginName': 'استفاده از گواهی\u200cنامه SSL ناامن',
                     'severity': '1',
                     'description': '\u202bبرای برقراری اتصال امن، سرویس از گواهی\u200cنامه SSL ناامن استفاده '
                                    'می\u200cکند: گواهی\u200cنامه با تاریخ انقضای گذشته، پیکربندی نادرست و/یا صادر شده '
                                    'توسط CA نامعتبر.\u202c',
                     'solution': '\u202bاستفاده از گواهی\u200cنامه\u200cهای امن: صادر شده توسط CA معتبر؛ با طول کلید '
                                 'قوی رمزنگاری (RSA حداقل 2048 بیت، AES حداقل 256 بیت)؛ گواهی\u200cنامه معتبر باشد '
                                 '(منقضی نشده باشد)؛ امضاشده با تابع هش امن (مانند SHA-256)؛ فیلد CN با آدرس سرویسی که '
                                 'گواهی\u200cنامه روی آن نصب است مطابقت داشته باشد.\u202c'},
    '18405': {   'pluginName': 'پیکربندی ناامن RDP',
                 'description': '\u202bپروتکل RDP روی سرور راه دور به حملات نوع "مرد میانی" حساس است. کلاینت RDP تلاشی '
                                'برای تأیید هویت سرور هنگام تنظیم رمزنگاری نمی\u200cکند. چنین حمله\u200cای به مهاجم '
                                'امکان دستیابی به هرگونه اطلاعات محرمانه، از جمله اطلاعات احراز هویت را '
                                'می\u200cدهد.\u202c',
                 'solution': '\u202bتوصیه می\u200cشود از SSL به عنوان لایه انتقال برای این سرویس استفاده شود، در صورت '
                             'پشتیبانی. یا گزینه «Allow connections only from computers running Remote Desktop with '
                             'Network Level Authentication» فعال گردد، در صورت وجود.\u202c',
                 'see_also': 'https://techcommunity.microsoft.com/t5/enterprise-mobility-security/configuring-terminal-servers-for-server-authentication-to/ba-p/246602\n'
                             'https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc782610(v=ws.10)?redirectedfrom=MSDN'},
    '57690': {   'pluginName': 'استفاده از رمزنگاری ضعیف در RDP',
                 'description': '\u202bسرویس Remote Desktop به گونه\u200cای پیکربندی نشده که از رمزنگاری قوی استفاده '
                                'کند. استفاده از رمزنگاری ضعیف می\u200cتواند امکان شنود پیام\u200cها و مشاهده '
                                'فعالیت\u200cهایی مانند فشردن کلیدها یا مشاهده صفحه را برای مهاجم فراهم کند.\u202c',
                 'solution': '\u202bتغییر سطح رمزنگاری در RDP به یکی از گزینه\u200cها: 3. High؛ 4. FIPS '
                             'Compliant.\u202c'},
    '97861': {   'pluginName': 'پیکربندی ناامن NTP',
                 'description': '\u202bحالت ۶ در NTP اجازه اجرای حملات DoS تقویتی (NTP Amplification) را می\u200cدهد. '
                                'بررسی\u200cها نشان داده\u200cاند که این میزبان می\u200cتواند برای حملات NTP '
                                'Amplification علیه سایر میزبان\u200cها مورد سوء استفاده قرار گیرد. این موضوع ممکن است '
                                'منجر به قطع سرویس میزبان قربانی شود و NTP سرور به ابزار حمله تبدیل شود.\u202c',
                 'solution': '\u202bمحدود کردن پردازش درخواست\u200cهای NTP mode 6 در سرویس NTP میزبان.\u202c',
                 'see_also': 'https://ntpscan.shadowserver.org'},
    '90317': {   'pluginName': 'استفاده از الگوریتم\u200cهای ضعیف در SSH',
                 'description': '\u202bدر SSH Server از الگوریتم\u200cهای رمزنگاری ضعیف مانند Arcfour استفاده '
                                'می\u200cشود یا اصلاً رمزنگاری قوی در نظر گرفته نشده است.\u202c',
                 'solution': '\u202bتوصیه می\u200cشود از الگوریتم\u200cهای رمزنگاری قوی در SSH استفاده گردد (برای '
                             'مثال، ECDSA با طول کلید 512).\u202c'},
    '108797': {   'pluginName': 'نسخه پشتیبانی\u200cنشده از ویندوز',
                  'description': '\u202bدر میزبان\u200cها از نسخه\u200cای از ویندوز استفاده می\u200cشود که دیگر توسط '
                                 'تولیدکننده پشتیبانی نمی\u200cشود. این بدان معناست که هیچ وصله امنیتی جدیدی برای این '
                                 'نسخه ارائه نخواهد شد و سیستم به تدریج در برابر آسیب\u200cپذیری\u200cهای جدیدتر '
                                 'آسیب\u200cپذیرتر خواهد شد.\u202c',
                  'solution': '\u202bویندوز را به نسخه\u200cای که هنوز پشتیبانی می\u200cشود به\u200cروزرسانی کنید. در '
                              'صورت عدم امکان به\u200cروزرسانی، میزبان را از شبکه تولید جدا نمایید.\u202c'},
    '41028': {   'pluginName': 'Community Name پیش\u200cفرض (public) در SNMP',
                 'description': '\u202bقابلیت اتصال به SNMP با استفاده از نام جامعه (community) پیش\u200cفرض (public) '
                                'فراهم است. مهاجم می\u200cتواند از این مورد برای دسترسی به اطلاعات بیشتر درباره میزبان '
                                'یا حتی تغییر پیکربندی آن (در صورت مجاز بودن) استفاده کند.\u202c',
                 'solution': '\u202bغیرفعال کردن SNMP در میزبان، در صورتی که مورد استفاده نیست. یا فیلتر کردن '
                             'بسته\u200cهای UDP ورودی به این پورت، یا تغییر نام جامعه پیش\u200cفرض.\u202c'},
    '126263': {   'pluginName': 'آسیب\u200cپذیری سرریز بافر در SolarWinds Dameware Mini Remote Control',
                  'description': '\u202bبرنامه SolarWinds Dameware Mini Remote Control نصب\u200cشده روی میزبان راه دور '
                                 'دارای آسیب\u200cپذیری سرریز بافر است، به دلیل عدم اعتبارسنجی صحیح داده\u200cهای '
                                 'ورودی کاربر. مهاجم غیرمجاز از راه دور می\u200cتواند با بهره\u200cبرداری از این ضعف '
                                 'باعث ایجاد وضعیت "عدم سرویس\u200cدهی" شود.\u202c',
                  'solution': '\u202bبه\u200cروزرسانی SolarWinds Dameware Mini Remote Control به نسخه\u200cای پایدار '
                              'که فاقد این آسیب\u200cپذیری باشد.\u202c',
                  'see_also': 'https://support.solarwinds.com/SuccessCenter/s/article/Dameware-Mini-Remote-Control-12-1-0-Hotfix-2-Release-Notes?language=en_US'},
    '76474': {   'pluginName': 'Reflection DDoS در SNMP با درخواست GETBULK',
                 'description': '\u202bسرویس SNMP از راه دور به درخواست GETBULK با مقدار زیاد «max-repetitions» '
                                'پاسخ\u200cهایی با حجم بالا ارسال می\u200cکند. مهاجم می\u200cتواند از این سرویس برای '
                                'انجام حمله DDoS بازتابی به یک میزبان دلخواه استفاده کند.\u202c',
                 'solution': '\u202bغیرفعال\u200cسازی سرویس SNMP روی میزبان، در صورت عدم نیاز. یا محدودسازی و نظارت بر '
                             'دسترسی به این سرویس.\u202c',
                 'see_also': 'https://www.darkreading.com/attacks-breaches/snmp-ddos-attacks-spike/d/d-id/1269149\n'
                             'https://www.akamai.com/us/en/multimedia/documents/state-of-the-internet/snmp-reflector-attacks-threat-advisory.pdf'},
    '11213': {   'pluginName': 'HTTP Methods TRACE / TRACK فعال هستند',
                 'severity': '1',
                 'description': '\u202bوب\u200cسرور راه دور از متدهای TRACE و/یا TRACK پشتیبانی می\u200cکند. این '
                                'متدهای HTTP برای اشکال\u200cزدایی استفاده می\u200cشوند و مهاجم می\u200cتواند از '
                                'آن\u200cها برای دریافت اطلاعات اضافی از سرور استفاده کند.\u202c',
                 'solution': '\u202bتوصیه می\u200cشود این متدها غیرفعال شوند.\u202c',
                 'see_also': 'https://www.cgisecurity.com/whitehat-mirror/WH-WhitePaper_XST_ebook.pdf'},
    '136929': {   'pluginName': 'XSS در نسخه\u200cهای JQuery بین 1.2 تا 3.5.0',
                  'description': '\u202bدر میزبان، نسخه\u200cای از JQuery نصب شده که دارای آسیب\u200cپذیری XSS است. '
                                 'این ضعف\u200cها امکان اجرای حملات XSS را فراهم می\u200cکنند.\u202c',
                  'solution': '\u202bبه\u200cروزرسانی JQuery به آخرین نسخه پایدار.\u202c',
                  'see_also': 'https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/\n'
                              'https://security.paloaltonetworks.com/PAN-SA-2020-0007.'},
    '90510': {   'pluginName': 'MS16-047: آسیب\u200cپذیری در SAM و LSAD',
                 'description': '\u202bسیستم\u200cعامل ویندوز روی میزبان راه دور دارای آسیب\u200cپذیری در SAM و LSAD '
                                'است که امکان افزایش سطح دسترسی را فراهم می\u200cکند، به دلیل تنظیمات نادرست احراز '
                                'هویت در کانال\u200cهای RPC. مهاجم میانی می\u200cتواند سطح احراز هویت را کاهش دهد و '
                                'خود را به جای کاربر احراز هویت\u200cشده جا بزند و به دیتابیس SAM دسترسی پیدا '
                                'کند.\u202c',
                 'solution': '\u202bمایکروسافت مجموعه\u200cای از اصلاحات برای نسخه\u200cهای مختلف ویندوز منتشر کرده '
                             'است، از جمله Vista، 2008، 7، 2008 R2، 2012، 8.1، RT 8.1، 2012 R2 و 10.\u202c',
                 'see_also': 'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2016/ms16-047'},
    '64394': {   'pluginName': 'RCE в Portable SDK for UPnP Devices  <1.6.18',
                 'description': '\u202bنسخه استفاده شده از Portable SDK for UPnP Devices در برابر چندین '
                                'آسیب\u200cپذیری بحرانی حساس است که اجازه اجرای کد دلخواه به صورت از راه دور را در '
                                'سیستم آسیب\u200cپذیر می\u200cدهد.\u202c',
                 'solution': '\u202bکتابخانه libupnp را به آخرین نسخه پایدار به\u200cروزرسانی کنید. اگر libupnp به '
                             'عنوان کتابخانه جانبی توسط برنامه دیگری استفاده می\u200cشود، با ارائه\u200cدهنده آن '
                             'برنامه برای اصلاح تماس بگیرید.\u202c',
                 'see_also': 'https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20130129-upnp\n'
                             'https://cert-portal.siemens.com/productcert/pdf/ssa-963338.pdf'},
    '34460': {   'pluginName': 'Unsupported Web Server Version',
                 'description': '\u202bدر میزبان\u200cها نسخه\u200cهای قدیمی و غیرپشتیبانی شده از وب\u200cسرورها نصب '
                                'شده\u200cاند. نبود پشتیبانی به این معناست که سازنده محصول به\u200cروزرسانی\u200cهای '
                                'امنیتی جدیدی ارائه نخواهد کرد و در نتیجه وب\u200cسرور آسیب\u200cپذیری\u200cهای امنیتی '
                                'خواهد داشت.\u202c',
                 'solution': '\u202bوب\u200cسرورها را به آخرین نسخه\u200cهای پایدار به\u200cروزرسانی کنید.\u202c'},
    '12085': {   'pluginName': 'Default Apache Tomcat Files',
                 'description': '\u202bدر وب\u200cسرور Apache Tomcat فایل\u200cهایی مانند صفحه خطای پیش\u200cفرض، صفحه '
                                'فهرست پیش\u200cفرض، نمونه\u200cهای JSP و/یا نمونه\u200cهای servlet در دسترس هستند. '
                                'این فایل\u200cها باید حذف شوند زیرا ممکن است به مهاجم کمک کنند تا اطلاعاتی درباره '
                                'Tomcat نصب شده یا میزبان کسب کند.\u202c',
                 'solution': '\u202bصفحه فهرست پیش\u200cفرض را حذف کرده و نمونه\u200cهای JSP و servlet را پاک کنید. '
                             'طبق راهنمای Tomcat یا OWASP صفحه خطای پیش\u200cفرض را جایگزین یا تغییر دهید.\u202c',
                 'see_also': 'https://www.owasp.org/index.php/Securing_tomcat\n'
                             'https://cwiki.apache.org/confluence/display/TOMCAT/Miscellaneous#Miscellaneous-Q6'},
    '62694': {   'pluginName': 'Internet Key Exchange (IKE) supports Aggressive Mode with Pre-Shared Key',
                 'description': '\u202bخدمت IKE حالت Aggressive را پشتیبانی می\u200cکند. چنین پیکربندی می\u200cتواند '
                                'به مهاجم اجازه دهد کلید پیش\u200cاشتراک (PSK) گیت\u200cوی VPN را به دست آورد و به '
                                'شبکه\u200cهای خصوصی دسترسی غیرمجاز پیدا کند.\u202c',
                 'solution': '\u202bحالت Aggressive را در صورت عدم استفاده غیرفعال کنید. در صورت امکان از کلید '
                             'پیش\u200cاشتراک برای احراز هویت استفاده نکنید. در صورت اجبار به استفاده، از کلیدهای قوی '
                             'بهره ببرید. در صورت امکان اجازه ندهید VPN از هر IP متصل شود.\u202c',
                 'see_also': 'http://www.nessus.org/u?8d6444d2\n'
                             'https://www.ernw.de/download/pskattack.pdf\n'
                             'https://www.securityfocus.com/bid/7423'},
    '125313': {   'pluginName': 'Microsoft RDP Protocol Vulnerability (BlueKeep)',
                  'description': '\u202bمیزبان از راه دور در برابر آسیب\u200cپذیری اجرای کد از راه دور (RCE) در پروتکل '
                                 'Remote Desktop (RDP) آسیب\u200cپذیر است. مهاجم غیرمجاز می\u200cتواند با ارسال '
                                 'درخواست\u200cهای خاص کد دلخواه را روی میزبان دارای نسخه آسیب\u200cپذیر سیستم عامل '
                                 'ویندوز اجرا کند.\u202c',
                  'solution': '\u202bمایکروسافت پچ\u200cهایی برای ویندوز XP، 2003، 2008، 7 و 2008 R2 ارائه داده است. '
                              'توصیه می\u200cشود احراز هویت سطح شبکه (NLA) فعال شود و وصله\u200cهای امنیتی نصب '
                              'گردد.\u202c',
                  'see_also': 'https://portal.msrc.microsoft.com/en-US/security-guidance/advisory/CVE-2019-0708\n'
                              'https://support.microsoft.com/ru-ru/help/4500705/customer-guidance-for-cve-2019-0708'},
    '97833': {   'pluginName': 'MS17-010: Security Update for Microsoft Windows SMB Server (4013389) (ETERNALBLUE) '
                               '(ETERNALCHAMPION) (ETERNALROMANCE) (ETERNALSYNERGY) (WannaCry) (EternalRocks) (Petya) '
                               '(uncredentialed check)',
                 'description': '\u202bمیزبان ویندوز راه دور تحت تأثیر آسیب\u200cپذیری\u200cهای زیر در پروتکل SMBv1 '
                                'قرار دارد:\n'
                                '\n'
                                '- چندین آسیب\u200cپذیری اجرای کد از راه دور به دلیل مدیریت نادرست درخواست\u200cها در '
                                'Microsoft SMBv1 وجود دارد. مهاجم می\u200cتواند بدون احراز هویت و از راه دور با ارسال '
                                'بسته\u200cهای خاص، کد دلخواه را روی سیستم اجرا کند. (CVE-2017-0143, CVE-2017-0144, '
                                'CVE-2017-0145, CVE-2017-0146, CVE-2017-0148)\n'
                                '\n'
                                '- یک آسیب\u200cپذیری افشای اطلاعات به دلیل مدیریت نادرست درخواست\u200cها در SMBv1 '
                                'وجود دارد که مهاجم از راه دور می\u200cتواند از آن برای افشای اطلاعات حساس استفاده '
                                'کند. (CVE-2017-0147)\n'
                                '\n'
                                'چهار آسیب\u200cپذیری ETERNALBLUE، ETERNALCHAMPION، ETERNALROMANCE و ETERNALSYNERGY، '
                                'توسط گروه Shadow Brokers در تاریخ 2017/04/14 افشا شدند. باج\u200cافزارهایی نظیر '
                                'WannaCry و Petya از این آسیب\u200cپذیری\u200cها بهره\u200cبرداری کرده\u200cاند. '
                                'EternalRocks نیز یک کرم اینترنتی است که از چندین آسیب\u200cپذیری گروه Equation Group '
                                'استفاده می\u200cکند.\u202c',
                 'solution': '\u202bمایکروسافت مجموعه\u200cای از وصله\u200cهای امنیتی برای سیستم\u200cعامل\u200cهای '
                             'مختلف ویندوز منتشر کرده است، از جمله ویندوز XP، 2003 و 8 که پشتیبانی رسمی '
                             'نمی\u200cشوند.\n'
                             '\n'
                             'برای سیستم\u200cعامل\u200cهایی که دیگر پشتیبانی نمی\u200cشوند، مایکروسافت توصیه '
                             'می\u200cکند استفاده از SMBv1 را متوقف کرده و طبق KB2696547 آن را غیرفعال کنید.\n'
                             'همچنین توصیه می\u200cشود پورت TCP 445 در تمام تجهیزات مرزی شبکه مسدود شود. برای SMB روی '
                             'NetBIOS API نیز پورت\u200cهای TCP 137 / 139 و UDP 137 / 138 مسدود شوند.\u202c',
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
                 'mskb': [   '4012212',
                             '4012213',
                             '4012214',
                             '4012215',
                             '4012216',
                             '4012217',
                             '4012606',
                             '4013198',
                             '4013429',
                             '4012598'],
                 'see_also': [   'http://www.nessus.org/u?68fc8eff',
                                 'http://www.nessus.org/u?321523eb',
                                 'http://www.nessus.org/u?065561d0',
                                 'http://www.nessus.org/u?d9f569cf',
                                 'https://blogs.technet.microsoft.com/filecab/2016/09/16/stop-using-smb1/',
                                 'http://www.nessus.org/u?b9d9ebf9',
                                 'http://www.nessus.org/u?8dcab5e4',
                                 'http://www.nessus.org/u?234f8ef8',
                                 'http://www.nessus.org/u?4c7e0cf3',
                                 'https://github.com/stamparm/EternalRocks/',
                                 'http://www.nessus.org/u?59db5b5b'],
                 'plugin_publication_date': '2017/03/20',
                 'plugin_modification_date': '2022/05/25',
                 'synopsis': '\u202bمیزبان ویندوز راه دور تحت تأثیر چندین آسیب\u200cپذیری قرار دارد.\u202c',
                 'vuln_publication_date': '2017/03/14'},
    '10882': {   'pluginName': 'Unsafe SSH Configuration',
                 'description': '\u202bSSH از نسخه\u200cهای پروتکل SSH 1.33 و/یا 1.5 پشتیبانی می\u200cکند. این '
                                'نسخه\u200cها رمزنگاری ایمن ندارند و نباید استفاده شوند.\u202c',
                 'solution': '\u202bتوصیه می\u200cشود پشتیبانی از نسخه 1 پروتکل SSH غیرفعال شود.\u202c'},
    '130458': {   'pluginName': 'RCE in SolarWinds Dameware Mini Remote Control',
                  'description': '\u202bSolarWinds Dameware Mini Remote Control روی میزبان از راه دور به دلیل عدم '
                                 'بررسی صحیح داده\u200cهای ورودی آسیب\u200cپذیر به اجرای کد از راه دور است. مهاجم '
                                 'غیرمجاز می\u200cتواند کد دلخواه اجرا کند.\u202c',
                  'solution': '\u202bنسخه SolarWinds Dameware Mini Remote Control را به آخرین نسخه پایدار که این '
                              'آسیب\u200cپذیری را رفع کرده به\u200cروزرسانی کنید.\u202c',
                  'see_also': 'https://support.solarwinds.com/SuccessCenter/s/article/Dameware-Mini-Remote-Control-12-1-0-Hotfix-3-Release-Notes?language=en_US'},
    '58987': {   'pluginName': 'Unsupported PHP Version',
                 'description': '\u202bوب\u200cسایت از نسخه\u200cای از PHP استفاده می\u200cکند که دیگر پشتیبانی '
                                'نمی\u200cشود. نبود پشتیبانی به معنی عدم دریافت وصله\u200cهای امنیتی جدید است و '
                                'نسخه\u200cهای قدیمی دارای چندین آسیب\u200cپذیری هستند.\u202c',
                 'solution': '\u202bPHP را به آخرین نسخه پایدار به\u200cروزرسانی کنید.\u202c'},
    '142591': {   'pluginName': 'Multiple Vulnerabilities in PHP',
                  'description': '\u202bنسخه استفاده شده از PHP دارای آسیب\u200cپذیری\u200cهایی است که امکان اجرای کد '
                                 'از راه دور و حملات DoS را فراهم می\u200cکند.\u202c',
                  'solution': '\u202bPHP را به آخرین نسخه پایدار به\u200cروزرسانی کنید.\u202c'},
    '12217': {   'pluginName': 'DNS Server Allows Cache Snooping',
                 'description': '\u202bسرور DNS به درخواست\u200cهای دامنه\u200cهای خارجی بدون بیت بازگشتی پاسخ '
                                'می\u200cدهد. این می\u200cتواند به مهاجم از راه دور اجازه دهد تشخیص دهد چه '
                                'دامنه\u200cهایی اخیراً از طریق این سرور رزولوشن شده\u200cاند و به این ترتیب اطلاعاتی '
                                'درباره بازدیدهای اخیر کاربران کسب کند.\u202c',
                 'solution': '\u202bبا ارائه\u200cدهنده نرم\u200cافزار DNS برای دریافت اصلاح تماس بگیرید.\u202c',
                 'see_also': 'http://cs.unc.edu/~fabian/course_papers/cache_snooping.pdf'},
    '134220': {   'pluginName': 'Information Disclosure in nginx <1.17.7',
                  'description': '\u202bنسخه استفاده شده از nginx دارای آسیب\u200cپذیری است که باعث افشای اطلاعات حساس '
                                 'می\u200cشود.\u202c',
                  'solution': '\u202bnginx را به آخرین نسخه پایدار به\u200cروزرسانی کنید.\u202c',
                  'see_also': 'https://nginx.org/en/CHANGES'},
    '84729': {   'pluginName': 'Unsupported Microsoft Windows Server 2003 Version',
                 'description': '\u202bروی میزبان نسخه\u200cای از ویندوز سرور 2003 استفاده می\u200cشود که دیگر '
                                'پشتیبانی نمی\u200cشود. نبود پشتیبانی به معنای عدم دریافت وصله\u200cهای امنیتی و بررسی '
                                'آسیب\u200cپذیری\u200cها توسط مایکروسافت است.\u202c',
                 'solution': '\u202bسیستم\u200cعامل ویندوز را به نسخه پشتیبانی شده به\u200cروزرسانی کنید.\u202c',
                 'see_also': 'https://msrc-blog.microsoft.com/2017/04/14/protecting-customers-and-evaluating-risk/\n'
                             'https://blogs.technet.microsoft.com/filecab/2016/09/16/stop-using-smb1/\n'
                             'https://us-cert.cisa.gov/ncas/current-activity/2017/01/16/SMB-Security-Best-Practices'},
    '80101': {   'pluginName': 'Password Hash Disclosure via IPMI v2.0',
                 'description': '\u202bمیزبان از IPMI v2.0 پشتیبانی می\u200cکند. پروتکل مدیریت هوشمند پلتفرم (IPMI) به '
                                'دلیل استفاده از پروتکل احراز هویت RMCP+ و کلید مبادله تأیید شده (RAKP) دارای '
                                'آسیب\u200cپذیری افشای اطلاعات است. مهاجم از راه دور می\u200cتواند هش\u200cهای رمز '
                                'عبور کاربران معتبر را از پاسخ پیام RAKP2 از BMC استخراج کند.\u202c',
                 'solution': '\u202bبرای این آسیب\u200cپذیری اصلاحی وجود ندارد - این مشکل در مشخصات IPMI v2.0 وجود '
                             'دارد. کاهش اثرات شامل: غیرفعال کردن IPMI در صورت عدم استفاده، استفاده از رمزهای عبور '
                             'قوی، محدود کردن دسترسی به واسط\u200cهای مدیریت IPMI با استفاده از فهرست کنترل دسترسی یا '
                             'شبکه\u200cهای ایزوله.\u202c',
                 'see_also': 'http://fish2.com/ipmi/remote-pw-cracking.html'},
    '100464': {   'pluginName': 'Microsoft Windows SMBv1 Multiple Vulnerabilities',
                  'description': '\u202bمیزبان ویندوز راه دور دارای Microsoft Server Message Block 1.0 (SMBv1) فعال '
                                 'است و تحت تأثیر چندین آسیب\u200cپذیری قرار دارد:\n'
                                 '\n'
                                 '- چندین آسیب\u200cپذیری افشای اطلاعات در SMBv1 به دلیل مدیریت نادرست بسته\u200cهای '
                                 'SMBv1 وجود دارد. یک مهاجم از راه دور و بدون احراز هویت می\u200cتواند با ارسال بسته '
                                 'SMBv1 ویژه، اطلاعات حساس را افشا کند. (CVE-2017-0267, CVE-2017-0268, CVE-2017-0270, '
                                 'CVE-2017-0271, CVE-2017-0274, CVE-2017-0275, CVE-2017-0276)\n'
                                 '\n'
                                 '- چندین آسیب\u200cپذیری عدم دسترسی (Denial of Service) در SMBv1 به دلیل مدیریت '
                                 'نادرست درخواست\u200cها وجود دارد. یک مهاجم از راه دور و بدون احراز هویت '
                                 'می\u200cتواند با ارسال درخواست SMB ویژه باعث توقف پاسخگویی سیستم شود. '
                                 '(CVE-2017-0269, CVE-2017-0273, CVE-2017-0280)\n'
                                 '\n'
                                 '- چندین آسیب\u200cپذیری اجرای کد از راه دور در SMBv1 به دلیل مدیریت نادرست '
                                 'بسته\u200cهای SMBv1 وجود دارد. یک مهاجم از راه دور و بدون احراز هویت می\u200cتواند '
                                 'با ارسال بسته SMBv1 ویژه کد دلخواه اجرا کند. (CVE-2017-0272, CVE-2017-0277, '
                                 'CVE-2017-0278, CVE-2017-0279)\n'
                                 '\n'
                                 'با توجه به پیکربندی سیاست امنیتی میزبان، این افزونه همیشه نمی\u200cتواند به درستی '
                                 'تعیین کند که آیا میزبان ویندوز آسیب\u200cپذیر است یا خیر، به خصوص اگر نسخه\u200cهای '
                                 'ویندوز بالاتر (مانند ویندوز 8.1، 10، 2012 و ...) اجرا شود و دسترسی به نام '
                                 'لوله\u200cها و اشتراک\u200cها از راه دور و ناشناس مجاز باشد. توصیه نمی\u200cشود چنین '
                                 'پیکربندی\u200cای داشته باشید و میزبان باید به صورت محلی با استفاده از '
                                 'افزونه\u200cهای مناسب بررسی شود.\u202c',
                  'solution': '\u202bبروزرسانی امنیتی مناسب برای نسخه ویندوز خود را اعمال کنید:\n'
                              '\n'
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
                              '- Windows Server 2016     : KB4019472\u202c',
                  'severity': '3',
                  'risk_factor': 'High',
                  'cvss_base_score': '8.1',
                  'cvss_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
                  'exploit_available': 'false',
                  'exploitability_ease': 'No known exploits are available',
                  'plugin_type': 'remote',
                  'mskb': [   '4016871',
                              '4018466',
                              '4019213',
                              '4019214',
                              '4019215',
                              '4019216',
                              '4019263',
                              '4019264',
                              '4019472',
                              '4019473',
                              '4019474'],
                  'see_also': [   'http://www.nessus.org/u?c21268d4',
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
                                  'http://www.nessus.org/u?8c0cc566'],
                  'plugin_publication_date': '2017/05/26',
                  'plugin_modification_date': '2019/11/13',
                  'synopsis': '\u202bمیزبان ویندوز راه دور تحت تأثیر چندین آسیب\u200cپذیری قرار دارد.\u202c',
                  'vuln_publication_date': '2017/05/09'},
    '129778': {   'pluginName': 'Information Disclosure Vulnerability in Cisco IOS HTTP Client',
                  'description': '\u202bکلاینت HTTP در نسخه استفاده شده IOS دارای آسیب\u200cپذیری است که به مهاجم از '
                                 'راه دور بدون احراز هویت اجازه می\u200cدهد داده\u200cهایی را بخواند و تغییر دهد که '
                                 'معمولاً باید از طریق کانال رمزنگاری شده ارسال شوند. این آسیب\u200cپذیری مربوط به این '
                                 'است که اطلاعات پورت TCP هنگام تطبیق درخواست\u200cهای جدید با اتصالات HTTP دائمی '
                                 'موجود در نظر گرفته نمی\u200cشود. مهاجم می\u200cتواند داده\u200cها را خوانده و در '
                                 'حمله «مرد میانی» استفاده کند.\u202c',
                  'solution': '\u202bCisco IOS را به آخرین نسخه پایدار به\u200cروزرسانی کنید یا اصلاحات موجود در شناسه '
                              'خطای Cisco CSCvf36258 را نصب کنید.\u202c',
                  'see_also': 'https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20190925-http-client\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvf36258'},
    '44135': {   'pluginName': 'Insufficient Input Filtering on Web Server',
                 'description': '\u202bروی هاست از راه دور وب\u200cسروری اجرا می\u200cشود که رشته\u200cهای درخواست را '
                                'از کد مخرب JavaScript به درستی پاک\u200cسازی نمی\u200cکند. با سوءاستفاده از این مشکل، '
                                'مهاجم می\u200cتواند کوکی\u200cهای دلخواه تزریق کند. بسته به ساختار وب\u200cاپلیکیشن، '
                                'می\u200cتوان از این مکانیزم برای حمله «ثابت\u200cسازی جلسه» استفاده کرد.\u202c',
                 'solution': '',
                 'see_also': 'http://projects.webappsec.org/w/page/13246960/Session%20Fixation\n'
                             'https://owasp.org/www-community/attacks/Session_fixation'},
    'cisco_ikev1_benigncertain': {   'pluginName': 'Information Disclosure via Cisco IOS IKEv1',
                                     'severity': '3',
                                     'description': '\u202bسرویس IKE در دستگاه Cisco IOS از راه دور دارای '
                                                    'آسیب\u200cپذیری افشای اطلاعات در IKEv1 است که به نام '
                                                    'BENIGNCERTAIN شناخته می\u200cشود. این آسیب\u200cپذیری امکان افشای '
                                                    'محتوای حافظه دستگاه را فراهم می\u200cکند.\u202c',
                                     'solution': '\u202bCisco IOS را به نسخه پایدار به\u200cروزرسانی کنید.\u202c',
                                     'see_also': 'https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20160916-ikev1\n'
                                                 'https://www.riskbasedsecurity.com/2016/08/the-shadow-brokers-lifting-the-shadows-of-the-nsas-equation-group/\n'
                                                 'https://blogs.cisco.com/security/shadow-brokers'},
    '42263': {   'pluginName': 'Use of Insecure Telnet Protocol',
                 'description': '\u202bدر سرور از راه دور پروتکل Telnet استفاده می\u200cشود که ترافیک را به صورت باز '
                                'منتقل می\u200cکند. استفاده از Telnet روی کانال بدون رمزنگاری توصیه نمی\u200cشود زیرا '
                                'نام\u200cکاربری، رمز عبور و فرمان\u200cها به صورت باز ارسال می\u200cشوند. این موضوع '
                                'به مهاجم اجازه حمله «مرد میانی» و شنود جلسه Telnet برای به دست آوردن اطلاعات حساب یا '
                                'سایر اطلاعات محرمانه و/یا تغییر داده\u200cهای تبادل شده بین کلاینت و سرور را '
                                'می\u200cدهد.\u202c',
                 'solution': '\u202bخدمت Telnet را غیرفعال کرده و به جای آن از SSH استفاده کنید. SSH نسبت به Telnet '
                             'ارجح است زیرا اطلاعات حساب را از شنود محافظت کرده و می\u200cتواند جریان\u200cهای داده '
                             'اضافی مانند جلسه X11 را تونل کند.\u202c'},
    '88099': {   'pluginName': 'Information Disclosure via HTTP Header',
                 'description': '\u202bهدرهای HTTP که توسط وب\u200cسرور ارسال می\u200cشوند اطلاعاتی درباره '
                                'وب\u200cسرور (نسخه، زبان\u200cهای برنامه\u200cنویسی استفاده شده و غیره) فاش '
                                'می\u200cکنند. این می\u200cتواند به مهاجم در انجام حملات کمک کند.\u202c',
                 'solution': '\u202bهدرهای HTTP سرور را تغییر دهید تا اطلاعات جزئی درباره وب\u200cسرور فاش '
                             'نشود.\u202c'},
    '10595': {   'pluginName': 'Insecure DNS Configuration (AXFR Allowed)',
                 'description': '\u202bسرور نام از راه دور اجازه انتقال زون DNS را می\u200cدهد. انتقال زون به مهاجم از '
                                'راه دور امکان می\u200cدهد فهرست اهداف بالقوه را فوراً به دست آورد.\u202c',
                 'solution': '\u202bتوصیه می\u200cشود پورت 53 TCP را در فایروال برای درخواست\u200cهای بیرونی مسدود '
                             'کنید (باید ویژگی\u200cهای زیرساخت برای تکثیر بین سایت\u200cهای سازمان را در نظر گرفت)؛ '
                             'انتقال زون DNS را فقط به سرورهایی که به اطلاعات نیاز دارند محدود کنید. توصیه\u200cهای '
                             'تنظیم DNS در سند SANS موجود است.\u202c',
                 'see_also': 'https://www.sans.org/reading-room/whitepapers/dns/securing-dns-zone-transfer-868'},
    '35450': {   'pluginName': 'DNS Server Can Be Used in Distributed Denial of Service (DDoS) Attack',
                 'description': '\u202bسرور DNS به هر درخواستی پاسخ می\u200cدهد. می\u200cتوان سرورهای نام (NS) منطقه '
                                'ریشه (".") را درخواست داد و پاسخی بزرگ\u200cتر از درخواست اصلی دریافت کرد. با جعل '
                                'آدرس IP منبع، مهاجم از راه دور می\u200cتواند از این «تقویت» برای راه\u200cاندازی حمله '
                                'نوع «انکار سرویس» به هاست ثالثی که از DNS سرور استفاده می\u200cکند بهره ببرد.\u202c',
                 'solution': '\u202bدسترسی به سرور DNS خود را از شبکه عمومی محدود کنید یا آن را طوری پیکربندی کنید که '
                             'چنین درخواست\u200cهایی را رد کند.\u202c',
                 'see_also': 'https://isc.sans.edu/diary/DNS+queries+for+/5713'},
    '42256': {   'pluginName': 'NFS Shares Accessible to Everyone for Reading',
                 'description': '\u202bروی هاست، منبع مشترک NFS بدون احراز هویت در دسترس است. این منبع می\u200cتواند '
                                'توسط هر هاست از راه دور مونت شود. مهاجم می\u200cتواند از این برای خواندن (و احتمالاً '
                                'نوشتن) فایل\u200cهای هاست استفاده کند.\u202c',
                 'solution': '\u202bNFS را روی هاست طوری تنظیم کنید که فقط هاست\u200cهای مجاز بتوانند منابع مشترک را '
                             'مونت کنند.\u202c',
                 'see_also': 'http://www.tldp.org/HOWTO/NFS-HOWTO/security.html'},
    '33850': {   'pluginName': 'Unsupported Unix OS Version',
                 'description': '\u202bنسخه پشتیبانی نشده سیستم\u200cعامل Unix روی هاست\u200cها نصب شده است. عدم '
                                'پشتیبانی یعنی ارائه\u200cدهنده به\u200cروزرسانی\u200cهای امنیتی جدید برای محصول ارائه '
                                'نمی\u200cدهد. در نتیجه سیستم آسیب\u200cپذیری\u200cهای امنیتی خواهد داشت.\u202c',
                 'solution': '\u202bسیستم\u200cعامل Unix را به نسخه\u200cای پشتیبانی شده به\u200cروزرسانی کنید.\u202c'},
    '26920': {   'pluginName': 'SMB NULL Session Authentication',
                 'description': '\u202bمیزبان راه دور پروتکل SMB را اجرا می\u200cکند و امکان ورود به برخی pipeهای '
                                'سیستم (مانند browser یا spoolss) بدون ارائه نام کاربری یا گذرواژه (NULL session) وجود '
                                'دارد.\n'
                                '\n'
                                'بسته به پیکربندی سیستم، ممکن است مهاجم راه دور و بدون احراز هویت بتواند از این '
                                'آسیب\u200cپذیری برای دسترسی به اطلاعاتی درباره میزبان استفاده کند.\u202c',
                 'solution': '\u202bبرای دریافت راه\u200cحل مناسب با پیکربندی فعلی، با فروشنده محصول تماس '
                             'بگیرید.\u202c',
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
                 'synopsis': '\u202bامکان ورود بدون احراز هویت به میزبان راه دور از طریق نشست NULL وجود دارد.\u202c',
                 'vuln_publication_date': '1999/07/14',
                 'plugin_output': '\u202bامکان اتصال به pipeهای زیر با استفاده از نشست NULL وجود دارد:\n'
                                  '  - browser\u202c',
                 'cve': ['CVE-1999-0519', 'CVE-1999-0520', 'CVE-2002-1117'],
                 'bid': ['494'],
                 'cpe': ['cpe:/o:microsoft:windows', 'cpe:/a:samba:samba'],
                 'see_also': [   'http://www.nessus.org/u?e32d594f',
                                 'http://www.nessus.org/u?9182e66b',
                                 'http://www.nessus.org/u?a33fe205']},
    '12218': {   'pluginName': 'mDNS Detection (Remote Network)',
                 'description': '\u202bسرویس راه دور پروتکل Bonjour (که به نام\u200cهای ZeroConf یا mDNS نیز شناخته '
                                'می\u200cشود) را پشتیبانی می\u200cکند. این پروتکل اجازه می\u200cدهد هر کسی بتواند '
                                'اطلاعاتی مانند نوع و نسخه دقیق سیستم\u200cعامل، نام میزبان و فهرست سرویس\u200cهای در '
                                'حال اجرا روی میزبان را کشف کند.\n'
                                '\n'
                                'این افزونه تلاش می\u200cکند mDNS را که توسط میزبان\u200cهایی استفاده می\u200cشود که '
                                'در همان بخش شبکه\u200cای نیستند که Nessus در آن قرار دارد، کشف کند.\u202c',
                 'solution': '\u202bدر صورت تمایل، ترافیک ورودی به پورت UDP 5353 را فیلتر کنید.\u202c',
                 'severity': '2',
                 'risk_factor': 'Medium',
                 'cvss_base_score': '5.0',
                 'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:N',
                 'plugin_type': 'remote',
                 'plugin_publication_date': '2004/04/28',
                 'plugin_modification_date': '2021/06/28',
                 'synopsis': '\u202bامکان دریافت اطلاعات درباره میزبان راه دور وجود دارد.\u202c',
                 'plugin_output': '\u202bNessus توانست اطلاعات زیر را استخراج کند:\n'
                                  '\n'
                                  '  - نام میزبان mDNS       : shobdg.local.\n'
                                  '\n'
                                  '  - سرویس\u200cهای تبلیغ شده :\n'
                                  '    o نام سرویس          : shobdg [00:50:56:bd:42:83]._workstation._tcp.local.\n'
                                  '      شماره پورت         : 9\n'
                                  '    o نام سرویس          : shobdg._ssh._tcp.local.\n'
                                  '      شماره پورت         : 22\n'
                                  '\n'
                                  '  - نوع پردازنده         : X86_64\n'
                                  '  - سیستم عامل          : LINUX\u202c'},
    '10297': {   'pluginName': 'Web Applications Vulnerable to Directory Traversal Attacks',
                 'description': '\u202bوب\u200cسرور دارای آسیب\u200cپذیری نوع «Directory Traversal» است که اجازه '
                                'می\u200cدهد فایل\u200cهای دلخواه روی هاست فراتر از دایرکتوری مستندات وب\u200cسرور با '
                                'استفاده از URL خاص خوانده شوند. مهاجم بدون احراز هویت می\u200cتواند از این '
                                'آسیب\u200cپذیری برای دسترسی به اطلاعات محرمانه استفاده کند.\u202c',
                 'solution': '\u202bاز تامین\u200cکننده برای به\u200cروزرسانی درخواست کنید، از محصول دیگری استفاده '
                             'کنید یا سرویس را کاملاً غیرفعال کنید. اگر برنامه وب خود را استفاده می\u200cکنید، کد را '
                             'برای یافتن این آسیب\u200cپذیری\u200cها تحلیل و مطابق توصیه\u200cهای OWASP اصلاح '
                             'کنید.\u202c',
                 'see_also': 'https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html'},
    '11580': {   'pluginName': 'Firewall Bypass via UDP Packets through 53/UDP Port',
                 'description': '\u202bمی\u200cتوان قوانین فایروال را دور زد با ارسال بسته\u200cهای UDP با پورت مبدأ '
                                'برابر با 53. مهاجم می\u200cتواند از این ضعف برای ارسال بسته\u200cهای UDP به '
                                'هاست\u200cهای راه دور استفاده کند، حتی اگر فایروال وجود داشته باشد.\u202c',
                 'solution': '\u202bبا تامین\u200cکننده تماس بگیرید برای به\u200cروزرسانی یا تنظیمات قوانین فایروال را '
                             'بررسی کنید.\u202c',
                 'see_also': 'https://seclists.org/fulldisclosure/2003/Apr/355\n'
                             'https://www.broadcom.com/support/security-center'},
    '77026': {   'pluginName': 'Disclosure of Internal Microsoft Exchange IP Address',
                 'description': '\u202bسرور Microsoft Exchange (CAS) در برابر آسیب\u200cپذیری افشای اطلاعات '
                                'آسیب\u200cپذیر است. مهاجم راه دور که احراز هویت نشده می\u200cتواند از این '
                                'آسیب\u200cپذیری برای دریافت آدرس IP داخلی سرور استفاده کند. مهاجم می\u200cتواند یک '
                                'درخواست GET با هدر میزبان خالی به وب\u200cسرور ارسال کند که در پاسخ آدرس\u200cهای IP '
                                'داخلی سیستم پایه را ارائه می\u200cدهد.\u202c',
                 'solution': '\u202bآخرین اصلاحات از تامین\u200cکننده را اعمال کنید.\u202c',
                 'see_also': 'http://foofus.net/?p=758\n'
                             'https://docs.microsoft.com/ru-ru/archive/blogs/asiatech/why-private-ip-address-is-still-revealed-on-iis-server-even-after-applying-fix-834141'},
    '35372': {   'pluginName': 'Dynamic DNS Record Updates',
                 'description': '\u202bبر روی سرور امکان افزودن رکورد به منطقه با استفاده از پروتکل به\u200cروزرسانی '
                                'دینامیک DNS طبق RFC 2136 وجود دارد. این پروتکل می\u200cتواند توسط کلاینت\u200cهای '
                                'DHCP برای ثبت نام میزبان\u200cها در DNS استفاده شود، اما می\u200cتواند توسط مهاجمان '
                                'برای تغییر مسیر ترافیک شبکه سوءاستفاده شود. اگر آدرس اسکنر در محدوده آدرس\u200cهایی '
                                'بود که اجازه به\u200cروزرسانی دارند، این هشدار را نادیده بگیرید.\u202c',
                 'solution': '\u202bمحدود کردن آدرس\u200cهایی که اجازه به\u200cروزرسانی دینامیک دارند (مثلاً با گزینه '
                             'allow-update در BIND) یا استفاده از TSIG یا SIG(0).\u202c'},
    '79638': {   'pluginName': 'MS14-066: RCE in Schannel Could',
                 'description': '\u202bهاست ویندوز از راه دور به دلیل پردازش نادرست بسته\u200cهای امنیتی Secure '
                                'Channel (Schannel) آسیب\u200cپذیری اجرای کد از راه دور دارد.\u202c',
                 'solution': '\u202bمایکروسافت اصلاحاتی برای ویندوز 2003، ویستا، 2008، 7، 2008 R2، 8، 2012، 8.1 و 2012 '
                             'R2 منتشر کرده است.\u202c',
                 'see_also': 'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2014/ms14-066'},
    '101025': {   'pluginName': 'Unrestricted Access to Elasticsearch',
                  'description': '\u202bElasticsearch که روی یک وب\u200cسرور راه دور اجرا می\u200cشود به دلیل عدم '
                                 'امکان محدود کردن منابع از طریق احراز هویت، آسیب\u200cپذیر به افشای اطلاعات است. '
                                 'مهاجم راه دور بدون احراز هویت می\u200cتواند از این ضعف برای استخراج اطلاعات حساس از '
                                 'پایگاه داده استفاده کند.\u202c',
                  'solution': '\u202bاحراز هویت محلی را فعال کنید یا آن را با سیستم مدیریت کاربران خارجی مانند LDAP و '
                              'Active Directory یکپارچه نمایید.\u202c',
                  'see_also': 'https://threatpost.com/insecure-backend-databases-blamed-for-leaking-43tb-of-app-data/126021\n'
                              'https://www.elastic.co/guide/en/x-pack/current/setting-up-authentication.html'},
    '88490': {   'pluginName': 'Information Disclosure via Web Application Error',
                 'severity': '1',
                 'description': '\u202bوب\u200cاپلیکیشنی که روی وب\u200cسرور راه دور قرار دارد هنگام بازگشت پیام خطا، '
                                'اطلاعاتی از وب\u200cاپلیکیشن را افشا می\u200cکند. پیام\u200cهای خطا یا هشدار '
                                'می\u200cتوانند اطلاعات حساس در مورد عملکرد داخلی اپلیکیشن را به مهاجم فاش کنند. پیام '
                                'همچنین ممکن است محل فایل ایجادکننده خطا را نشان دهد.\u202c',
                 'solution': '\u202bاپلیکیشن را به\u200cگونه\u200cای تنظیم کنید که خطاها را در فایل ثبت کند به جای '
                             'نمایش به کاربر. در برخی موارد کافی است حالت اشکال\u200cزدایی روی وب\u200cسرور غیرفعال '
                             'شود.\u202c'},
    '130276': {   'pluginName': 'Multiple Vulnerabilities in PHP',
                  'description': '\u202bنسخه استفاده شده PHP دارای آسیب\u200cپذیری\u200cهایی است که امکان اجرای کد از '
                                 'راه دور و حملات DoS را فراهم می\u200cکند.\u202c',
                  'solution': '\u202bPHP را به آخرین نسخه پایدار به\u200cروزرسانی کنید.\u202c'},
    '103530': {   'pluginName': 'Multiple Vulnerabilities in HP System Management Homepage < 7.6.1',
                  'description': '\u202bنسخه نصب شده HP System Management Homepage (SMH) کمتر از 7.6.1 است. این بدان '
                                 'معنی است که سرویس به چندین آسیب\u200cپذیری که اجازه اجرای کد دلخواه به صورت محلی و '
                                 'از راه دور را می\u200cدهد، مبتلاست.\u202c',
                  'solution': '\u202bHP System Management Homepage (SMH) را به آخرین نسخه پایدار به\u200cروزرسانی '
                              'کنید.\u202c',
                  'see_also': 'https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbmu03753en_us'},
    '73756': {   'pluginName': 'Unsupported Version of Microsoft SQL Server',
                 'description': '\u202bنسخه نصب شده Microsoft SQL Server در هاست\u200cها پشتیبانی نمی\u200cشود. عدم '
                                'پشتیبانی به این معناست که تامین\u200cکننده دیگر اصلاحات جدیدی برای محصول ارائه نخواهد '
                                'داد و در نتیجه محصول دارای آسیب\u200cپذیری\u200cهای امنیتی خواهد بود.\u202c',
                 'solution': '\u202bMicrosoft SQL Server را به نسخه پشتیبانی شده به\u200cروزرسانی کنید.\u202c'},
    '50686': {   'pluginName': 'IP Forwarding Enabled',
                 'description': '\u202bدر هاست قابلیت انتقال IP فعال است. مهاجم می\u200cتواند از این ویژگی برای '
                                'مسیریابی بسته\u200cها از طریق هاست و احتمالاً دور زدن برخی فایروال\u200cها / روترها / '
                                'فیلترینگ NAC استفاده کند. اگر هاست راهبر نیست، توصیه می\u200cشود انتقال IP غیرفعال '
                                'شود.\u202c',
                 'solution': '\u202bدر لینوکس می\u200cتوان انتقال IP را با اجرای دستور «echo 0 > '
                             '/proc/sys/net/ipv4/ip_forward» غیرفعال کرد. در ویندوز مقدار کلید IPEnableRouter در '
                             'رجیستری «HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters» را '
                             'روی 0 قرار دهید. در Mac OS X با اجرای دستور «sysctl -w net.inet.ip.forwarding=0» '
                             'می\u200cتوان انتقال IP را غیرفعال کرد.\u202c',
                 'see_also': 'https://nvd.nist.gov/vuln/detail/CVE-1999-0511'},
    'esxi_vulns': {   'pluginName': 'Multiple vulnerabilities in ESXi',
                      'severity': '3',
                      'description': '\u202bدر هاست، نسخه\u200cهای VMware ESXi 6.0، 6.5 یا 6.7 نصب شده است که در برابر '
                                     'چندین آسیب\u200cپذیری قرار دارد که امکان انجام حملات DoS، اجرای کد دلخواه و '
                                     'دریافت اطلاعات حساس را فراهم می\u200cکند.\u202c',
                      'solution': '\u202bلطفاً به\u200cروزرسانی\u200cها را نصب کنید یا VMware ESXi را به آخرین نسخه '
                                  'پایدار ارتقا دهید.\u202c',
                      'see_also': 'https://www.vmware.com/security/advisories/VMSA-2019-0005.html\n'
                                  'https://www.vmware.com/security/advisories/VMSA-2019-0012.html\n'
                                  'https://www.vmware.com/security/advisories/VMSA-2019-0014.html'},
    '71783': {   'pluginName': 'DoS in Network Time Protocol via monlist command',
                 'description': '\u202bدر ntpd که روی هاست راه دور اجرا می\u200cشود، فرمان "monlist" فعال است. این '
                                'فرمان لیستی از آخرین هاست\u200cهایی که به سرویس متصل شده\u200cاند را '
                                'برمی\u200cگرداند. مهاجم می\u200cتواند از این ضعف برای انجام حملات منع سرویس '
                                'توزیع\u200cشده (DDoS) استفاده کند.\u202c',
                 'solution': '\u202bاگر از NTP پروژه Network Time Protocol استفاده می\u200cکنید، آن را به نسخه پایدار '
                             'به\u200cروزرسانی کنید. یا «disable monitor» را در فایل پیکربندی ntp.conf اضافه کرده و '
                             'سرویس را راه\u200cاندازی مجدد کنید. در غیر این صورت، دسترسی به سرویس آسیب\u200cپذیر را '
                             'فقط به گره\u200cهای مورد اعتماد محدود کنید یا از تامین\u200cکننده درخواست اصلاح '
                             'کنید.\u202c',
                 'see_also': 'https://isc.sans.edu/diary/NTP+reflection+attack/17300\n'
                             'http://bugs.ntp.org/show_bug.cgi?id=1532\n'
                             'https://kb.juniper.net/InfoCenter/index?page=content&id=JSA10613'},
    '127907': {   'pluginName': 'Vulnerable nginx version 1.9.5 < 1.16.1 / 1.17.x < 1.17.3',
                  'description': '\u202bنسخه استفاده شده از nginx در برابر آسیب\u200cپذیری\u200cهایی که امکان انجام '
                                 'حملات DoS را فراهم می\u200cکنند آسیب\u200cپذیر است (CVE-2019-9511، CVE-2019-9513، '
                                 'CVE-2019-9516).\u202c',
                  'solution': '\u202bnginx را به آخرین نسخه پایدار به\u200cروزرسانی کنید.\u202c'},
    '10061': {   'pluginName': 'Echo service',
                 'description': '\u202bسرویس "echo" روی هاست راه دور فعال است. این سرویس هر داده\u200cای که دریافت کند '
                                'را بازتاب می\u200cدهد. در حال حاضر این سرویس استفاده نمی\u200cشود و توصیه می\u200cشود '
                                'آن را غیرفعال کنید، زیرا مهاجمان می\u200cتوانند از آن برای انجام حملات منع سرویس '
                                'استفاده کنند.\u202c',
                 'solution': '\u202bنمونه\u200cهایی از نحوه غیرفعال کردن سرویس echo در برخی پلتفرم\u200cهای رایج در '
                             'ادامه آمده است. برای اطلاعات بیشتر به مستندات تامین\u200cکننده مراجعه کنید. در '
                             'سیستم\u200cهای یونیکس خط مربوط به "echo" را در /etc/inetd.conf کامنت کنید و فرایند inetd '
                             'را ریستارت کنید. در سیستم\u200cهای اوبونتو خط "echo" را در /etc/systemd/system.conf '
                             'کامنت کنید و سرویس systemd را ریستارت کنید. در ویندوز، مقدار 0 را به کلیدهای رجیستری زیر '
                             'اختصاص دهید: '
                             '«HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableTcpEcho» و '
                             '«HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableUdpEcho». سپس در '
                             'cmd.exe دستورات net stop simptcp; net start simptcp را اجرا کنید تا سرویس ریستارت '
                             'شود.\u202c'},
    '97996': {   'pluginName': 'Unsupported Microsoft Windows Vista OS version',
                 'description': '\u202bهاست از نسخه پشتیبانی نشده سیستم عامل Windows Vista استفاده می\u200cکند. عدم '
                                'پشتیبانی به این معنی است که تامین\u200cکننده دیگر به\u200cروزرسانی امنیتی منتشر '
                                'نمی\u200cکند و این باعث وجود آسیب\u200cپذیری\u200cهای امنیتی می\u200cشود. علاوه بر '
                                'این، مایکروسافت گزارش\u200cهای آسیب\u200cپذیری را بررسی یا قبول نخواهد کرد.\u202c',
                 'solution': '\u202bسیستم عامل Windows را به نسخه\u200cای پشتیبانی شده ارتقا دهید.\u202c',
                 'see_also': 'https://support.microsoft.com/en-us/windows/windows-vista-support-has-ended-3a58df35-ef06-8d37-f854-0f6db2d36534'},
    '48264': {   'pluginName': 'VxWorks WDB Debug service',
                 'description': '\u202bسرویس "VxWorks WDB Debug" روی هاست فعال است. با استفاده از این سرویس '
                                'می\u200cتوان هر بخش از حافظه را خواند یا نوشت و کد دلخواهی را روی هاست اجرا کرد. '
                                'مهاجم می\u200cتواند از این آسیب\u200cپذیری برای به دست آوردن کنترل کامل روی دستگاه '
                                'آسیب\u200cپذیر استفاده کند.\u202c',
                 'solution': '\u202bعامل دیباگ را غیرفعال کنید یا از تامین\u200cکننده دستگاه درخواست اصلاح کنید.\u202c',
                 'see_also': 'https://nvd.nist.gov/vuln/detail/CVE-2010-2965'},
    '121479': {   'pluginName': 'Information disclosure via web.config file',
                  'description': '\u202bفایل web.config روی وب\u200cسرور برای خواندن در دسترس است که ممکن است حاوی '
                                 'اطلاعات حساس پیکربندی وب\u200cسرور باشد.\u202c',
                  'solution': '\u202bدسترسی به فایل web.config را محدود کنید یا اگر استفاده نمی\u200cشود، آن را حذف '
                              'کنید.\u202c'},
    '88561': {   'pluginName': 'Unsupported Microsoft Windows 8 OS version',
                 'description': '\u202bهاست از نسخه پشتیبانی نشده سیستم عامل Windows 8 استفاده می\u200cکند. عدم '
                                'پشتیبانی به این معنی است که تامین\u200cکننده دیگر به\u200cروزرسانی امنیتی منتشر '
                                'نمی\u200cکند و این باعث وجود آسیب\u200cپذیری\u200cهای امنیتی می\u200cشود. همچنین '
                                'مایکروسافت گزارش\u200cهای آسیب\u200cپذیری را بررسی یا قبول نخواهد کرد.\u202c',
                 'solution': '\u202bسیستم عامل Windows را به نسخه\u200cای پشتیبانی شده ارتقا دهید.\u202c',
                 'see_also': 'https://docs.microsoft.com/en-US/lifecycle/faq/windows'},
    '93650': {   'pluginName': 'Vulnerable Dropbear SSH Server version',
                 'description': '\u202bنسخه نصب شده Dropbear SSH قبل از 2016.72 است. نسخه\u200cهای پایین\u200cتر از '
                                '2016.72 در برابر آسیب\u200cپذیری\u200cهایی قرار دارند که امکان اجرای کد از راه دور با '
                                'امتیازات root و همچنین افشای اطلاعات حساس را فراهم می\u200cکنند.\u202c',
                 'solution': '\u202bDropbear SSH Server را به آخرین نسخه پایدار به\u200cروزرسانی کنید.\u202c',
                 'see_also': 'https://matt.ucc.asn.au/dropbear/CHANGES'},
    '42880': {   'pluginName': 'Unsafe TLS/SSL Configuration in Service',
                 'severity': '1',
                 'description': '\u202bسرویس از راه دور اجازه می\u200cدهد تا اتصال TLS/SSL به صورت ناامن دوباره توافق '
                                'شود. سرویس ترافیک را با TLS/SSL رمزنگاری می\u200cکند اما به مشتری اجازه می\u200cدهد '
                                'اتصال را پس از دست دادن اولیه به صورت ناامن مجدداً توافق کند. یک مهاجم ناشناس از راه '
                                'دور می\u200cتواند از این مشکل برای وارد کردن مقدار دلخواهی از متن باز به ابتدای جریان '
                                'پروتکل برنامه استفاده کند، که ممکن است حملات مرد میانی را تسهیل کند اگر سرویس فرض کند '
                                'جلسات قبل و بعد از توافق مجدد متعلق به همان «مشتری» است و آنها را در سطح برنامه ترکیب '
                                'کند.\u202c',
                 'solution': '\u202bبا تامین\u200cکننده محصول تماس بگیرید تا اطلاعات مربوط به اصلاح را دریافت '
                             'کنید.\u202c',
                 'see_also': 'https://mailarchive.ietf.org/arch/msg/tls/N7EcRpvK2ENs5IwWYv2p7nrUG8w\n'
                             'https://www.g-sec.lu/practicaltls.pdf'},
    '134862': {   'pluginName': 'AJP Connector Apache Tomcat Injection (Ghostcat)',
                  'description': '\u202bدر AJP Connector یک آسیب\u200cپذیری خواندن فایل کشف شده است. مهاجم از راه دور '
                                 'بدون احراز هویت می\u200cتواند از این آسیب\u200cپذیری برای خواندن فایل\u200cهای '
                                 'وب\u200cاپلیکیشن از سرور آسیب\u200cپذیر استفاده کند. در مواردی که سرور '
                                 'آسیب\u200cپذیر اجازه بارگذاری فایل\u200cها را می\u200cدهد، مهاجم می\u200cتواند کد '
                                 'مخرب JavaServer Pages (JSP) را به فایل\u200cهای مختلف بارگذاری کرده و اجرای کد از '
                                 'راه دور (RCE) را بدست آورد.\u202c',
                  'solution': '\u202bاحراز هویت در اتصال AJP را فعال کنید و/یا Apache Tomcat را به آخرین نسخه پایدار '
                              'به\u200cروزرسانی کنید.\u202c',
                  'see_also': 'https://access.redhat.com/security/cve/CVE-2020-1745\n'
                              'https://access.redhat.com/solutions/4851251'},
    '10815': {   'pluginName': 'XSS in Web Application',
                 'description': '\u202bوب\u200cسروری در هاست راه\u200cاندازی شده که رشته\u200cهای درخواست را از کد '
                                'مخرب جاوااسکریپت به درستی پاک\u200cسازی نمی\u200cکند. این امکان انجام حملات XSS را '
                                'می\u200cدهد. مهاجم از راه دور می\u200cتواند این مشکل را برای اجرای دلخواه کد HTML یا '
                                'Javascript در مرورگر کاربر در زمینه سایت آسیب\u200cپذیر استفاده کند.\u202c',
                 'solution': '\u202bکد منبع وب\u200cاپلیکیشن را بررسی کنید و اعتبارسنجی داده\u200cهای ورودی کاربران را '
                             'در سرور پیاده\u200cسازی کنید.\u202c',
                 'see_also': 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html'},
    '10198': {   'pluginName': 'Quote of the Day (QOTD) Service',
                 'description': '\u202bسرور به پورت UDP 17 گوش می\u200cدهد. هنگام دریافت دیتاگرام، پاسخ شامل یک '
                                'نقل\u200cقول ارسال می\u200cشود (داده\u200cهای دریافتی نادیده گرفته می\u200cشوند). یک '
                                'حمله ساده «پینگ\u200cپنگ» است که در آن آدرس IP بین دو ماشین دارای QOTD جعل '
                                'می\u200cشود و باعث ارسال بسته\u200cها به یکدیگر می\u200cشود که باعث کندی '
                                'ماشین\u200cها و افزایش بار شبکه می\u200cگردد.\u202c',
                 'solution': '\u202bدر سیستم\u200cهای Unix خط مربوط به «qotd» را در /etc/inetd.conf کامنت کنید و سرویس '
                             'inetd را ری\u200cاستارت کنید. در ویندوز مقدار 0 را به کلیدهای رجیستری '
                             '«HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableTcpQotd» و '
                             '«HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableUdpQotd» بدهید. '
                             'سپس با اجرای cmd.exe دستورهای net stop simptcp; net start simptcp را برای ری\u200cاستارت '
                             'سرویس وارد کنید.\u202c'},
    '87733': {   'pluginName': 'Unsafe AMQP Configuration',
                 'description': '\u202bسرویس پروتکل صف پیام پیشرفته (AMQP) از یک یا چند مکانیزم احراز هویت پشتیبانی '
                                'می\u200cکند که اجازه ارسال اعتبارنامه\u200cها به صورت متن باز را می\u200cدهد.\u202c',
                 'solution': '\u202bمکانیزم\u200cهای احراز هویت متن باز را در پیکربندی AMQP غیرفعال کنید.\u202c'},
    '102803': {   'pluginName': 'Vulnerabilities in HP iLO 4 <= 2.52',
                  'description': '\u202bHP Integrated Lights-Out 4 (iLO 4) نسخه\u200cای کمتر یا مساوی 2.52 روی هاست '
                                 'نصب است. نسخه\u200cهای 2.52 و پایین\u200cتر در برابر آسیب\u200cپذیری\u200cهایی '
                                 'آسیب\u200cپذیر هستند که اجازه اجرای کد از راه دور و دور زدن احراز هویت را '
                                 'می\u200cدهند.\u202c',
                  'solution': '\u202bHP iLO 4 را به آخرین نسخه پایدار به\u200cروزرسانی کنید.\u202c'},
    '122095': {   'pluginName': 'RCE in HP iLO 4 < 2.53',
                  'description': '\u202bHP Integrated Lights-Out 4 (iLO 4) نسخه\u200cای کمتر از 2.53 روی هاست نصب است. '
                                 'نسخه\u200cهای پایین\u200cتر از 2.53 آسیب\u200cپذیری اجرای کد از راه دور دارند.\u202c',
                  'solution': '\u202bHP iLO 4 را به آخرین نسخه پایدار به\u200cروزرسانی کنید.\u202c'},
    '56997': {   'pluginName': 'Unsupported VMware ESX / ESXi Version',
                 'description': '\u202bنسخه\u200cی پشتیبانی\u200cنشده VMware ESX / ESXi روی هاست نصب شده است. عدم '
                                'پشتیبانی یعنی تامین\u200cکننده دیگر اصلاحات جدیدی ارائه نمی\u200cدهد و محصول شامل '
                                'آسیب\u200cپذیری\u200cهای امنیتی خواهد بود.\u202c',
                 'solution': '\u202bVMware ESX / ESXi را به نسخه\u200cی پشتیبانی\u200cشده ارتقا دهید.\u202c'},
    '58435': {   'pluginName': 'MS12-020: RCE in RDP Protocol',
                 'description': '\u202bدر پیاده\u200cسازی پروتکل دسکتاپ از راه دور (RDP) روی ویندوز، آسیب\u200cپذیری '
                                'اجرای کد از راه دور وجود دارد. این آسیب\u200cپذیری به دلیل نحوه دسترسی RDP به شیء '
                                'حافظه است که به درستی مقداردهی یا حذف نشده است. مهاجم می\u200cتواند با ارسال '
                                'بسته\u200cهای RDP خاص سیستم را وادار به اجرای کد دلخواه کند.\u202c',
                 'solution': '\u202bبروزرسانی\u200cهای ویندوز را نصب کنید. مایکروسافت اصلاحاتی برای ویندوز XP، 2003، '
                             'Vista، 2008، 7 و 2008 R2 منتشر کرده است. برای ویندوز 2000 نیز نیاز به قرارداد پشتیبانی '
                             'ویژه با مایکروسافت است.\u202c',
                 'see_also': 'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2012/ms12-020'},
    '69552': {   'pluginName': 'Unsafe Oracle TNS Configuration',
                 'description': '\u202bOracle TNS اجازه می\u200cدهد سرویس\u200cها از هاست\u200cهای راه دور ثبت شوند. '
                                'مهاجم می\u200cتواند از این مسئله برای هدایت داده\u200cها از سرور یا کلاینت پایگاه '
                                'داده به سیستم دلخواه خود استفاده کند. این امکان به مهاجم اجازه می\u200cدهد '
                                'نمونه\u200cهای پایگاه داده را دستکاری کند و حملات Denial of Service انجام دهد.\u202c',
                 'solution': '\u202bدستورالعمل\u200cهای Oracle را اعمال کنید.\u202c',
                 'see_also': 'https://web.archive.org/web/20170224151815/https://blogs.oracle.com/security/entry/security_alert_for_cve_2012\n'
                             'https://www.oracle.com/technetwork/topics/security/alert-cve-2012-1675-1608180.html\n'
                             'https://seclists.org/fulldisclosure/2012/Apr/204'},
    '55786': {   'pluginName': 'Oracle Database Unsupported Version Detection',
                 'description': '\u202bبر اساس نسخه گزارش شده، نسخه نصب شده Oracle Database روی میزبان مورد نظر دیگر '
                                'پشتیبانی نمی\u200cشود. عدم پشتیبانی به این معنی است که هیچ وصله امنیتی جدیدی توسط '
                                'فروشنده برای این محصول منتشر نخواهد شد و در نتیجه احتمال وجود '
                                'آسیب\u200cپذیری\u200cهای امنیتی در این نسخه بسیار بالا است.\u202c',
                 'solution': '\u202bسیستم را به نسخه\u200cای از Oracle Database که در حال حاضر پشتیبانی می\u200cشود '
                             'ارتقا دهید.\u202c',
                 'severity': '4',
                 'risk_factor': 'Critical',
                 'cvss_base_score': '10.0',
                 'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:C/I:C/A:C',
                 'plugin_output': '\u202bمنبع نسخه: TNSLSNR برای: نسخه 11.2.0.3.0\n'
                                  'نسخه نصب شده: 11.2.0.3.0\n'
                                  'نسخه\u200cهای پشتیبانی شده: 19c / 21c\u202c',
                 'see_also': 'http://www.nessus.org/u?ccd068d1',
                 'plugin_type': 'combined',
                 'unsupported_by_vendor': 'true'},
    '90022': {   'pluginName': 'OpenSSH < 7.2 Untrusted X11 Forwarding Fallback Security Bypass',
                 'description': '\u202bبر اساس بنر شناسایی شده، نسخه OpenSSH در حال اجرا روی میزبان مورد نظر '
                                'قدیمی\u200cتر از 7.2 است. این نسخه به دلیل یک آسیب\u200cپذیری در ssh(1) که هنگام '
                                'بازگشت از انتقال غیرقابل اعتماد X11 به انتقال قابل اعتماد (وقتی افزونه SECURITY توسط '
                                'سرور X غیرفعال شده باشد) رخ می\u200cدهد، آسیب\u200cپذیر است. این آسیب\u200cپذیری '
                                'می\u200cتواند منجر به اتصالات X11 غیرقابل اعتماد شود که توسط مهاجم از راه دور قابل '
                                'سوءاستفاده است.\u202c',
                 'solution': '\u202bسیستم را به OpenSSH نسخه 7.2 یا بالاتر ارتقا دهید.\u202c',
                 'severity': '4',
                 'risk_factor': 'High',
                 'cve': 'CVE-2016-1908',
                 'cvss3_base_score': '9.8',
                 'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                 'cvss_base_score': '7.5',
                 'plugin_output': '\u202bمنبع نسخه: SSH-2.0-OpenSSH_6.6\nنسخه نصب شده: 6.6\nنسخه اصلاح شده: 7.2\u202c',
                 'see_also': 'http://www.openssh.com/txt/release-7.2',
                 'vuln_publication_date': '2016/02/29',
                 'patch_publication_date': '2016/02/29',
                 'exploit_available': 'false',
                 'exploitability_ease': 'No known exploits are available'},
    '176249': {   'pluginName': 'ESXi < 7.0 Reflected Denial of Service',
                  'description': '\u202bمیزبان VMware ESXi راه دور نسخه کمتر از 7.0 دارد و تحت تاثیر آسیب\u200cپذیری '
                                 'منع سرویس بازتابی است. پروتکل Service Location Protocol (SLP) به مهاجم غیرمجاز اجازه '
                                 'می\u200cدهد سرویس\u200cهای دلخواه را ثبت کند که می\u200cتواند برای انجام حمله منع '
                                 'سرویس با فاکتور تقویت قابل توجه استفاده شود. توجه داشته باشید که Nessus صرفاً به '
                                 'نسخه گزارش شده توسط برنامه اتکا کرده است و تست مستقیمی انجام نداده است.\u202c',
                  'solution': '\u202bESXi را به نسخه 7.0 U2c، ESXi 8.0 GA یا نسخه\u200cهای جدیدتر ارتقا دهید یا پروتکل '
                              'SLP را غیرفعال کنید.\u202c',
                  'severity': '3',
                  'risk_factor': 'High',
                  'cvss_base_score': '7.8',
                  'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:N/A:C',
                  'plugin_output': '\u202bنسخه ESXi: 6.7\nنسخه اصلاح شده: 7.0\u202c',
                  'see_also': 'http://www.nessus.org/u?117c4e79\nhttps://kb.vmware.com/s/article/76372',
                  'plugin_type': 'remote',
                  'exploit_available': 'true',
                  'exploitability_ease': 'Exploits are available'},
    '192568': {   'pluginName': 'VMware ESXi 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0016)',
                  'description': '\u202bنسخه VMware ESXi نصب شده روی میزبان راه دور قبل از 6.7 P07 یا 7.x قبل از 7.0 '
                                 'Update 3e است. بنابراین تحت تأثیر چندین آسیب\u200cپذیری است که در توصیه\u200cنامه '
                                 'VMSA-2022-0016 ذکر شده\u200cاند:\n'
                                 '\n'
                                 '- پاک\u200cسازی ناقص بافرهای مشترک چند هسته\u200cای در برخی پردازنده\u200cهای '
                                 'Intel(R) ممکن است به کاربر احراز هویت شده اجازه دهد از طریق دسترسی محلی افشای '
                                 'اطلاعات انجام دهد. (CVE-2022-21123)\n'
                                 '\n'
                                 '- پاک\u200cسازی ناقص بافرهای میکرومعماری روی برخی پردازنده\u200cهای Intel(R) ممکن '
                                 'است به کاربر احراز هویت شده اجازه دهد از طریق دسترسی محلی افشای اطلاعات انجام دهد. '
                                 '(CVE-2022-21125)\n'
                                 '\n'
                                 '- پاک\u200cسازی ناقص در عملیات نوشتن در رجیسترهای خاص روی برخی پردازنده\u200cهای '
                                 'Intel(R) ممکن است به کاربر احراز هویت شده اجازه دهد از طریق دسترسی محلی افشای '
                                 'اطلاعات انجام دهد. (CVE-2022-21166)\n'
                                 '\n'
                                 'توجه داشته باشید Nessus این موارد را تست نکرده و صرفاً به نسخه اعلام شده توسط برنامه '
                                 'اعتماد کرده است.\u202c',
                  'solution': '\u202bبه VMware ESXi نسخه 6.7 P07 یا 7.0 U3e یا نسخه\u200cهای بالاتر ارتقاء دهید.\u202c',
                  'severity': '2',
                  'risk_factor': 'Low',
                  'cvss_base_score': '2.1',
                  'cvss_vector': 'CVSS2#AV:L/AC:L/Au:N/C:P/I:N/A:N',
                  'cvss3_base_score': '5.5',
                  'cvss3_vector': 'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
                  'plugin_type': 'remote',
                  'plugin_publication_date': '2024/03/26',
                  'plugin_modification_date': '2024/05/20',
                  'synopsis': '\u202bمیزبان راه دور VMware ESXi تحت تأثیر چندین آسیب\u200cپذیری است.\u202c',
                  'plugin_output': '\u202bESXi version    : 6.7\n'
                                   'Installed build : 18828794\n'
                                   'Fixed build     : 6.7 P07 (19898906)\u202c',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0016.html',
                  'exploit_available': 'false',
                  'exploitability_ease': 'No known exploits are available'},
    '168828': {   'pluginName': 'ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0030)',
                  'description': '\u202bمیزبان VMware ESXi راه دور با نسخه 6.5، 6.7 یا 7.0 به چندین آسیب\u200cپذیری '
                                 'مبتلا است، به شرح زیر:\n'
                                 '- یک مشکل خرابی حافظه که می\u200cتواند منجر به فرار از سندباکس ESXi شود. '
                                 '(CVE-2022-31696)\n'
                                 '- آسیب\u200cپذیری سرریز هِیپ که می\u200cتواند برای افشای اطلاعات مورد سوء استفاده '
                                 'قرار گیرد. (CVE-2022-31699)\n'
                                 'توجه داشته باشید که Nessus فقط به نسخه گزارش شده توسط برنامه اتکا کرده و تست مستقیمی '
                                 'انجام نداده است.\u202c',
                  'solution': '\u202bبه\u200cروزرسانی یا رفع\u200cمشکل مناسب را طبق توصیه تولیدکننده اعمال کنید.\u202c',
                  'severity': '3',
                  'risk_factor': 'Medium',
                  'cvss_base_score': '6.8',
                  'cvss_vector': 'CVSS2#AV:L/AC:L/Au:S/C:C/I:C/A:C',
                  'plugin_output': '\u202bنسخه ESXi: 6.7\n'
                                   'شماره ساخت نصب شده: 18828794\n'
                                   'شماره ساخت اصلاح شده: 20497097\u202c',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0030.html',
                  'plugin_type': 'remote',
                  'exploit_available': 'false',
                  'exploitability_ease': 'No known exploits are available',
                  'vmsa': '2022-0030',
                  'iava': '2022-A-0513'},
    '152102': {   'pluginName': 'Microsoft Windows EFSRPC NTLM Reflection Elevation of Privilege (PetitPotam) (Remote)',
                  'description': '\u202bمیزبان راه دور تحت تأثیر آسیب\u200cپذیری افزایش امتیاز NTLM Reflection شناخته '
                                 'شده به نام "PetitPotam" قرار دارد. یک مهاجم از راه دور و بدون احراز هویت '
                                 'می\u200cتواند با ارسال درخواست خاص EFSRPC، میزبان آسیب\u200cپذیر را مجبور به اتصال '
                                 'به سرور مخرب کند. سپس مهاجم می\u200cتواند از یک NTLM relay برای جعل هویت میزبان هدف '
                                 'و احراز هویت در سرویس\u200cهای راه دور استفاده کند.\n'
                                 '\n'
                                 'یکی از سناریوهای حمله که در KB5005413 توضیح داده شده، استفاده از این آسیب\u200cپذیری '
                                 'برای شروع جلسه NTLM به عنوان حساب ماشین کنترل\u200cکننده دامنه است. این جلسه سپس به '
                                 'یک میزبان Active Directory Certificate Services (AD CS) منتقل می\u200cشود تا '
                                 'گواهی\u200cنامه دریافت شود. این گواهی\u200cنامه می\u200cتواند برای حرکت جانبی در '
                                 'محیط دامنه استفاده شود.\u202c',
                  'solution': '\u202bبروزرسانی\u200cهای ارائه شده توسط تولیدکننده را اعمال کنید. اختیاری: به '
                              'راهنمایی\u200cهای مایکروسافت در KB5005413 برای کاهش ریسک مراجعه کنید. همچنین '
                              'می\u200cتوان فیلترهای RPC را برای مسدود کردن دسترسی از راه دور به UUID های رابط مورد '
                              'نیاز برای این آسیب\u200cپذیری پیاده\u200cسازی کرد.\u202c',
                  'severity': '3',
                  'risk_factor': 'Medium',
                  'cvss_base_score': '7.5',
                  'cvss_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
                  'plugin_output': '\u202bNessus توانست آسیب\u200cپذیری انعکاس NTLM را با ارسال درخواست زیر '
                                   'بهره\u200cبرداری کند:\n'
                                   '0x00:  20 00 00 00 00 00 00 00 20 00 00 00 5C 00 5C 00\n'
                                   '0x10:  31 00 37 00 32 00 2E 00 31 00 36 00 2E 00 38 00\n'
                                   '0x20:  2E 00 31 00 30 00 5C 00 74 00 65 00 73 00 74 00\n'
                                   '0x30:  5C 00 53 00 65 00 74 00 74 00 69 00 6E 00 67 00\n'
                                   '0x40:  73 00 2E 00 69 00 6E 00 69 00 00 00 00 00 00 00\n'
                                   '0x50:  00 00\n'
                                   '\n'
                                   'و پاسخ زیر را دریافت کرد:\n'
                                   '0x00:  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\n'
                                   '0x10:  00 00 00 00 35 00 00 00\n'
                                   '\u202c',
                  'see_also': [   'https://github.com/topotam/PetitPotam',
                                  'https://kb.cert.org/vuls/id/405600',
                                  'https://msrc.microsoft.com/update-guide/vulnerability/ADV210003',
                                  'http://www.nessus.org/u?d0ab9e93'],
                  'plugin_type': 'remote',
                  'exploit_available': 'true',
                  'exploitability_ease': 'Exploits are available',
                  'exploited_by_malware': 'true',
                  'exploited_by_nessus': 'true',
                  'iava': '2021-A-0374-S'},
    '42873': {   'pluginName': 'SSL Medium Strength Cipher Suites Supported (SWEET32)',
                 'description': '\u202bمیزبان راه دور از cipherهایی در SSL استفاده می\u200cکند که رمزنگاری با قدرت '
                                'متوسط ارائه می\u200cدهند. از دید Nessus، رمزنگاری متوسط شامل الگوریتم\u200cهایی با '
                                'طول کلید بین 64 بیت تا کمتر از 112 بیت، یا استفاده از مجموعه رمزنگاری 3DES است.\n'
                                '\n'
                                'اگر مهاجم در همان شبکه فیزیکی میزبان باشد، دور زدن رمزنگاری متوسط به\u200cطور '
                                'قابل\u200cتوجهی آسان\u200cتر است.\u202c',
                 'solution': '\u202bدر صورت امکان، نرم\u200cافزار آسیب\u200cپذیر را طوری پیکربندی کنید که از cipherهای '
                             'با قدرت متوسط استفاده نکند.\u202c',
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
                 'synopsis': '\u202bسرویس راه دور از cipherهای با قدرت رمزنگاری متوسط در SSL پشتیبانی '
                             'می\u200cکند.\u202c',
                 'vuln_publication_date': '2016/08/24',
                 'plugin_output': '\u202bCipherهای با قدرت متوسط (کلید بین ۶۴ تا کمتر از ۱۱۲ بیت یا 3DES):\n'
                                  '\n'
                                  '  نام                           کد               تبادل کلید   احراز هویت     '
                                  'رمزنگاری           MAC\n'
                                  '  ----------------------        ----------       -----------   ------------   '
                                  '----------------   --------\n'
                                  '  DES-CBC3-SHA                  0x00, 0x0A       RSA           RSA            '
                                  '3DES-CBC(168)      SHA1\n'
                                  '\n'
                                  'فیلدهای بالا عبارت\u200cاند از:\n'
                                  '{نام cipher توسط Tenable}، {کد شناسایی cipher}، تبادل کلید (Kex)، احراز هویت '
                                  '(Auth)، روش رمزنگاری متقارن (Encrypt)، کد احراز پیام (MAC)\u202c',
                 'cve': ['CVE-2016-2183'],
                 'see_also': ['https://www.openssl.org/blog/blog/2016/08/24/sweet32/', 'https://sweet32.info']},
    '84638': {   'pluginName': 'OpenSSH < 6.9 Multiple Vulnerabilities',
                 'description': '\u202bطبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور قدیمی\u200cتر از 6.9 '
                                'است. بنابراین آسیب\u200cپذیر به چندین مشکل امنیتی زیر است:\n'
                                '\n'
                                '- یک نقص در تابع x11_open_helper() در فایل channels.c وجود دارد که اجازه می\u200cدهد '
                                'اتصالات حتی پس از انقضای ForwardX11Timeout برقرار شوند. مهاجم از راه دور '
                                'می\u200cتواند این مشکل را برای دور زدن محدودیت\u200cهای زمان\u200cبندی و XSECURITY '
                                'بهره\u200cبرداری کند. (CVE-2015-5352)\n'
                                '\n'
                                '- ضعف\u200cهایی در قفل\u200cگذاری عامل (agent locking) برطرف شده\u200cاند، از جمله '
                                'افزایش تأخیر در شکست، ذخیره هش رمز عبور با salt، و استفاده از تابع مقایسه ایمن در '
                                'برابر زمان\u200cبندی.\n'
                                '\n'
                                '- خطای خواندن خارج از محدوده هنگام پردازش الگوهای نادرست می\u200cتواند باعث افشای '
                                'اطلاعات یا انکار سرویس شود.\n'
                                '\n'
                                '- خطای خواندن خارج از محدوده هنگام پردازش گزینه EscapeChar در پیکربندی.\u202c',
                 'solution': '\u202bOpenSSH را به نسخه 6.9 یا بالاتر ارتقاء دهید.\u202c',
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
                 'synopsis': '\u202bسرور SSH نصب\u200cشده روی میزبان راه دور به چندین آسیب\u200cپذیری امنیتی دچار '
                             'است.\u202c',
                 'vuln_publication_date': '2015/07/01',
                 'plugin_output': '\u202b  منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'
                                  '  نسخه نصب\u200cشده     : 6.6\n'
                                  '  نسخه اصلاح\u200cشده   : 6.9\u202c',
                 'cve': ['CVE-2015-5352'],
                 'bid': ['75525'],
                 'see_also': ['http://www.openssh.com/txt/release-6.9', 'http://www.nessus.org/u?725c4682']},
    '106608': {   'pluginName': 'OpenSSH 5.4 < 7.1p2 Multiple Vulnerabilities',
                  'description': '\u202bطبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور یکی از موارد زیر '
                                 'است:\n'
                                 '- نسخه\u200cهای 5.x قبل از 5.4\n'
                                 '- نسخه\u200cهای 6.x\n'
                                 '- نسخه\u200cهای 7.x قبل از 7.1p2\n'
                                 '\n'
                                 'این نسخه\u200cها دارای آسیب\u200cپذیری\u200cهای زیر هستند:\n'
                                 '\n'
                                 '- یک آسیب\u200cپذیری بالقوه در افشای اطلاعات که ممکن است به سرورهای راه دور اجازه '
                                 'دهد با درخواست انتقال کل یک بافر، اطلاعات حساس را از حافظه پردازش استخراج کنند. '
                                 '(CVE-2016-0777)\n'
                                 '\n'
                                 '- یک آسیب\u200cپذیری انکار سرویس (DoS) به دلیل سرریز در حافظه heap در فایل '
                                 'roaming_common.c (CVE-2016-0778)\n'
                                 '\n'
                                 'توجه: Nessus این آسیب\u200cپذیری\u200cها را مستقیماً تست نکرده و تنها به نسخه '
                                 'گزارش\u200cشده توسط خود نرم\u200cافزار استناد کرده است.\u202c',
                  'solution': '\u202bOpenSSH را به نسخه 7.1p2 یا بالاتر ارتقاء دهید.\u202c',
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
                  'synopsis': '\u202bسرور SSH نصب\u200cشده روی میزبان راه دور دارای چندین آسیب\u200cپذیری امنیتی '
                              'است.\u202c',
                  'vuln_publication_date': '2016/01/14',
                  'plugin_output': '\u202b  منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'
                                   '  نسخه نصب\u200cشده     : 6.6\n'
                                   '  نسخه اصلاح\u200cشده   : 7.1p2 / 7.2\u202c',
                  'cve': ['CVE-2016-0777', 'CVE-2016-0778'],
                  'bid': ['80695', '80698'],
                  'see_also': ['http://www.openssh.com/txt/release-7.1p2']},
    '93194': {   'pluginName': 'OpenSSH < 7.3 Multiple Vulnerabilities',
                 'description': '\u202bطبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور قبل از 7.3 است.\n'
                                'این نسخه دارای آسیب\u200cپذیری\u200cهای متعددی است:\n'
                                '\n'
                                '- افزایش دسترسی محلی زمانی که قابلیت UseLogin فعال باشد و PAM به گونه\u200cای '
                                'پیکربندی شده باشد که فایل\u200cهای .pam_environment را از دایرکتوری خانگی بخواند. '
                                '(CVE-2015-8325)\n'
                                '\n'
                                '- وجود یک نقص که باعث می\u200cشود پاسخ\u200cدهی به درخواست\u200cهای احراز هویت دارای '
                                'رمز عبور طولانی برای کاربران نامعتبر سریع\u200cتر از کاربران معتبر باشد، که '
                                'می\u200cتواند منجر به حمله زمان\u200cبندی (timing attack) برای شناسایی نام\u200cهای '
                                'کاربری معتبر شود. (CVE-2016-6210)\n'
                                '\n'
                                '- آسیب\u200cپذیری انکار سرویس (DoS) در تابع auth_password() به دلیل محدود نبودن طول '
                                'رمز عبور در احراز هویت با رمز. مهاجم از راه دور و بدون احراز هویت می\u200cتواند با '
                                'ارسال رشته\u200cای طولانی، مصرف پردازنده را افزایش داده و موجب شرایط DoS شود. '
                                '(CVE-2016-6515)\n'
                                '\n'
                                '- وجود نقص نامشخص در اقدامات مقابله با حملات CBC padding oracle که به مهاجم ناشناس '
                                'اجازه می\u200cدهد حمله زمان\u200cبندی انجام دهد.\n'
                                '\n'
                                '- نقصی به دلیل ترتیب نادرست عملیات در بررسی MAC در حالت Encrypt-then-MAC (EtM) که '
                                'باعث می\u200cشود قبل از رمزگشایی، MAC بررسی شود. این می\u200cتواند منجر به افشای '
                                'اطلاعات حساس از طریق حمله زمان\u200cبندی شود.\n'
                                '\n'
                                'توجه: Nessus این آسیب\u200cپذیری\u200cها را به صورت مستقیم تست نکرده و تنها به نسخه '
                                'اعلام\u200cشده توسط برنامه استناد کرده است.\u202c',
                 'solution': '\u202bOpenSSH را به نسخه 7.3 یا بالاتر ارتقاء دهید.\u202c',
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
                 'synopsis': '\u202bسرور SSH نصب\u200cشده روی میزبان راه دور دارای چندین آسیب\u200cپذیری امنیتی '
                             'است.\u202c',
                 'vuln_publication_date': '2016/08/01',
                 'plugin_output': '\u202b  منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'
                                  '  نسخه نصب\u200cشده     : 6.6\n'
                                  '  نسخه اصلاح\u200cشده   : 7.3\u202c',
                 'cve': ['CVE-2015-8325', 'CVE-2016-6515', 'CVE-2016-6210'],
                 'bid': ['86187', '92212'],
                 'see_also': [   'http://www.openssh.com/txt/release-7.3',
                                 'https://marc.info/?l=openbsd-announce&m=147005433429403']},
    '96151': {   'pluginName': 'OpenSSH < 7.4 Multiple Vulnerabilities',
                 'description': '\u202bطبق بنر برنامه، نسخه OpenSSH که روی هاست راه دور اجرا می\u200cشود، '
                                'قدیمی\u200cتر از 7.4 است و بنابراین به چندین آسیب\u200cپذیری مختلف دچار است:\n'
                                '\n'
                                '- یک آسیب\u200cپذیری در ssh-agent به دلیل بارگذاری ماژول\u200cهای PKCS#11 از مسیرهایی '
                                'خارج از لیست سفید معتبر وجود دارد. یک مهاجم محلی می\u200cتواند با ارسال درخواست '
                                'ساختگی برای بارگذاری ماژول\u200cهای مخرب از طریق فورواردینگ agent، کد دلخواه خود را '
                                'اجرا کند. برای بهره\u200cبرداری از این آسیب\u200cپذیری، مهاجم باید کنترل سوکت فوروارد '
                                'شده agent (روی هاست اجرای سرور sshd) و توانایی نوشتن در سیستم فایل هاست اجرای '
                                'ssh-agent را داشته باشد. (CVE-2016-10009)\n'
                                '\n'
                                '- یک آسیب\u200cپذیری در sshd به دلیل ایجاد سوکت\u200cهای یونیکس فوروارد شده با '
                                'امتیازات «root» زمانی که جداسازی امتیاز غیرفعال است وجود دارد. یک مهاجم محلی '
                                'می\u200cتواند از این طریق امتیازات خود را افزایش دهد. (CVE-2016-10010)\n'
                                '\n'
                                '- یک آسیب\u200cپذیری افشای اطلاعات در sshd در عملکرد realloc() به دلیل نشت اطلاعات '
                                'کلید به فرآیندهای فرزند جدا شده هنگام خواندن کلیدها وجود دارد. ممکن است مهاجم محلی '
                                'بتواند از این طریق اطلاعات حساس کلید را افشا کند. توجه شود که این نشت برای کلیدهای '
                                'معمولی در عمل دیده نشده و همچنین نشت به فرایندهای فرزند دسترسی مستقیم به کلیدها را '
                                'برای کاربران غیرمجاز فراهم نمی\u200cکند. (CVE-2016-10011)\n'
                                '\n'
                                '- یک آسیب\u200cپذیری در sshd در مدیریت حافظه مشترک مربوط به پشتیبانی فشرده\u200cسازی '
                                'قبل از احراز هویت وجود دارد که به دلیل حذف چک محدوده توسط برخی کامپایلرهای '
                                'بهینه\u200cساز و دسترسی نادرست به مدیر حافظه هنگام غیرفعال بودن فشرده\u200cسازی رخ '
                                'می\u200cدهد. یک مهاجم محلی می\u200cتواند از این طریق امتیازات خود را افزایش دهد. '
                                '(CVE-2016-10012)\n'
                                '\n'
                                '- آسیب\u200cپذیری محرومیت از سرویس (DoS) در sshd هنگام پردازش پیام\u200cهای KEXINIT '
                                'وجود دارد. یک مهاجم از راه دور و بدون احراز هویت می\u200cتواند با ارسال پیام\u200cهای '
                                'متعدد KEXINIT، تا ۱۲۸ مگابایت حافظه برای هر اتصال مصرف کند.\n'
                                '\n'
                                '- آسیب\u200cپذیری در sshd به دلیل اعتبارسنجی نادرست محدوده\u200cهای آدرس توسط دستورات '
                                'AllowUser و DenyUsers هنگام بارگذاری پیکربندی وجود دارد. یک مهاجم محلی می\u200cتواند '
                                'با استفاده از یک محدوده CIDR نامعتبر به بخش\u200cهای محدود دسترسی پیدا کند.\n'
                                '\n'
                                'توجه داشته باشید که Nessus این مشکلات را تست نکرده و صرفاً به نسخه اعلام\u200cشده '
                                'توسط برنامه اکتفا کرده است.\u202c',
                 'solution': '\u202bنسخه OpenSSH را به 7.4 یا بالاتر ارتقا دهید.\u202c',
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
                 'synopsis': '\u202bسرور SSH در هاست راه دور به چندین آسیب\u200cپذیری دچار است.\u202c',
                 'vuln_publication_date': '2016/12/19',
                 'plugin_output': '\u202b  Version source    : SSH-2.0-OpenSSH_6.6\n'
                                  '  Installed version : 6.6\n'
                                  '  Fixed version     : 7.4\u202c',
                 'cve': ['CVE-2016-10009', 'CVE-2016-10010', 'CVE-2016-10011', 'CVE-2016-10012', 'CVE-2016-10708'],
                 'bid': ['94968', '94972', '94975', '94977'],
                 'see_also': ['http://www.openssh.com/txt/release-7.4']},
    '35291': {   'pluginName': 'SSL Certificate Signed Using Weak Hashing Algorithm',
                 'description': '\u202bخدمت راه دور از یک زنجیره گواهینامه SSL استفاده می\u200cکند که با الگوریتم هش '
                                'ضعیف (مانند MD2، MD4، MD5 یا SHA1) امضا شده است. این الگوریتم\u200cهای امضا به حملات '
                                'برخورد (collision attacks) آسیب\u200cپذیر هستند. یک مهاجم می\u200cتواند از این '
                                'آسیب\u200cپذیری استفاده کرده و گواهینامه\u200cای با همان امضای دیجیتال تولید کند و '
                                'خود را به عنوان سرویس آسیب\u200cدیده جا بزند.\n'
                                '\n'
                                'توجه داشته باشید که این افزونه تمام زنجیره\u200cهای گواهینامه SSL امضا شده با SHA-1 '
                                'که بعد از 1 ژانویه 2017 منقضی می\u200cشوند را به عنوان آسیب\u200cپذیر گزارش '
                                'می\u200cکند. این مطابق با روند حذف تدریجی الگوریتم هش SHA-1 توسط گوگل است.\n'
                                '\n'
                                'گواهینامه\u200cهایی که در پایگاه داده CA مربوط به Nessus (known_CA.inc) قرار دارند، '
                                'نادیده گرفته شده\u200cاند.\u202c',
                 'solution': '\u202bبا مرکز صدور گواهینامه تماس گرفته و درخواست صدور مجدد گواهینامه SSL با الگوریتم هش '
                             'قوی\u200cتر کنید.\u202c',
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
                 'synopsis': '\u202bیک گواهینامه SSL در زنجیره گواهینامه با الگوریتم هش ضعیف امضا شده است.\u202c',
                 'vuln_publication_date': '2004/08/18',
                 'cve': ['CVE-2004-2761', 'CVE-2005-4900'],
                 'bid': ['11849', '33065'],
                 'cwe': '310',
                 'see_also': [   'https://tools.ietf.org/html/rfc3279',
                                 'http://www.nessus.org/u?9bb87bf2',
                                 'http://www.nessus.org/u?e120eea1',
                                 'http://www.nessus.org/u?5d894816',
                                 'http://www.nessus.org/u?51db68aa',
                                 'http://www.nessus.org/u?9dc7bfba'],
                 'plugin_output': '\u202bگواهینامه\u200cهای زیر بخشی از زنجیره گواهینامه ارسال شده توسط هاست راه دور '
                                  'بوده\u200cاند، اما حاوی هش\u200cهایی هستند که ضعیف محسوب می\u200cشوند.\n'
                                  '\n'
                                  'Subject             : CN=SSL_Self_Signed_Fallback\n'
                                  'Signature Algorithm : SHA-1 With RSA Encryption\n'
                                  'Valid From          : May 07 07:13:59 2025 GMT\n'
                                  'Valid To            : May 07 07:13:59 2055 GMT\n'
                                  'Raw PEM certificate : \n'
                                  '-----BEGIN CERTIFICATE-----\n'
                                  'MIIDADCCAeigAwIBAgIQP+kqXuZHf7FJJIl/Gt/jBzANBgkqhkiG9w0BAQUFADA7MTkwNwYDVQQDHjAAUwBTAEwAXwBTAGUAbABmAF8AUwBpAGcAbgBlAGQAXwBGAGEAbABsAGIAYQBjAGswIBcNMjUwNTA3MDcxMzU5WhgPMjA1NTA1MDcwNzEzNTlaMDsxOTA3BgNVBAMeMABTAFMATABfAFMAZQBsAGYAXwBTAGkAZwBuAGUAZABfAEYAYQBsAGwAYgBhAGMAazCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMUciNdyTC3ZPR2W7yKdnxGKoGUaIkpXU4xubw6XLQPm3X5C3bAvUaszm+jwR8AvJ2r2MH2xLsDZaMhczmDpWH6woH3yYrk0cbU66QqNfb6brK/WewKZdO4OvvSi9z2mqaagd6VctaM8HHGMMisccPGaL+8aJMOU1QKR67dFMgGgkXbAeTG68p1TWDRUdQb5IeBA8FSeX8iujQpB2MJWY48uDhCPD+2QWmihQWFqxjC7JYftK24oWxdtmI8RWOY0uHXtWp/yoaQLtX35Tnc3kwCyNlZBO1Up3H1dxMlPQb2sma1/RFgomYR6g2LnQjSx/GcC91POpWpgnODNlOwZzg0CAwEAATANBgkqhkiG9w0BAQUFAAOCAQEAp51716ym5YICIAf3z3DsV+WoFXmSnqtw4543yttQSUb60hdq4x2gn2WzOBXqeWrDhRieT2GcBNQfXf4OsIsoPa6z1H5rKLM2VGZ6W2x6xMx797Uys1BKyPS/8R+6Pg/nTbDB0xFzpUrxjvw8zSZJutdoI7nvJwEX12g5gwi24trvJYNtXn8s017xKsSYLMsvsCnVqu0oO1jN2XSILehb5NZuc5FV0vXCscaVVxsUCXa8ju2a1vug8FzjkKnm99xUy1TsPZ/HhIoQu5oLvHYIHqVPahmFFnmux1XI182TKb/V5r4rtvE+76/n3qE7emCvfoU0gWrxFmZL3R48M/gzBQ==\n'
                                  '-----END CERTIFICATE-----\u202c'},
    '57582': {   'pluginName': 'SSL Self-Signed Certificate',
                 'description': '\u202bزنجیره گواهی X.509 این سرویس توسط یک مرجع صدور گواهی معتبر امضا نشده است. اگر '
                                'میزبان راه دور یک سرویس عمومی و در محیط تولید باشد، این موضوع باعث می\u200cشود '
                                'استفاده از SSL بی\u200cفایده شود، چرا که هر کسی می\u200cتواند حمله مرد میانی (MITM) '
                                'علیه میزبان راه دور انجام دهد.\n'
                                '\n'
                                'توجه داشته باشید که این پلاگین زنجیره\u200cهایی که به گواهی\u200cهایی ختم '
                                'می\u200cشوند که خودامضا نیستند اما توسط یک مرجع صدور گواهی ناشناخته امضا شده\u200cاند '
                                'را بررسی نمی\u200cکند.\u202c',
                 'solution': '\u202bیک گواهی SSL معتبر برای این سرویس خریداری یا تولید کنید.\u202c',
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
                 'synopsis': '\u202bزنجیره گواهی SSL این سرویس با یک گواهی خودامضا و ناشناخته به پایان '
                             'می\u200cرسد.\u202c',
                 'plugin_output': '\u202bگواهی زیر در رأس زنجیره گواهی ارسال\u200cشده توسط میزبان راه دور یافت شد، اما '
                                  'خودامضا است و در لیست مراجع صدور گواهی شناخته شده نیست:\n'
                                  '\n'
                                  '|-Subject : CN=CA/DC=VCWan/DC=Local/C=US/ST=California/O=VCWan.tamin.org/OU=VMware '
                                  'Engineering\u202c'},
    '51192': {   'pluginName': 'SSL Certificate Cannot Be Trusted',
                 'description': '\u202bگواهی X.509 سرور قابل اعتماد نیست. این وضعیت ممکن است به سه صورت رخ دهد که '
                                'زنجیره اعتماد در آنها شکسته می\u200cشود:\n'
                                '\n'
                                '- اول، رأس زنجیره گواهی ارسال شده توسط سرور ممکن است از یک مرجع صدور گواهی عمومی '
                                'شناخته شده منشعب نشده باشد. این موضوع می\u200cتواند زمانی اتفاق بیفتد که رأس زنجیره '
                                'یک گواهی خودامضا و ناشناخته باشد یا گواهی\u200cهای واسطه\u200cای که رأس زنجیره را به '
                                'یک مرجع صدور گواهی شناخته شده متصل کنند، وجود نداشته باشند.\n'
                                '\n'
                                '- دوم، زنجیره گواهی ممکن است حاوی گواهی باشد که در زمان اسکن معتبر نباشد؛ یعنی یا قبل '
                                'از تاریخ شروع اعتبار (notBefore) باشد یا بعد از تاریخ پایان اعتبار (notAfter).\n'
                                '\n'
                                '- سوم، زنجیره گواهی ممکن است شامل امضایی باشد که با اطلاعات گواهی مطابقت ندارد یا '
                                'قابل تأیید نیست. امضاهای نادرست با گرفتن گواهی مجدداً امضا شده توسط صادرکننده قابل '
                                'اصلاح هستند. امضاهایی که قابل تأیید نیستند به دلیل استفاده صادرکننده از الگوریتم '
                                'امضایی است که Nessus آن را پشتیبانی یا شناسایی نمی\u200cکند.\n'
                                '\n'
                                'اگر میزبان راه دور یک میزبان عمومی در محیط تولید باشد، هرگونه شکستی در زنجیره، تأیید '
                                'اصالت و هویت سرور وب توسط کاربران را دشوارتر می\u200cکند و احتمال حملات مرد میانی را '
                                'افزایش می\u200cدهد.\u202c',
                 'solution': '\u202bیک گواهی SSL معتبر برای این سرویس خریداری یا تولید کنید.\u202c',
                 'severity': '2',
                 'risk_factor': 'Medium',
                 'cvss_base_score': '6.4',
                 'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:N',
                 'cvss3_base_score': '6.5',
                 'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
                 'plugin_type': 'remote',
                 'plugin_publication_date': '2010/12/15',
                 'plugin_modification_date': '2020/04/27',
                 'synopsis': '\u202bگواهی SSL این سرویس قابل اعتماد نیست.\u202c',
                 'plugin_output': '\u202bگواهی زیر در رأس زنجیره گواهی ارسال\u200cشده توسط میزبان راه دور یافت شد، اما '
                                  'توسط یک مرجع صدور گواهی ناشناس امضا شده است:\n'
                                  '\n'
                                  '|-Subject : C=US/ST=California/L=Palo Alto/O=VMware/OU=VMware '
                                  'Engineering/CN=esx2.shroudehen.org/E=vmca@vmware.com\n'
                                  '|-Issuer  : CN=CA/DC=VCWan/DC=Local/C=US/ST=California/O=VCWan.tamin.org/OU=VMware '
                                  'Engineering\u202c'},
    '192466': {   'pluginName': 'VMware ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0020)',
                  'description': '\u202bمیزبان راه دور VMware ESXi نسخه 6.5، 6.7 یا 7.0 است و تحت تأثیر چندین '
                                 'آسیب\u200cپذیری قرار دارد، به شرح زیر:\n'
                                 '\n'
                                 '- نسل\u200cهای 6 تا 8 پردازنده\u200cهای Intel تحت تأثیر نوع جدیدی از آسیب\u200cپذیری '
                                 'Spectre هستند که می\u200cتواند تدابیر retpoline در کرنل را دور زده و داده\u200cهای '
                                 'دلخواه را افشا کند. مهاجم با دسترسی کاربر غیرمجاز می\u200cتواند دستورهای بازگشت را '
                                 'ربوده و اجرای کد حدس\u200cزده دلخواه را در شرایط خاص وابسته به ریزمعماری انجام دهد. '
                                 '(CVE-2022-29901)\n'
                                 '\n'
                                 '- اشتراک\u200cگذاری غیرشفاف اهداف شاخص بازگشت بین کانتکست\u200cها در برخی '
                                 'پردازنده\u200cهای Intel(R) ممکن است به کاربر مجاز اجازه دهد از طریق دسترسی محلی '
                                 'افشای اطلاعات انجام دهد. (CVE-2022-26373)\n'
                                 '\n'
                                 '- مستعارها در پیش\u200cبینی شاخه ممکن است باعث شود برخی پردازنده\u200cهای AMD شاخه '
                                 'اشتباهی را پیش\u200cبینی کنند که ممکن است به افشای اطلاعات منجر شود. '
                                 '(CVE-2022-23825)\n'
                                 '\n'
                                 'توجه داشته باشید Nessus این موارد را تست نکرده و صرفاً به نسخه اعلام شده توسط برنامه '
                                 'اعتماد کرده است.\u202c',
                  'solution': '\u202bپچ یا راه\u200cحل مناسب ارائه شده در توصیه\u200cنامه فروشنده را اعمال کنید.\u202c',
                  'severity': '2',
                  'risk_factor': 'Medium',
                  'cvss_base_score': '6.8',
                  'cvss_vector': 'CVSS2#AV:N/AC:L/Au:S/C:C/I:N/A:N',
                  'cvss3_base_score': '6.5',
                  'cvss3_vector': 'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',
                  'plugin_type': 'remote',
                  'plugin_publication_date': '2024/03/22',
                  'plugin_modification_date': '2024/03/25',
                  'synopsis': '\u202bمیزبان راه دور VMware ESXi تحت تأثیر چندین آسیب\u200cپذیری است.\u202c',
                  'plugin_output': '\u202bESXi version    : 6.7\n'
                                   'Installed build : 18828794\n'
                                   'Fixed build     : 19997733\u202c',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0020.html',
                  'exploit_available': 'false',
                  'exploitability_ease': 'No known exploits are available',
                  'vmsa': '2022-0020',
                  'cea-id': 'CEA-2022-0026',
                  'vuln_publication_date': '2022/07/12',
                  'xref': ['VMSA:2022-0020', 'CEA-ID:CEA-2022-0026']},
    '11138': {   'pluginName': 'Citrix Published Applications Remote Enumeration',
                 'description': '\u202bامکان دارد یک مهاجم از راه دور بتواند برنامه\u200cهای منتشر شده که روی سرور '
                                'Citrix آسیب\u200cپذیر مجاز هستند را فهرست کند.\u202c',
                 'solution': '\u202bبرای نکات امنیتی مرتبط با این سرویس، به توصیه\u200cنامه\u200cهای مرجع شده مراجعه '
                             'کنید.\u202c',
                 'severity': '2',
                 'risk_factor': 'Medium',
                 'cvss_base_score': '5.0',
                 'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:N',
                 'cvss_temporal_score': '3.7',
                 'cvss_temporal_vector': 'CVSS2#E:U/RL:OF/RC:C',
                 'plugin_type': 'remote',
                 'plugin_publication_date': '2002/10/09',
                 'plugin_modification_date': '2020/12/22',
                 'synopsis': '\u202bسرویس راه دور Citrix تحت تأثیر آسیب\u200cپذیری افشای اطلاعات است.\u202c',
                 'exploit_available': 'true',
                 'exploitability_ease': 'No exploit is required',
                 'script_version': '1.26',
                 'see_also': 'https://packetstormsecurity.com/files/29932/hackingcitrix.txt.html\n'
                             'https://seclists.org/bugtraq/2002/Sep/292'},
    '162529': {   'pluginName': 'SMB NULL Session Authentication (Domain Controller)',
                  'description': '\u202bمیزبان راه دور در حال اجرای پروتکل SMB است. امکان ورود به pipe های netlogon، '
                                 'lsarpc یا samr با استفاده از جلسه NULL (بدون نام کاربری یا رمز عبور) وجود دارد.\n'
                                 '\n'
                                 'با توجه به پیکربندی، ممکن است مهاجم از راه دور و بدون احراز هویت بتواند از این '
                                 'آسیب\u200cپذیری برای کسب اطلاعات در مورد میزبان راه دور استفاده کند.\u202c',
                  'solution': '\u202bلطفاً با فروشنده محصول تماس بگیرید تا راه\u200cحل\u200cهای پیشنهادی را دریافت '
                              'کنید.\u202c',
                  'severity': '0',
                  'risk_factor': 'None',
                  'plugin_type': 'remote',
                  'plugin_publication_date': '2022/06/24',
                  'plugin_modification_date': '2022/06/24',
                  'synopsis': '\u202bامکان ورود به میزبان ویندوز راه دور با استفاده از جلسه NULL وجود دارد.\u202c',
                  'plugin_output': '\u202bامکان اتصال به pipeهای زیر وجود داشت:\n'
                                   '  - netlogon\n'
                                   '  - lsarpc\n'
                                   '  - samr\n'
                                   '\u202c'},
    '104743': {   'pluginName': 'TLS Version 1.0 Protocol Detection',
                  'description': '\u202bسرویس راه دور اتصالات رمزنگاری شده با استفاده از TLS نسخه 1.0 را '
                                 'می\u200cپذیرد. TLS 1.0 دارای تعدادی اشکال رمزنگاری است. پیاده\u200cسازی\u200cهای '
                                 'مدرن TLS 1.0 برخی از این مشکلات را کاهش داده\u200cاند، اما نسخه\u200cهای جدیدتر TLS '
                                 'مانند 1.2 و 1.3 برای مقابله با این اشکالات طراحی شده\u200cاند و باید هر زمان ممکن '
                                 'استفاده شوند.\n'
                                 '\n'
                                 'از 31 مارس 2020، نقاط پایانی که TLS 1.2 یا بالاتر را فعال نکرده\u200cاند، دیگر '
                                 'به\u200cدرستی با مرورگرهای اصلی و فروشندگان بزرگ کار نخواهند کرد.\n'
                                 '\n'
                                 'استاندارد PCI DSS نسخه 3.2 الزامی می\u200cکند که TLS 1.0 به طور کامل تا 30 ژوئن 2018 '
                                 'غیرفعال شود، به جز ترمینال\u200cهای POS POI (و نقاط پایان SSL/TLS که به آن\u200cها '
                                 'متصل می\u200cشوند) که بتوان تأیید کرد در برابر هیچ آسیب\u200cپذیری '
                                 'شناخته\u200cشده\u200cای آسیب\u200cپذیر نیستند.\u202c',
                  'solution': '\u202bپشتیبانی از TLS 1.2 و 1.3 را فعال کنید و پشتیبانی از TLS 1.0 را غیرفعال '
                              'نمایید.\u202c',
                  'severity': '2',
                  'risk_factor': 'Medium',
                  'cvss_base_score': '6.1',
                  'cvss_vector': 'CVSS2#AV:N/AC:H/Au:N/C:C/I:P/A:N',
                  'cvss3_base_score': '6.5',
                  'cvss3_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N',
                  'plugin_type': 'remote',
                  'plugin_publication_date': '2017/11/22',
                  'plugin_modification_date': '2023/04/19',
                  'synopsis': '\u202bسرویس راه دور ترافیک را با استفاده از نسخه قدیمی TLS رمزنگاری می\u200cکند.\u202c',
                  'plugin_output': '\u202bTLSv1 فعال است و سرور حداقل یک الگوریتم رمزنگاری پشتیبانی می\u200cکند.\u202c',
                  'script_version': '1.10',
                  'see_also': 'https://tools.ietf.org/html/draft-ietf-tls-oldversions-deprecate-00',
                  'xref': 'CWE:327'},
    '157288': {   'pluginName': 'TLS Version 1.1 Deprecated Protocol',
                  'description': '\u202bسرویس راه دور اتصالات رمزنگاری شده با استفاده از TLS 1.1 را می\u200cپذیرد. TLS '
                                 '1.1 از الگوریتم\u200cهای رمزنگاری جدید و توصیه\u200cشده پشتیبانی نمی\u200cکند. '
                                 'الگوریتم\u200cهایی که رمزنگاری را پیش از محاسبه MAC انجام می\u200cدهند و '
                                 'حالت\u200cهای رمزنگاری احراز هویت\u200cشده مانند GCM با TLS 1.1 قابل استفاده '
                                 'نیستند.\n'
                                 '\n'
                                 'از تاریخ 31 مارس 2020، نقاط پایانی که از TLS 1.2 یا بالاتر پشتیبانی نمی\u200cکنند، '
                                 'دیگر به\u200cدرستی با مرورگرها و فروشندگان بزرگ کار نخواهند کرد.\u202c',
                  'solution': '\u202bپشتیبانی از TLS 1.2 و/یا 1.3 را فعال و پشتیبانی از TLS 1.1 را غیرفعال '
                              'نمایید.\u202c',
                  'severity': '2',
                  'risk_factor': 'Medium',
                  'cvss_base_score': '6.1',
                  'cvss_vector': 'CVSS2#AV:N/AC:H/Au:N/C:C/I:P/A:N',
                  'cvss3_base_score': '6.5',
                  'cvss3_vector': 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N',
                  'plugin_type': 'remote',
                  'plugin_publication_date': '2022/04/04',
                  'plugin_modification_date': '2024/05/14',
                  'synopsis': '\u202bسرویس راه دور ترافیک را با استفاده از نسخه قدیمی TLS رمزنگاری می\u200cکند.\u202c',
                  'plugin_output': '\u202bTLSv1.1 فعال است و سرور حداقل یک الگوریتم رمزنگاری را پشتیبانی '
                                   'می\u200cکند.\u202c',
                  'script_version': '1.4',
                  'see_also': 'https://datatracker.ietf.org/doc/html/rfc8996, http://www.nessus.org/u?c8ae820d',
                  'xref': 'CWE:327'},
    '45411': {   'pluginName': 'SSL Certificate with Wrong Hostname',
                 'description': '\u202bفیلد commonName (CN) در گواهی SSL ارائه\u200cشده برای این سرویس مربوط به ماشین '
                                'دیگری است.\u202c',
                 'solution': '\u202bیک گواهی SSL معتبر برای این سرویس تهیه یا ایجاد کنید که hostname صحیح را شامل '
                             'شود.\u202c',
                 'severity': '2',
                 'risk_factor': 'Medium',
                 'cvss_base_score': '5.0',
                 'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:P/A:N',
                 'cvss3_base_score': '5.3',
                 'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
                 'plugin_type': 'remote',
                 'plugin_publication_date': '2010/04/03',
                 'plugin_modification_date': '2020/04/27',
                 'synopsis': '\u202bگواهی SSL برای این سرویس متعلق به یک hostname متفاوت است.\u202c',
                 'plugin_output': '\u202bشناسه\u200cهایی که Nessus شناسایی کرده:\n'
                                  '\n'
                                  '  182.16.142.9\n'
                                  '  182.16.142.9\n'
                                  '\n'
                                  'Common Name در گواهی:\n'
                                  '\n'
                                  '  ShobAD1.ShRoudehen.org\u202c',
                 'script_version': '1.20'},
    '10539': {   'pluginName': 'DNS Server Recursive Query Cache Poisoning Weakness',
                 'description': '\u202bامکان دارد سرور DNS راه دور، به درخواست\u200cهایی برای نام\u200cهای دامنهٔ شخص '
                                'ثالث پاسخ دهد.\n'
                                '\n'
                                'اگر این سرور DNS داخلی شما باشد، مسیر حمله ممکن است فقط به کارکنان یا مهمانان (در '
                                'صورت داشتن دسترسی) محدود شود.\n'
                                '\n'
                                'اگر این سرور DNS عمومی باشد، امکان استفاده از آن برای resolve کردن دامنه\u200cهایی '
                                'نظیر www.nessus.org برای هر کاربری وجود دارد.\n'
                                'این موضوع اجازه می\u200cدهد مهاجمین حملات cache poisoning را علیه این سرور DNS انجام '
                                'دهند.\n'
                                '\n'
                                'در صورت پشتیبانی این میزبان از recursive query از طریق UDP، ممکن است از آن برای حملات '
                                'منع سرویس (DoS) به عنوان واسطه استفاده شود.\u202c',
                 'solution': '\u202bمحدودسازی پرس\u200cوجوهای بازگشتی فقط به میزبان\u200cهایی که باید از این سرور DNS '
                             'استفاده کنند (مانند میزبان\u200cهای LAN).\n'
                             '\n'
                             'در BIND 8 می\u200cتوانید از دستور `allow-recursion` در بخش `options` فایل named.conf '
                             'استفاده کنید.\n'
                             'در BIND 9، ابتدا یک گروه از آدرس\u200cهای داخلی را با `acl` تعریف کرده و سپس در بلوک '
                             'options بنویسید:\n'
                             '`allow-recursion { hosts_defined_in_acl };`\n'
                             '\n'
                             'اگر از نرم\u200cافزار DNS دیگری استفاده می\u200cکنید، به مستندات آن مراجعه کنید.\u202c',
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
                 'synopsis': '\u202bسرور DNS راه دور اجازه اجرای query بازگشتی از سمت میزبان اسکن را '
                             'می\u200cدهد.\u202c',
                 'plugin_output': '',
                 'script_version': '1.48',
                 'see_also': 'http://www.nessus.org/u?c4dcf24a',
                 'xref': 'CERT-CC:CA-1997-22',
                 'cve': 'CVE-1999-0024',
                 'bid': ['136', '678'],
                 'cpe': 'cpe:/a:isc:bind'},
    'idididid1': {'pluginName': '', 'description': '', 'solution': '', 'see_also': ''}}

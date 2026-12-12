#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Persian Nessus vulnerability knowledge base."""

vulns_rus = {   '57608': {   'pluginName': 'SMB Service بدون نیاز به امضای پیام',
                 'description': 'در میزبان\u200cها، سرویس SMB نیازی به امضای پیام\u200cها ندارد. مهاجم راه دور، بدون '
                                'احراز هویت، می\u200cتواند از این مورد برای انجام حملات نوع "مرد میانی" روی سرور SMB '
                                'استفاده کند. همچنین این میزبان\u200cها می\u200cتوانند در حملات NTLM/SMB Relay مورد '
                                'استفاده قرار گیرند.',
                 'solution': 'فعال\u200cسازی امضای اجباری پیام\u200cهای SMB در تنظیمات میزبان. در ویندوز، این مورد در '
                             'تنظیمات policy با عنوان «Microsoft network server: Digitally sign communications '
                             '(always)» قابل یافت است. در Samba این پارامتر «server signing» نام دارد.',
                 'see_also': 'https://support.microsoft.com/en-us/help/887429/overview-of-server-message-block-signing\n'
                             'https://docs.microsoft.com/en-us/previous-versions/orphan-topics/ws.11/cc731957(v=ws.11)?redirectedfrom=MSDN\n'
                             'https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc786681(v=ws.10)?redirectedfrom=MSDN\n'
                             'https://www.samba.org/samba/docs/current/man-html/smb.conf.5.html\n'
                             'https://library.netapp.com/ecmdocs/ECMP1196993/html/GUID-084BBC00-EBD4-4899-AD85-9628368D3AF2.html'},
    '58453': {   'pluginName': 'پیکربندی ناامن سرویس Remote Desktop',
                 'description': 'سرویس\u200cهای Remote Desktop بدون احراز هویت سطح شبکه (NLA) پیکربندی شده\u200cاند. '
                                'NLA از پروتکل CredSSP برای انجام احراز هویت قوی سرور با استفاده از TLS/SSL یا '
                                'Kerberos استفاده می\u200cکند، که از حملات نوع "مرد میانی" جلوگیری می\u200cکند. همچنین '
                                'NLA با احراز هویت کاربر پیش از برقراری کامل ارتباط RDP، از سیستم از کاربران و '
                                'نرم\u200cافزارهای مخرب محافظت می\u200cکند.',
                 'solution': 'فعال\u200cسازی احراز هویت سطح شبکه (NLA) روی سرور RDP. این گزینه معمولاً در بخش «Remote» '
                             'از تنظیمات «System» در ویندوز در دسترس است.',
                 'see_also': 'https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc732713(v=ws.11)'},
    '20007': {   'pluginName': 'استفاده از نسخه\u200cهای آسیب\u200cپذیر SSL',
                 'severity': '2',
                 'description': 'در میزبان از SSL 2.0 و/یا SSL 3.0 استفاده می\u200cشود. این نسخه\u200cهای SSL دارای '
                                'آسیب\u200cپذیری هستند. مهاجم می\u200cتواند از این ضعف\u200cها برای انجام حملات "مرد '
                                'میانی" یا رمزگشایی تبادل داده بین سرویس آسیب\u200cپذیر و مشتریان استفاده کند.',
                 'solution': 'توصیه می\u200cشود SSL 2.0 و 3.0 غیرفعال شوند. به جای آن از TLS 1.2 (با cipher suite های '
                             'تأیید شده) یا بالاتر استفاده گردد.',
                 'see_also': 'https://www.schneier.com/academic/paperfiles/paper-ssl.pdf\n'
                             'https://www.openssl.org/~bodo/ssl-poodle.pdf'},
    'ssl_weak': {   'pluginName': 'استفاده از پروتکل TLS و/یا SSL ناامن',
                    'severity': '1',
                    'description': 'میزبان از cipher های ضعیف در SSL استفاده می\u200cکند. استفاده از پروتکل\u200cهای '
                                   'رمزنگاری قدیمی و ناامن امکان انجام حملاتی مانند POODLE، Lucky13، SWEET32 و/یا '
                                   'رمزگشایی ترافیک را به مهاجم می\u200cدهد.',
                    'solution': 'به\u200cروزرسانی پروتکل رمزنگاری به TLS 1.2 یا بالاتر. حذف استفاده از cipher های ضعیف '
                                '(مانند 3DES، RC4). استفاده از cipher های امن مانند AES-GCM برای ارتباط.'},
    'ssl_wrong': {   'pluginName': 'استفاده از گواهی\u200cنامه SSL ناامن',
                     'severity': '1',
                     'description': 'برای برقراری اتصال امن، سرویس از گواهی\u200cنامه SSL ناامن استفاده می\u200cکند: '
                                    'گواهی\u200cنامه با تاریخ انقضای گذشته، پیکربندی نادرست و/یا صادر شده توسط CA '
                                    'نامعتبر.',
                     'solution': 'استفاده از گواهی\u200cنامه\u200cهای امن: صادر شده توسط CA معتبر؛ با طول کلید قوی '
                                 'رمزنگاری (RSA حداقل 2048 بیت، AES حداقل 256 بیت)؛ گواهی\u200cنامه معتبر باشد (منقضی '
                                 'نشده باشد)؛ امضاشده با تابع هش امن (مانند SHA-256)؛ فیلد CN با آدرس سرویسی که '
                                 'گواهی\u200cنامه روی آن نصب است مطابقت داشته باشد.'},
    '18405': {   'pluginName': 'پیکربندی ناامن RDP',
                 'description': 'پروتکل RDP روی سرور راه دور به حملات نوع "مرد میانی" حساس است. کلاینت RDP تلاشی برای '
                                'تأیید هویت سرور هنگام تنظیم رمزنگاری نمی\u200cکند. چنین حمله\u200cای به مهاجم امکان '
                                'دستیابی به هرگونه اطلاعات محرمانه، از جمله اطلاعات احراز هویت را می\u200cدهد.',
                 'solution': 'توصیه می\u200cشود از SSL به عنوان لایه انتقال برای این سرویس استفاده شود، در صورت '
                             'پشتیبانی. یا گزینه «Allow connections only from computers running Remote Desktop with '
                             'Network Level Authentication» فعال گردد، در صورت وجود.',
                 'see_also': 'https://techcommunity.microsoft.com/t5/enterprise-mobility-security/configuring-terminal-servers-for-server-authentication-to/ba-p/246602\n'
                             'https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2003/cc782610(v=ws.10)?redirectedfrom=MSDN'},
    '57690': {   'pluginName': 'استفاده از رمزنگاری ضعیف در RDP',
                 'description': 'سرویس Remote Desktop به گونه\u200cای پیکربندی نشده که از رمزنگاری قوی استفاده کند. '
                                'استفاده از رمزنگاری ضعیف می\u200cتواند امکان شنود پیام\u200cها و مشاهده '
                                'فعالیت\u200cهایی مانند فشردن کلیدها یا مشاهده صفحه را برای مهاجم فراهم کند.',
                 'solution': 'تغییر سطح رمزنگاری در RDP به یکی از گزینه\u200cها: 3. High؛ 4. FIPS Compliant.'},
    '97861': {   'pluginName': 'پیکربندی ناامن NTP',
                 'description': 'حالت ۶ در NTP اجازه اجرای حملات DoS تقویتی (NTP Amplification) را می\u200cدهد. '
                                'بررسی\u200cها نشان داده\u200cاند که این میزبان می\u200cتواند برای حملات NTP '
                                'Amplification علیه سایر میزبان\u200cها مورد سوء استفاده قرار گیرد. این موضوع ممکن است '
                                'منجر به قطع سرویس میزبان قربانی شود و NTP سرور به ابزار حمله تبدیل شود.',
                 'solution': 'محدود کردن پردازش درخواست\u200cهای NTP mode 6 در سرویس NTP میزبان.',
                 'see_also': 'https://ntpscan.shadowserver.org'},
    '90317': {   'pluginName': 'استفاده از الگوریتم\u200cهای ضعیف در SSH',
                 'description': 'در SSH Server از الگوریتم\u200cهای رمزنگاری ضعیف مانند Arcfour استفاده می\u200cشود یا '
                                'اصلاً رمزنگاری قوی در نظر گرفته نشده است.',
                 'solution': 'توصیه می\u200cشود از الگوریتم\u200cهای رمزنگاری قوی در SSH استفاده گردد (برای مثال، '
                             'ECDSA با طول کلید 512).'},
    '108797': {   'pluginName': 'نسخه پشتیبانی\u200cنشده از ویندوز',
                  'description': 'در میزبان\u200cها از نسخه\u200cای از ویندوز استفاده می\u200cشود که دیگر توسط '
                                 'تولیدکننده پشتیبانی نمی\u200cشود. این بدان معناست که هیچ وصله امنیتی جدیدی برای این '
                                 'نسخه ارائه نخواهد شد و سیستم به تدریج در برابر آسیب\u200cپذیری\u200cهای جدیدتر '
                                 'آسیب\u200cپذیرتر خواهد شد.',
                  'solution': 'ویندوز را به نسخه\u200cای که هنوز پشتیبانی می\u200cشود به\u200cروزرسانی کنید. در صورت '
                              'عدم امکان به\u200cروزرسانی، میزبان را از شبکه تولید جدا نمایید.'},
    '41028': {   'pluginName': 'Community Name پیش\u200cفرض (public) در SNMP',
                 'description': 'قابلیت اتصال به SNMP با استفاده از نام جامعه (community) پیش\u200cفرض (public) فراهم '
                                'است. مهاجم می\u200cتواند از این مورد برای دسترسی به اطلاعات بیشتر درباره میزبان یا '
                                'حتی تغییر پیکربندی آن (در صورت مجاز بودن) استفاده کند.',
                 'solution': 'غیرفعال کردن SNMP در میزبان، در صورتی که مورد استفاده نیست. یا فیلتر کردن بسته\u200cهای '
                             'UDP ورودی به این پورت، یا تغییر نام جامعه پیش\u200cفرض.'},
    '126263': {   'pluginName': 'آسیب\u200cپذیری سرریز بافر در SolarWinds Dameware Mini Remote Control',
                  'description': 'برنامه SolarWinds Dameware Mini Remote Control نصب\u200cشده روی میزبان راه دور دارای '
                                 'آسیب\u200cپذیری سرریز بافر است، به دلیل عدم اعتبارسنجی صحیح داده\u200cهای ورودی '
                                 'کاربر. مهاجم غیرمجاز از راه دور می\u200cتواند با بهره\u200cبرداری از این ضعف باعث '
                                 'ایجاد وضعیت "عدم سرویس\u200cدهی" شود.',
                  'solution': 'به\u200cروزرسانی SolarWinds Dameware Mini Remote Control به نسخه\u200cای پایدار که فاقد '
                              'این آسیب\u200cپذیری باشد.',
                  'see_also': 'https://support.solarwinds.com/SuccessCenter/s/article/Dameware-Mini-Remote-Control-12-1-0-Hotfix-2-Release-Notes?language=en_US'},
    '76474': {   'pluginName': 'Reflection DDoS در SNMP با درخواست GETBULK',
                 'description': 'سرویس SNMP از راه دور به درخواست GETBULK با مقدار زیاد «max-repetitions» '
                                'پاسخ\u200cهایی با حجم بالا ارسال می\u200cکند. مهاجم می\u200cتواند از این سرویس برای '
                                'انجام حمله DDoS بازتابی به یک میزبان دلخواه استفاده کند.',
                 'solution': 'غیرفعال\u200cسازی سرویس SNMP روی میزبان، در صورت عدم نیاز. یا محدودسازی و نظارت بر '
                             'دسترسی به این سرویس.',
                 'see_also': 'https://www.darkreading.com/attacks-breaches/snmp-ddos-attacks-spike/d/d-id/1269149\n'
                             'https://www.akamai.com/us/en/multimedia/documents/state-of-the-internet/snmp-reflector-attacks-threat-advisory.pdf'},
    '11213': {   'pluginName': 'HTTP Methods TRACE / TRACK فعال هستند',
                 'severity': '1',
                 'description': 'وب\u200cسرور راه دور از متدهای TRACE و/یا TRACK پشتیبانی می\u200cکند. این متدهای HTTP '
                                'برای اشکال\u200cزدایی استفاده می\u200cشوند و مهاجم می\u200cتواند از آن\u200cها برای '
                                'دریافت اطلاعات اضافی از سرور استفاده کند.',
                 'solution': 'توصیه می\u200cشود این متدها غیرفعال شوند.',
                 'see_also': 'https://www.cgisecurity.com/whitehat-mirror/WH-WhitePaper_XST_ebook.pdf'},
    '136929': {   'pluginName': 'XSS در نسخه\u200cهای JQuery بین 1.2 تا 3.5.0',
                  'description': 'در میزبان، نسخه\u200cای از JQuery نصب شده که دارای آسیب\u200cپذیری XSS است. این '
                                 'ضعف\u200cها امکان اجرای حملات XSS را فراهم می\u200cکنند.',
                  'solution': 'به\u200cروزرسانی JQuery به آخرین نسخه پایدار.',
                  'see_also': 'https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/\n'
                              'https://security.paloaltonetworks.com/PAN-SA-2020-0007.'},
    '90510': {   'pluginName': 'MS16-047: آسیب\u200cپذیری در SAM و LSAD',
                 'description': 'سیستم\u200cعامل ویندوز روی میزبان راه دور دارای آسیب\u200cپذیری در SAM و LSAD است که '
                                'امکان افزایش سطح دسترسی را فراهم می\u200cکند، به دلیل تنظیمات نادرست احراز هویت در '
                                'کانال\u200cهای RPC. مهاجم میانی می\u200cتواند سطح احراز هویت را کاهش دهد و خود را به '
                                'جای کاربر احراز هویت\u200cشده جا بزند و به دیتابیس SAM دسترسی پیدا کند.',
                 'solution': 'مایکروسافت مجموعه\u200cای از اصلاحات برای نسخه\u200cهای مختلف ویندوز منتشر کرده است، از '
                             'جمله Vista، 2008، 7، 2008 R2، 2012، 8.1، RT 8.1، 2012 R2 و 10.',
                 'see_also': 'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2016/ms16-047'},
    '64394': {   'pluginName': 'Portable SDK for UPnP Devices (libupnp) < 1.6.18 Multiple Stack-based Buffer Overflows '
                               'RCE',
                 'description': 'بر اساس بنر آن، نسخه Portable SDK for UPnP Devices (libupnp) اجرا شده روی میزبان راه '
                                'دور قدیمی\u200cتر از 1.6.18 است. این نسخه دارای آسیب\u200cپذیری\u200cهای متعدد سرریز '
                                'بافر مبتنی بر پشته است که امکان اجرای کد از راه دور را فراهم می\u200cکند.',
                 'solution': 'به\u200cروزرسانی به نسخه libupnp 1.6.18 یا بالاتر. اگر libupnp به عنوان کتابخانه شخص '
                             'ثالث توسط برنامه دیگری استفاده می\u200cشود، با فروشنده آن برنامه تماس بگیرید.'},
    '34460': {   'pluginName': 'Unsupported Web Server Detection',
                 'cve': '',
                 'description': 'بر اساس نسخه گزارش\u200cشده، سرور وب راه دور منسوخ شده و دیگر توسط فروشنده یا '
                                'ارائه\u200cدهنده آن نگهداری نمی\u200cشود. عدم پشتیبانی به این معناست که هیچ وصله '
                                'امنیتی جدیدی برای محصول توسط فروشنده منتشر نخواهد شد. در نتیجه، ممکن است حاوی '
                                'آسیب\u200cپذیری\u200cهای امنیتی باشد.',
                 'solution': 'اگر سرور وب دیگر مورد نیاز نیست، آن را حذف کنید. در غیر این صورت، در صورت امکان به نسخه '
                             'پشتیبانی\u200cشده ارتقا دهید یا به سرور دیگری تغییر دهید.',
                 'severity': '4',
                 'see_also': ''},
    '12085': {   'pluginName': 'Apache Tomcat Default Files',
                 'cve': '',
                 'description': 'صفحه خطای پیش\u200cفرض، صفحه شاخص پیش\u200cفرض، JSPهای نمونه و/یا '
                                'سرویس\u200cلت\u200cهای نمونه روی سرور Apache Tomcat راه دور نصب شده\u200cاند. این '
                                'فایل\u200cها باید حذف شوند زیرا ممکن است به مهاجم کمک کنند تا اطلاعاتی درباره نصب '
                                'Tomcat راه دور یا خود هاست کشف کند.',
                 'solution': 'صفحه شاخص پیش\u200cفرض را حذف کنید و JSPها و سرویس\u200cلت\u200cهای نمونه را حذف کنید. '
                             'دستورالعمل\u200cهای Tomcat یا OWASP را برای جایگزینی یا اصلاح صفحه خطای پیش\u200cفرض '
                             'دنبال کنید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?4cb3b4dd\nhttps://www.owasp.org/index.php/Securing_tomcat'},
    '62694': {   'pluginName': 'پشتیبانی Internet Key Exchange (IKE) از حالت Aggressive با کلید پیش\u200cاشتراک',
                 'description': 'خدمت IKE حالت Aggressive را پشتیبانی می\u200cکند. چنین پیکربندی می\u200cتواند به '
                                'مهاجم اجازه دهد کلید پیش\u200cاشتراک (PSK) گیت\u200cوی VPN را به دست آورد و به '
                                'شبکه\u200cهای خصوصی دسترسی غیرمجاز پیدا کند.',
                 'solution': 'حالت Aggressive را در صورت عدم استفاده غیرفعال کنید. در صورت امکان از کلید '
                             'پیش\u200cاشتراک برای احراز هویت استفاده نکنید. در صورت اجبار به استفاده، از کلیدهای قوی '
                             'بهره ببرید. در صورت امکان اجازه ندهید VPN از هر IP متصل شود.',
                 'see_also': 'http://www.nessus.org/u?8d6444d2\n'
                             'https://www.ernw.de/download/pskattack.pdf\n'
                             'https://www.securityfocus.com/bid/7423'},
    '125313': {   'pluginName': 'Microsoft RDP RCE (CVE-2019-0708) (BlueKeep) (uncredentialed check)',
                  'cve': 'CVE-2019-0708',
                  'description': 'هاست راه دور تحت تأثیر آسیب\u200cپذیری اجرای کد از راه دور در پروتکل Remote Desktop '
                                 'Protocol (RDP) است. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با استفاده از '
                                 'مجموعه\u200cای از درخواست\u200cهای دستکاری\u200cشده، کد دلخواه را اجرا کند.',
                  'solution': 'مایکروسافت مجموعه\u200cای از وصله\u200cها را برای ویندوز XP، 2003، 2008، 7 و 2008 R2 '
                              'منتشر کرده است.',
                  'severity': '4',
                  'see_also': 'http://www.nessus.org/u?577af692\nhttp://www.nessus.org/u?8e4e0b74'},
    '97833': {   'pluginName': 'MS17-010: Security Update for Microsoft Windows SMB Server (4013389) (ETERNALBLUE) '
                               '(ETERNALCHAMPION) (ETERNALROMANCE) (ETERNALSYNERGY) (WannaCry) (EternalRocks) (Petya) '
                               '(uncredentialed check)',
                 'description': 'میزبان ویندوز راه دور تحت تأثیر آسیب\u200cپذیری\u200cهای زیر در پروتکل SMBv1 قرار '
                                'دارد:\n'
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
                                'استفاده می\u200cکند.',
                 'solution': 'مایکروسافت مجموعه\u200cای از وصله\u200cهای امنیتی برای سیستم\u200cعامل\u200cهای مختلف '
                             'ویندوز منتشر کرده است، از جمله ویندوز XP، 2003 و 8 که پشتیبانی رسمی نمی\u200cشوند.\n'
                             '\n'
                             'برای سیستم\u200cعامل\u200cهایی که دیگر پشتیبانی نمی\u200cشوند، مایکروسافت توصیه '
                             'می\u200cکند استفاده از SMBv1 را متوقف کرده و طبق KB2696547 آن را غیرفعال کنید.\n'
                             'همچنین توصیه می\u200cشود پورت TCP 445 در تمام تجهیزات مرزی شبکه مسدود شود. برای SMB روی '
                             'NetBIOS API نیز پورت\u200cهای TCP 137 / 139 و UDP 137 / 138 مسدود شوند.',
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
                 'see_also': 'http://www.nessus.org/u?68fc8eff\n'
                             'http://www.nessus.org/u?321523eb\n'
                             'http://www.nessus.org/u?065561d0\n'
                             'http://www.nessus.org/u?d9f569cf\n'
                             'https://blogs.technet.microsoft.com/filecab/2016/09/16/stop-using-smb1/\n'
                             'http://www.nessus.org/u?b9d9ebf9\n'
                             'http://www.nessus.org/u?8dcab5e4\n'
                             'http://www.nessus.org/u?234f8ef8\n'
                             'http://www.nessus.org/u?4c7e0cf3\n'
                             'https://github.com/stamparm/EternalRocks/\n'
                             'http://www.nessus.org/u?59db5b5b',
                 'plugin_publication_date': '2017/03/20',
                 'plugin_modification_date': '2022/05/25',
                 'synopsis': 'میزبان ویندوز راه دور تحت تأثیر چندین آسیب\u200cپذیری قرار دارد.',
                 'vuln_publication_date': '2017/03/14'},
    '10882': {   'pluginName': 'SSH Protocol Version 1 Session Key Retrieval',
                 'cve': 'CVE-2001-0361, CVE-2001-0572, CVE-2001-1473',
                 'description': 'سرور SSH راه دور از اتصالات مبتنی بر نسخه\u200cهای 1.33 و/یا 1.5 پروتکل SSH پشتیبانی '
                                'می\u200cکند. این پروتکل\u200cها از نظر رمزنگاری کاملاً امن نیستند و نباید استفاده '
                                'شوند.',
                 'solution': 'سازگاری با نسخه 1 پروتکل SSH را غیرفعال کنید.',
                 'severity': '3',
                 'see_also': ''},
    '130458': {   'pluginName': 'اجرای کد از راه دور در SolarWinds Dameware Mini Remote Control',
                  'description': 'SolarWinds Dameware Mini Remote Control روی میزبان از راه دور به دلیل عدم بررسی صحیح '
                                 'داده\u200cهای ورودی آسیب\u200cپذیر به اجرای کد از راه دور است. مهاجم غیرمجاز '
                                 'می\u200cتواند کد دلخواه اجرا کند.',
                  'solution': 'نسخه SolarWinds Dameware Mini Remote Control را به آخرین نسخه پایدار که این '
                              'آسیب\u200cپذیری را رفع کرده به\u200cروزرسانی کنید.',
                  'see_also': 'https://support.solarwinds.com/SuccessCenter/s/article/Dameware-Mini-Remote-Control-12-1-0-Hotfix-3-Release-Notes?language=en_US'},
    '58987': {   'pluginName': 'نسخه پشتیبانی نشده PHP',
                 'description': 'وب\u200cسایت از نسخه\u200cای از PHP استفاده می\u200cکند که دیگر پشتیبانی '
                                'نمی\u200cشود. نبود پشتیبانی به معنی عدم دریافت وصله\u200cهای امنیتی جدید است و '
                                'نسخه\u200cهای قدیمی دارای چندین آسیب\u200cپذیری هستند.',
                 'solution': 'PHP را به آخرین نسخه پایدار به\u200cروزرسانی کنید.'},
    '142591': {   'pluginName': 'آسیب\u200cپذیری\u200cهای متعدد در PHP',
                  'description': 'نسخه استفاده شده از PHP دارای آسیب\u200cپذیری\u200cهایی است که امکان اجرای کد از راه '
                                 'دور و حملات DoS را فراهم می\u200cکند.',
                  'solution': 'PHP را به آخرین نسخه پایدار به\u200cروزرسانی کنید.'},
    '12217': {   'pluginName': 'سرور DNS اجازه Cache Snooping می\u200cدهد',
                 'description': 'سرور DNS به درخواست\u200cهای دامنه\u200cهای خارجی بدون بیت بازگشتی پاسخ می\u200cدهد. '
                                'این می\u200cتواند به مهاجم از راه دور اجازه دهد تشخیص دهد چه دامنه\u200cهایی اخیراً '
                                'از طریق این سرور رزولوشن شده\u200cاند و به این ترتیب اطلاعاتی درباره بازدیدهای اخیر '
                                'کاربران کسب کند.',
                 'solution': 'با ارائه\u200cدهنده نرم\u200cافزار DNS برای دریافت اصلاح تماس بگیرید.',
                 'see_also': 'http://cs.unc.edu/~fabian/course_papers/cache_snooping.pdf'},
    '134220': {   'pluginName': 'nginx < 1.17.7 Information Disclosure',
                  'cve': 'CVE-2019-20372',
                  'description': 'طبق هدر پاسخ سرور، نسخه نصب\u200cشده nginx پیش از 1.17.7 است. بنابراین، تحت تأثیر '
                                 'آسیب\u200cپذیری افشای اطلاعات قرار دارد.',
                  'solution': 'به nginx نسخه 1.17.7 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?fd026623'},
    '84729': {   'pluginName': 'نسخه پشتیبانی نشده Microsoft Windows Server 2003',
                 'description': 'روی میزبان نسخه\u200cای از ویندوز سرور 2003 استفاده می\u200cشود که دیگر پشتیبانی '
                                'نمی\u200cشود. نبود پشتیبانی به معنای عدم دریافت وصله\u200cهای امنیتی و بررسی '
                                'آسیب\u200cپذیری\u200cها توسط مایکروسافت است.',
                 'solution': 'سیستم\u200cعامل ویندوز را به نسخه پشتیبانی شده به\u200cروزرسانی کنید.',
                 'see_also': 'https://msrc-blog.microsoft.com/2017/04/14/protecting-customers-and-evaluating-risk/\n'
                             'https://blogs.technet.microsoft.com/filecab/2016/09/16/stop-using-smb1/\n'
                             'https://us-cert.cisa.gov/ncas/current-activity/2017/01/16/SMB-Security-Best-Practices'},
    '80101': {   'pluginName': 'افشای هش رمز عبور از طریق IPMI v2.0',
                 'description': 'میزبان از IPMI v2.0 پشتیبانی می\u200cکند. پروتکل مدیریت هوشمند پلتفرم (IPMI) به دلیل '
                                'استفاده از پروتکل احراز هویت RMCP+ و کلید مبادله تأیید شده (RAKP) دارای '
                                'آسیب\u200cپذیری افشای اطلاعات است. مهاجم از راه دور می\u200cتواند هش\u200cهای رمز '
                                'عبور کاربران معتبر را از پاسخ پیام RAKP2 از BMC استخراج کند.',
                 'solution': 'برای این آسیب\u200cپذیری اصلاحی وجود ندارد - این مشکل در مشخصات IPMI v2.0 وجود دارد. '
                             'کاهش اثرات شامل: غیرفعال کردن IPMI در صورت عدم استفاده، استفاده از رمزهای عبور قوی، '
                             'محدود کردن دسترسی به واسط\u200cهای مدیریت IPMI با استفاده از فهرست کنترل دسترسی یا '
                             'شبکه\u200cهای ایزوله.',
                 'see_also': 'http://fish2.com/ipmi/remote-pw-cracking.html'},
    '100464': {   'pluginName': 'Microsoft Windows SMBv1 Multiple Vulnerabilities',
                  'description': 'میزبان ویندوز راه دور دارای Microsoft Server Message Block 1.0 (SMBv1) فعال است و '
                                 'تحت تأثیر چندین آسیب\u200cپذیری قرار دارد:\n'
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
                                 'افزونه\u200cهای مناسب بررسی شود.',
                  'solution': 'بروزرسانی امنیتی مناسب برای نسخه ویندوز خود را اعمال کنید:\n'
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
                              '- Windows Server 2016     : KB4019472',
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
                  'see_also': 'http://www.nessus.org/u?c21268d4\n'
                              'http://www.nessus.org/u?b9253982\n'
                              'http://www.nessus.org/u?23802c83\n'
                              'http://www.nessus.org/u?8313bb60\n'
                              'http://www.nessus.org/u?7677c678\n'
                              'http://www.nessus.org/u?36da236c\n'
                              'http://www.nessus.org/u?0981b934\n'
                              'http://www.nessus.org/u?c88efefa\n'
                              'http://www.nessus.org/u?695bf5cc\n'
                              'http://www.nessus.org/u?459a1e8c\n'
                              'http://www.nessus.org/u?ea45bbc5\n'
                              'http://www.nessus.org/u?4195776a\n'
                              'http://www.nessus.org/u?fbf092cf\n'
                              'http://www.nessus.org/u?8c0cc566',
                  'plugin_publication_date': '2017/05/26',
                  'plugin_modification_date': '2019/11/13',
                  'synopsis': 'میزبان ویندوز راه دور تحت تأثیر چندین آسیب\u200cپذیری قرار دارد.',
                  'vuln_publication_date': '2017/05/09'},
    '129778': {   'pluginName': 'آسیب\u200cپذیری افشای اطلاعات در کلاینت HTTP سیسکو IOS',
                  'description': 'کلاینت HTTP در نسخه استفاده شده IOS دارای آسیب\u200cپذیری است که به مهاجم از راه دور '
                                 'بدون احراز هویت اجازه می\u200cدهد داده\u200cهایی را بخواند و تغییر دهد که معمولاً '
                                 'باید از طریق کانال رمزنگاری شده ارسال شوند. این آسیب\u200cپذیری مربوط به این است که '
                                 'اطلاعات پورت TCP هنگام تطبیق درخواست\u200cهای جدید با اتصالات HTTP دائمی موجود در '
                                 'نظر گرفته نمی\u200cشود. مهاجم می\u200cتواند داده\u200cها را خوانده و در حمله «مرد '
                                 'میانی» استفاده کند.',
                  'solution': 'سیسکو IOS را به آخرین نسخه پایدار به\u200cروزرسانی کنید یا اصلاحات موجود در شناسه خطای '
                              'Cisco CSCvf36258 را نصب کنید.',
                  'see_also': 'https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20190925-http-client\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvf36258'},
    '44135': {   'pluginName': 'فیلتر نامناسب ورودی در وب\u200cسرور',
                 'description': 'روی هاست از راه دور وب\u200cسروری اجرا می\u200cشود که رشته\u200cهای درخواست را از کد '
                                'مخرب JavaScript به درستی پاک\u200cسازی نمی\u200cکند. با سوءاستفاده از این مشکل، مهاجم '
                                'می\u200cتواند کوکی\u200cهای دلخواه تزریق کند. بسته به ساختار وب\u200cاپلیکیشن، '
                                'می\u200cتوان از این مکانیزم برای حمله «ثابت\u200cسازی جلسه» استفاده کرد.',
                 'solution': 'ورودی\u200cهای کاربر را بررسی و پاک\u200cسازی کنید. از متدهای مناسب برای validation و '
                             'sanitization استفاده نمایید.',
                 'see_also': 'http://projects.webappsec.org/w/page/13246960/Session%20Fixation\n'
                             'https://owasp.org/www-community/attacks/Session_fixation'},
    'cisco_ikev1_benigncertain': {   'pluginName': 'افشای اطلاعات از طریق سیسکو IOS IKEv1',
                                     'severity': '3',
                                     'description': 'سرویس IKE در دستگاه Cisco IOS از راه دور دارای آسیب\u200cپذیری '
                                                    'افشای اطلاعات در IKEv1 است که به نام BENIGNCERTAIN شناخته '
                                                    'می\u200cشود. این آسیب\u200cپذیری امکان افشای محتوای حافظه دستگاه '
                                                    'را فراهم می\u200cکند.',
                                     'solution': 'سیسکو IOS را به نسخه پایدار به\u200cروزرسانی کنید.',
                                     'see_also': 'https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20160916-ikev1\n'
                                                 'https://www.riskbasedsecurity.com/2016/08/the-shadow-brokers-lifting-the-shadows-of-the-nsas-equation-group/\n'
                                                 'https://blogs.cisco.com/security/shadow-brokers'},
    '42263': {   'pluginName': 'استفاده از پروتکل ناامن Telnet',
                 'description': 'در سرور از راه دور پروتکل Telnet استفاده می\u200cشود که ترافیک را به صورت باز منتقل '
                                'می\u200cکند. استفاده از Telnet روی کانال بدون رمزنگاری توصیه نمی\u200cشود زیرا '
                                'نام\u200cکاربری، رمز عبور و فرمان\u200cها به صورت باز ارسال می\u200cشوند. این موضوع '
                                'به مهاجم اجازه حمله «مرد میانی» و شنود جلسه Telnet برای به دست آوردن اطلاعات حساب یا '
                                'سایر اطلاعات محرمانه و/یا تغییر داده\u200cهای تبادل شده بین کلاینت و سرور را '
                                'می\u200cدهد.',
                 'solution': 'خدمت Telnet را غیرفعال کرده و به جای آن از SSH استفاده کنید. SSH نسبت به Telnet ارجح است '
                             'زیرا اطلاعات حساب را از شنود محافظت کرده و می\u200cتواند جریان\u200cهای داده اضافی مانند '
                             'جلسه X11 را تونل کند.'},
    '88099': {   'pluginName': 'افشای اطلاعات از طریق هدر HTTP',
                 'description': 'هدرهای HTTP که توسط وب\u200cسرور ارسال می\u200cشوند اطلاعاتی درباره وب\u200cسرور '
                                '(نسخه، زبان\u200cهای برنامه\u200cنویسی استفاده شده و غیره) فاش می\u200cکنند. این '
                                'می\u200cتواند به مهاجم در انجام حملات کمک کند.',
                 'solution': 'هدرهای HTTP سرور را تغییر دهید تا اطلاعات جزئی درباره وب\u200cسرور فاش نشود.'},
    '10595': {   'pluginName': 'پیکربندی ناامن DNS (AXFR مجاز)',
                 'description': 'سرور نام از راه دور اجازه انتقال زون DNS را می\u200cدهد. انتقال زون به مهاجم از راه '
                                'دور امکان می\u200cدهد فهرست اهداف بالقوه را فوراً به دست آورد.',
                 'solution': 'توصیه می\u200cشود پورت 53 TCP را در فایروال برای درخواست\u200cهای بیرونی مسدود کنید '
                             '(باید ویژگی\u200cهای زیرساخت برای تکثیر بین سایت\u200cهای سازمان را در نظر گرفت)؛ انتقال '
                             'زون DNS را فقط به سرورهایی که به اطلاعات نیاز دارند محدود کنید. توصیه\u200cهای تنظیم DNS '
                             'در سند SANS موجود است.',
                 'see_also': 'https://www.sans.org/reading-room/whitepapers/dns/securing-dns-zone-transfer-868'},
    '35450': {   'pluginName': 'سرور DNS قابل استفاده در حمله انکار سرویس توزیع شده (DDoS)',
                 'description': 'سرور DNS به هر درخواستی پاسخ می\u200cدهد. می\u200cتوان سرورهای نام (NS) منطقه ریشه '
                                '(".") را درخواست داد و پاسخی بزرگ\u200cتر از درخواست اصلی دریافت کرد. با جعل آدرس IP '
                                'منبع، مهاجم از راه دور می\u200cتواند از این «تقویت» برای راه\u200cاندازی حمله نوع '
                                '«انکار سرویس» به هاست ثالثی که از DNS سرور استفاده می\u200cکند بهره ببرد.',
                 'solution': 'دسترسی به سرور DNS خود را از شبکه عمومی محدود کنید یا آن را طوری پیکربندی کنید که چنین '
                             'درخواست\u200cهایی را رد کند.',
                 'see_also': 'https://isc.sans.edu/diary/DNS+queries+for+/5713'},
    '42256': {   'pluginName': 'اشتراک\u200cگذاری NFS برای همه قابل خواندن',
                 'description': 'روی هاست، منبع مشترک NFS بدون احراز هویت در دسترس است. این منبع می\u200cتواند توسط هر '
                                'هاست از راه دور مونت شود. مهاجم می\u200cتواند از این برای خواندن (و احتمالاً نوشتن) '
                                'فایل\u200cهای هاست استفاده کند.',
                 'solution': 'NFS را روی هاست طوری تنظیم کنید که فقط هاست\u200cهای مجاز بتوانند منابع مشترک را مونت '
                             'کنند.',
                 'see_also': 'http://www.tldp.org/HOWTO/NFS-HOWTO/security.html'},
    '33850': {   'pluginName': 'نسخه پشتیبانی نشده سیستم\u200cعامل Unix',
                 'description': 'نسخه پشتیبانی نشده سیستم\u200cعامل Unix روی هاست\u200cها نصب شده است. عدم پشتیبانی '
                                'یعنی ارائه\u200cدهنده به\u200cروزرسانی\u200cهای امنیتی جدید برای محصول ارائه '
                                'نمی\u200cدهد. در نتیجه سیستم آسیب\u200cپذیری\u200cهای امنیتی خواهد داشت.',
                 'solution': 'سیستم\u200cعامل Unix را به نسخه\u200cای پشتیبانی شده به\u200cروزرسانی کنید.'},
    '26920': {   'pluginName': 'احراز هویت SMB با نشست NULL',
                 'description': 'میزبان راه دور پروتکل SMB را اجرا می\u200cکند و امکان ورود به برخی pipeهای سیستم '
                                '(مانند browser یا spoolss) بدون ارائه نام کاربری یا گذرواژه (NULL session) وجود '
                                'دارد.\n'
                                '\n'
                                'بسته به پیکربندی سیستم، ممکن است مهاجم راه دور و بدون احراز هویت بتواند از این '
                                'آسیب\u200cپذیری برای دسترسی به اطلاعاتی درباره میزبان استفاده کند.',
                 'solution': 'برای دریافت راه\u200cحل مناسب با پیکربندی فعلی، با فروشنده محصول تماس بگیرید.',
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
                 'plugin_output': 'امکان اتصال به pipeهای زیر با استفاده از نشست NULL وجود دارد:\n  - browser',
                 'cve': ['CVE-1999-0519', 'CVE-1999-0520', 'CVE-2002-1117'],
                 'bid': ['494'],
                 'cpe': ['cpe:/o:microsoft:windows', 'cpe:/a:samba:samba'],
                 'see_also': 'http://www.nessus.org/u?e32d594f\n'
                             'http://www.nessus.org/u?9182e66b\n'
                             'http://www.nessus.org/u?a33fe205'},
    '12218': {   'pluginName': 'شناسایی mDNS (شبکه راه دور)',
                 'description': 'سرویس راه دور پروتکل Bonjour (که به نام\u200cهای ZeroConf یا mDNS نیز شناخته '
                                'می\u200cشود) را پشتیبانی می\u200cکند. این پروتکل اجازه می\u200cدهد هر کسی بتواند '
                                'اطلاعاتی مانند نوع و نسخه دقیق سیستم\u200cعامل، نام میزبان و فهرست سرویس\u200cهای در '
                                'حال اجرا روی میزبان را کشف کند.\n'
                                '\n'
                                'این افزونه تلاش می\u200cکند mDNS را که توسط میزبان\u200cهایی استفاده می\u200cشود که '
                                'در همان بخش شبکه\u200cای نیستند که Nessus در آن قرار دارد، کشف کند.',
                 'solution': 'در صورت تمایل، ترافیک ورودی به پورت UDP 5353 را فیلتر کنید.',
                 'severity': '2',
                 'risk_factor': 'Medium',
                 'cvss_base_score': '5.0',
                 'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:N',
                 'plugin_type': 'remote',
                 'plugin_publication_date': '2004/04/28',
                 'plugin_modification_date': '2021/06/28',
                 'synopsis': 'امکان دریافت اطلاعات درباره میزبان راه دور وجود دارد.',
                 'plugin_output': 'Nessus توانست اطلاعات زیر را استخراج کند:\n'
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
                                  '  - سیستم عامل          : LINUX'},
    '10297': {   'pluginName': 'برنامه\u200cهای وب آسیب\u200cپذیر به حملات Directory Traversal',
                 'description': 'وب\u200cسرور دارای آسیب\u200cپذیری نوع «Directory Traversal» است که اجازه می\u200cدهد '
                                'فایل\u200cهای دلخواه روی هاست فراتر از دایرکتوری مستندات وب\u200cسرور با استفاده از '
                                'URL خاص خوانده شوند. مهاجم بدون احراز هویت می\u200cتواند از این آسیب\u200cپذیری برای '
                                'دسترسی به اطلاعات محرمانه استفاده کند.',
                 'solution': 'از تامین\u200cکننده برای به\u200cروزرسانی درخواست کنید، از محصول دیگری استفاده کنید یا '
                             'سرویس را کاملاً غیرفعال کنید. اگر برنامه وب خود را استفاده می\u200cکنید، کد را برای '
                             'یافتن این آسیب\u200cپذیری\u200cها تحلیل و مطابق توصیه\u200cهای OWASP اصلاح کنید.',
                 'see_also': 'https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html'},
    '11580': {   'pluginName': 'دور زدن فایروال از طریق بسته\u200cهای UDP بر پورت 53/UDP',
                 'description': 'می\u200cتوان قوانین فایروال را دور زد با ارسال بسته\u200cهای UDP با پورت مبدأ برابر '
                                'با 53. مهاجم می\u200cتواند از این ضعف برای ارسال بسته\u200cهای UDP به هاست\u200cهای '
                                'راه دور استفاده کند، حتی اگر فایروال وجود داشته باشد.',
                 'solution': 'با تامین\u200cکننده تماس بگیرید برای به\u200cروزرسانی یا تنظیمات قوانین فایروال را بررسی '
                             'کنید.',
                 'see_also': 'https://seclists.org/fulldisclosure/2003/Apr/355\n'
                             'https://www.broadcom.com/support/security-center'},
    '77026': {   'pluginName': 'افشای آدرس IP داخلی Microsoft Exchange',
                 'description': 'سرور Microsoft Exchange (CAS) در برابر آسیب\u200cپذیری افشای اطلاعات آسیب\u200cپذیر '
                                'است. مهاجم راه دور که احراز هویت نشده می\u200cتواند از این آسیب\u200cپذیری برای '
                                'دریافت آدرس IP داخلی سرور استفاده کند. مهاجم می\u200cتواند یک درخواست GET با هدر '
                                'میزبان خالی به وب\u200cسرور ارسال کند که در پاسخ آدرس\u200cهای IP داخلی سیستم پایه را '
                                'ارائه می\u200cدهد.',
                 'solution': 'آخرین اصلاحات از تامین\u200cکننده را اعمال کنید.',
                 'see_also': 'http://foofus.net/?p=758\n'
                             'https://docs.microsoft.com/ru-ru/archive/blogs/asiatech/why-private-ip-address-is-still-revealed-on-iis-server-even-after-applying-fix-834141'},
    '35372': {   'pluginName': 'به\u200cروزرسانی رکورد DNS پویا',
                 'description': 'بر روی سرور امکان افزودن رکورد به منطقه با استفاده از پروتکل به\u200cروزرسانی دینامیک '
                                'DNS طبق RFC 2136 وجود دارد. این پروتکل می\u200cتواند توسط کلاینت\u200cهای DHCP برای '
                                'ثبت نام میزبان\u200cها در DNS استفاده شود، اما می\u200cتواند توسط مهاجمان برای تغییر '
                                'مسیر ترافیک شبکه سوءاستفاده شود. اگر آدرس اسکنر در محدوده آدرس\u200cهایی بود که اجازه '
                                'به\u200cروزرسانی دارند، این هشدار را نادیده بگیرید.',
                 'solution': 'محدود کردن آدرس\u200cهایی که اجازه به\u200cروزرسانی دینامیک دارند (مثلاً با گزینه '
                             'allow-update در BIND) یا استفاده از TSIG یا SIG(0).'},
    '79638': {   'pluginName': 'MS14-066: اجرای کد از راه دور در Schannel',
                 'description': 'هاست ویندوز از راه دور به دلیل پردازش نادرست بسته\u200cهای امنیتی Secure Channel '
                                '(Schannel) آسیب\u200cپذیری اجرای کد از راه دور دارد.',
                 'solution': 'مایکروسافت اصلاحاتی برای ویندوز 2003، ویستا، 2008، 7، 2008 R2، 8، 2012، 8.1 و 2012 R2 '
                             'منتشر کرده است.',
                 'see_also': 'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2014/ms14-066'},
    '101025': {   'pluginName': 'دسترسی نامحدود به Elasticsearch',
                  'description': 'Elasticsearch که روی یک وب\u200cسرور راه دور اجرا می\u200cشود به دلیل عدم امکان '
                                 'محدود کردن منابع از طریق احراز هویت، آسیب\u200cپذیر به افشای اطلاعات است. مهاجم راه '
                                 'دور بدون احراز هویت می\u200cتواند از این ضعف برای استخراج اطلاعات حساس از پایگاه '
                                 'داده استفاده کند.',
                  'solution': 'احراز هویت محلی را فعال کنید یا آن را با سیستم مدیریت کاربران خارجی مانند LDAP و Active '
                              'Directory یکپارچه نمایید.',
                  'see_also': 'https://threatpost.com/insecure-backend-databases-blamed-for-leaking-43tb-of-app-data/126021\n'
                              'https://www.elastic.co/guide/en/x-pack/current/setting-up-authentication.html'},
    '88490': {   'pluginName': 'افشای اطلاعات از طریق خطای برنامه وب',
                 'severity': '1',
                 'description': 'وب\u200cاپلیکیشنی که روی وب\u200cسرور راه دور قرار دارد هنگام بازگشت پیام خطا، '
                                'اطلاعاتی از وب\u200cاپلیکیشن را افشا می\u200cکند. پیام\u200cهای خطا یا هشدار '
                                'می\u200cتوانند اطلاعات حساس در مورد عملکرد داخلی اپلیکیشن را به مهاجم فاش کنند. پیام '
                                'همچنین ممکن است محل فایل ایجادکننده خطا را نشان دهد.',
                 'solution': 'اپلیکیشن را به\u200cگونه\u200cای تنظیم کنید که خطاها را در فایل ثبت کند به جای نمایش به '
                             'کاربر. در برخی موارد کافی است حالت اشکال\u200cزدایی روی وب\u200cسرور غیرفعال شود.'},
    '130276': {   'pluginName': 'Multiple Vulnerabilities in PHP',
                  'description': 'نسخه استفاده شده PHP دارای آسیب\u200cپذیری\u200cهایی است که امکان اجرای کد از راه '
                                 'دور و حملات DoS را فراهم می\u200cکند.',
                  'solution': 'PHP را به آخرین نسخه پایدار به\u200cروزرسانی کنید.'},
    '103530': {   'pluginName': 'آسیب\u200cپذیری\u200cهای متعدد در HP System Management Homepage کمتر از 7.6.1',
                  'description': 'نسخه نصب شده HP System Management Homepage (SMH) کمتر از 7.6.1 است. این بدان معنی '
                                 'است که سرویس به چندین آسیب\u200cپذیری که اجازه اجرای کد دلخواه به صورت محلی و از راه '
                                 'دور را می\u200cدهد، مبتلاست.',
                  'solution': 'HP System Management Homepage (SMH) را به آخرین نسخه پایدار به\u200cروزرسانی کنید.',
                  'see_also': 'https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbmu03753en_us'},
    '73756': {   'pluginName': 'نسخه پشتیبانی نشده Microsoft SQL Server',
                 'description': 'نسخه نصب شده Microsoft SQL Server در هاست\u200cها پشتیبانی نمی\u200cشود. عدم پشتیبانی '
                                'به این معناست که تامین\u200cکننده دیگر اصلاحات جدیدی برای محصول ارائه نخواهد داد و در '
                                'نتیجه محصول دارای آسیب\u200cپذیری\u200cهای امنیتی خواهد بود.',
                 'solution': 'Microsoft SQL Server را به نسخه پشتیبانی شده به\u200cروزرسانی کنید.'},
    '50686': {   'pluginName': 'فعال بودن هدایت IP',
                 'description': 'در هاست قابلیت انتقال IP فعال است. مهاجم می\u200cتواند از این ویژگی برای مسیریابی '
                                'بسته\u200cها از طریق هاست و احتمالاً دور زدن برخی فایروال\u200cها / روترها / فیلترینگ '
                                'NAC استفاده کند. اگر هاست راهبر نیست، توصیه می\u200cشود انتقال IP غیرفعال شود.',
                 'solution': 'در لینوکس می\u200cتوان انتقال IP را با اجرای دستور «echo 0 > '
                             '/proc/sys/net/ipv4/ip_forward» غیرفعال کرد. در ویندوز مقدار کلید IPEnableRouter در '
                             'رجیستری «HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters» را '
                             'روی 0 قرار دهید. در Mac OS X با اجرای دستور «sysctl -w net.inet.ip.forwarding=0» '
                             'می\u200cتوان انتقال IP را غیرفعال کرد.',
                 'see_also': 'https://nvd.nist.gov/vuln/detail/CVE-1999-0511'},
    'esxi_vulns': {   'pluginName': 'آسیب\u200cپذیری\u200cهای متعدد در ESXi',
                      'severity': '3',
                      'description': 'در هاست، نسخه\u200cهای VMware ESXi 6.0، 6.5 یا 6.7 نصب شده است که در برابر چندین '
                                     'آسیب\u200cپذیری قرار دارد که امکان انجام حملات DoS، اجرای کد دلخواه و دریافت '
                                     'اطلاعات حساس را فراهم می\u200cکند.',
                      'solution': 'لطفاً به\u200cروزرسانی\u200cها را نصب کنید یا VMware ESXi را به آخرین نسخه پایدار '
                                  'ارتقا دهید.',
                      'see_also': 'https://www.vmware.com/security/advisories/VMSA-2019-0005.html\n'
                                  'https://www.vmware.com/security/advisories/VMSA-2019-0012.html\n'
                                  'https://www.vmware.com/security/advisories/VMSA-2019-0014.html'},
    '71783': {   'pluginName': 'انکار سرویس در پروتکل زمان شبکه از طریق دستور monlist',
                 'description': 'در ntpd که روی هاست راه دور اجرا می\u200cشود، فرمان "monlist" فعال است. این فرمان '
                                'لیستی از آخرین هاست\u200cهایی که به سرویس متصل شده\u200cاند را برمی\u200cگرداند. '
                                'مهاجم می\u200cتواند از این ضعف برای انجام حملات منع سرویس توزیع\u200cشده (DDoS) '
                                'استفاده کند.',
                 'solution': 'اگر از NTP پروژه Network Time Protocol استفاده می\u200cکنید، آن را به نسخه پایدار '
                             'به\u200cروزرسانی کنید. یا «disable monitor» را در فایل پیکربندی ntp.conf اضافه کرده و '
                             'سرویس را راه\u200cاندازی مجدد کنید. در غیر این صورت، دسترسی به سرویس آسیب\u200cپذیر را '
                             'فقط به گره\u200cهای مورد اعتماد محدود کنید یا از تامین\u200cکننده درخواست اصلاح کنید.',
                 'see_also': 'https://isc.sans.edu/diary/NTP+reflection+attack/17300\n'
                             'http://bugs.ntp.org/show_bug.cgi?id=1532\n'
                             'https://kb.juniper.net/InfoCenter/index?page=content&id=JSA10613'},
    '127907': {   'pluginName': 'نسخه آسیب\u200cپذیر nginx 1.9.5 کمتر از 1.16.1 / 1.17.x کمتر از 1.17.3',
                  'description': 'نسخه استفاده شده از nginx در برابر آسیب\u200cپذیری\u200cهایی که امکان انجام حملات '
                                 'DoS را فراهم می\u200cکنند آسیب\u200cپذیر است (CVE-2019-9511، CVE-2019-9513، '
                                 'CVE-2019-9516).',
                  'solution': 'nginx را به آخرین نسخه پایدار به\u200cروزرسانی کنید.'},
    '10061': {   'pluginName': 'سرویس Echo',
                 'description': 'سرویس "echo" روی هاست راه دور فعال است. این سرویس هر داده\u200cای که دریافت کند را '
                                'بازتاب می\u200cدهد. در حال حاضر این سرویس استفاده نمی\u200cشود و توصیه می\u200cشود آن '
                                'را غیرفعال کنید، زیرا مهاجمان می\u200cتوانند از آن برای انجام حملات منع سرویس استفاده '
                                'کنند.',
                 'solution': 'نمونه\u200cهایی از نحوه غیرفعال کردن سرویس echo در برخی پلتفرم\u200cهای رایج در ادامه '
                             'آمده است. برای اطلاعات بیشتر به مستندات تامین\u200cکننده مراجعه کنید. در سیستم\u200cهای '
                             'یونیکس خط مربوط به "echo" را در /etc/inetd.conf کامنت کنید و فرایند inetd را ریستارت '
                             'کنید. در سیستم\u200cهای اوبونتو خط "echo" را در /etc/systemd/system.conf کامنت کنید و '
                             'سرویس systemd را ریستارت کنید. در ویندوز، مقدار 0 را به کلیدهای رجیستری زیر اختصاص دهید: '
                             '«HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableTcpEcho» و '
                             '«HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableUdpEcho». سپس در '
                             'cmd.exe دستورات net stop simptcp; net start simptcp را اجرا کنید تا سرویس ریستارت شود.'},
    '97996': {   'pluginName': 'نسخه پشتیبانی نشده سیستم\u200cعامل Microsoft Windows Vista',
                 'description': 'هاست از نسخه پشتیبانی نشده سیستم عامل Windows Vista استفاده می\u200cکند. عدم پشتیبانی '
                                'به این معنی است که تامین\u200cکننده دیگر به\u200cروزرسانی امنیتی منتشر نمی\u200cکند و '
                                'این باعث وجود آسیب\u200cپذیری\u200cهای امنیتی می\u200cشود. علاوه بر این، مایکروسافت '
                                'گزارش\u200cهای آسیب\u200cپذیری را بررسی یا قبول نخواهد کرد.',
                 'solution': 'سیستم عامل Windows را به نسخه\u200cای پشتیبانی شده ارتقا دهید.',
                 'see_also': 'https://support.microsoft.com/en-us/windows/windows-vista-support-has-ended-3a58df35-ef06-8d37-f854-0f6db2d36534'},
    '48264': {   'pluginName': 'سرویس دیباگ VxWorks WDB',
                 'description': 'سرویس "VxWorks WDB Debug" روی هاست فعال است. با استفاده از این سرویس می\u200cتوان هر '
                                'بخش از حافظه را خواند یا نوشت و کد دلخواهی را روی هاست اجرا کرد. مهاجم می\u200cتواند '
                                'از این آسیب\u200cپذیری برای به دست آوردن کنترل کامل روی دستگاه آسیب\u200cپذیر استفاده '
                                'کند.',
                 'solution': 'عامل دیباگ را غیرفعال کنید یا از تامین\u200cکننده دستگاه درخواست اصلاح کنید.',
                 'see_also': 'https://nvd.nist.gov/vuln/detail/CVE-2010-2965'},
    '121479': {   'pluginName': 'افشای اطلاعات از طریق فایل web.config',
                  'description': 'فایل web.config روی وب\u200cسرور برای خواندن در دسترس است که ممکن است حاوی اطلاعات '
                                 'حساس پیکربندی وب\u200cسرور باشد.',
                  'solution': 'دسترسی به فایل web.config را محدود کنید یا اگر استفاده نمی\u200cشود، آن را حذف کنید.'},
    '88561': {   'pluginName': 'نسخه پشتیبانی نشده سیستم\u200cعامل Microsoft Windows 8',
                 'description': 'هاست از نسخه پشتیبانی نشده سیستم عامل Windows 8 استفاده می\u200cکند. عدم پشتیبانی به '
                                'این معنی است که تامین\u200cکننده دیگر به\u200cروزرسانی امنیتی منتشر نمی\u200cکند و '
                                'این باعث وجود آسیب\u200cپذیری\u200cهای امنیتی می\u200cشود. همچنین مایکروسافت '
                                'گزارش\u200cهای آسیب\u200cپذیری را بررسی یا قبول نخواهد کرد.',
                 'solution': 'سیستم عامل Windows را به نسخه\u200cای پشتیبانی شده ارتقا دهید.',
                 'see_also': 'https://docs.microsoft.com/en-US/lifecycle/faq/windows'},
    '93650': {   'pluginName': 'نسخه آسیب\u200cپذیر سرور Dropbear SSH',
                 'description': 'نسخه نصب شده Dropbear SSH قبل از 2016.72 است. نسخه\u200cهای پایین\u200cتر از 2016.72 '
                                'در برابر آسیب\u200cپذیری\u200cهایی قرار دارند که امکان اجرای کد از راه دور با '
                                'امتیازات root و همچنین افشای اطلاعات حساس را فراهم می\u200cکنند.',
                 'solution': 'Dropbear SSH Server را به آخرین نسخه پایدار به\u200cروزرسانی کنید.',
                 'see_also': 'https://matt.ucc.asn.au/dropbear/CHANGES'},
    '42880': {   'pluginName': 'پیکربندی ناامن TLS/SSL در سرویس',
                 'severity': '1',
                 'description': 'سرویس از راه دور اجازه می\u200cدهد تا اتصال TLS/SSL به صورت ناامن دوباره توافق شود. '
                                'سرویس ترافیک را با TLS/SSL رمزنگاری می\u200cکند اما به مشتری اجازه می\u200cدهد اتصال '
                                'را پس از دست دادن اولیه به صورت ناامن مجدداً توافق کند. یک مهاجم ناشناس از راه دور '
                                'می\u200cتواند از این مشکل برای وارد کردن مقدار دلخواهی از متن باز به ابتدای جریان '
                                'پروتکل برنامه استفاده کند، که ممکن است حملات مرد میانی را تسهیل کند اگر سرویس فرض کند '
                                'جلسات قبل و بعد از توافق مجدد متعلق به همان «مشتری» است و آنها را در سطح برنامه ترکیب '
                                'کند.',
                 'solution': 'با تامین\u200cکننده محصول تماس بگیرید تا اطلاعات مربوط به اصلاح را دریافت کنید.',
                 'see_also': 'https://mailarchive.ietf.org/arch/msg/tls/N7EcRpvK2ENs5IwWYv2p7nrUG8w\n'
                             'https://www.g-sec.lu/practicaltls.pdf'},
    '134862': {   'pluginName': 'تزریق AJP Connector Apache Tomcat (Ghostcat)',
                  'description': 'در AJP Connector یک آسیب\u200cپذیری خواندن فایل کشف شده است. مهاجم از راه دور بدون '
                                 'احراز هویت می\u200cتواند از این آسیب\u200cپذیری برای خواندن فایل\u200cهای '
                                 'وب\u200cاپلیکیشن از سرور آسیب\u200cپذیر استفاده کند. در مواردی که سرور '
                                 'آسیب\u200cپذیر اجازه بارگذاری فایل\u200cها را می\u200cدهد، مهاجم می\u200cتواند کد '
                                 'مخرب JavaServer Pages (JSP) را به فایل\u200cهای مختلف بارگذاری کرده و اجرای کد از '
                                 'راه دور (RCE) را بدست آورد.',
                  'solution': 'احراز هویت در اتصال AJP را فعال کنید و/یا Apache Tomcat را به آخرین نسخه پایدار '
                              'به\u200cروزرسانی کنید.',
                  'see_also': 'https://access.redhat.com/security/cve/CVE-2020-1745\n'
                              'https://access.redhat.com/solutions/4851251'},
    '10815': {   'pluginName': 'XSS در برنامه وب',
                 'description': 'وب\u200cسروری در هاست راه\u200cاندازی شده که رشته\u200cهای درخواست را از کد مخرب '
                                'جاوااسکریپت به درستی پاک\u200cسازی نمی\u200cکند. این امکان انجام حملات XSS را '
                                'می\u200cدهد. مهاجم از راه دور می\u200cتواند این مشکل را برای اجرای دلخواه کد HTML یا '
                                'Javascript در مرورگر کاربر در زمینه سایت آسیب\u200cپذیر استفاده کند.',
                 'solution': 'کد منبع وب\u200cاپلیکیشن را بررسی کنید و اعتبارسنجی داده\u200cهای ورودی کاربران را در '
                             'سرور پیاده\u200cسازی کنید.',
                 'see_also': 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html'},
    '10198': {   'pluginName': 'سرویس نقل\u200cقول روز (QOTD)',
                 'description': 'سرور به پورت UDP 17 گوش می\u200cدهد. هنگام دریافت دیتاگرام، پاسخ شامل یک نقل\u200cقول '
                                'ارسال می\u200cشود (داده\u200cهای دریافتی نادیده گرفته می\u200cشوند). یک حمله ساده '
                                '«پینگ\u200cپنگ» است که در آن آدرس IP بین دو ماشین دارای QOTD جعل می\u200cشود و باعث '
                                'ارسال بسته\u200cها به یکدیگر می\u200cشود که باعث کندی ماشین\u200cها و افزایش بار شبکه '
                                'می\u200cگردد.',
                 'solution': 'در سیستم\u200cهای Unix خط مربوط به «qotd» را در /etc/inetd.conf کامنت کنید و سرویس inetd '
                             'را ری\u200cاستارت کنید. در ویندوز مقدار 0 را به کلیدهای رجیستری '
                             '«HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableTcpQotd» و '
                             '«HKLM\\System\\CurrentControlSet\\Services\\SimpTCP\\Parameters\\EnableUdpQotd» بدهید. '
                             'سپس با اجرای cmd.exe دستورهای net stop simptcp; net start simptcp را برای ری\u200cاستارت '
                             'سرویس وارد کنید.'},
    '87733': {   'pluginName': 'پیکربندی ناامن AMQP',
                 'description': 'سرویس پروتکل صف پیام پیشرفته (AMQP) از یک یا چند مکانیزم احراز هویت پشتیبانی '
                                'می\u200cکند که اجازه ارسال اعتبارنامه\u200cها به صورت متن باز را می\u200cدهد.',
                 'solution': 'مکانیزم\u200cهای احراز هویت متن باز را در پیکربندی AMQP غیرفعال کنید.'},
    '102803': {   'pluginName': 'آسیب\u200cپذیری\u200cها در HP iLO 4 کمتر یا مساوی 2.52',
                  'description': 'HP Integrated Lights-Out 4 (iLO 4) نسخه\u200cای کمتر یا مساوی 2.52 روی هاست نصب است. '
                                 'نسخه\u200cهای 2.52 و پایین\u200cتر در برابر آسیب\u200cپذیری\u200cهایی آسیب\u200cپذیر '
                                 'هستند که اجازه اجرای کد از راه دور و دور زدن احراز هویت را می\u200cدهند.',
                  'solution': 'HP iLO 4 را به آخرین نسخه پایدار به\u200cروزرسانی کنید.'},
    '122095': {   'pluginName': 'اجرای کد از راه دور در HP iLO 4 کمتر از 2.53',
                  'description': 'HP Integrated Lights-Out 4 (iLO 4) نسخه\u200cای کمتر از 2.53 روی هاست نصب است. '
                                 'نسخه\u200cهای پایین\u200cتر از 2.53 آسیب\u200cپذیری اجرای کد از راه دور دارند.',
                  'solution': 'HP iLO 4 را به آخرین نسخه پایدار به\u200cروزرسانی کنید.'},
    '56997': {   'pluginName': 'نسخه پشتیبانی نشده VMware ESX / ESXi',
                 'description': 'نسخه\u200cی پشتیبانی\u200cنشده VMware ESX / ESXi روی هاست نصب شده است. عدم پشتیبانی '
                                'یعنی تامین\u200cکننده دیگر اصلاحات جدیدی ارائه نمی\u200cدهد و محصول شامل '
                                'آسیب\u200cپذیری\u200cهای امنیتی خواهد بود.',
                 'solution': 'VMware ESX / ESXi را به نسخه\u200cی پشتیبانی\u200cشده ارتقا دهید.'},
    '58435': {   'pluginName': 'MS12-020: اجرای کد از راه دور در پروتکل RDP',
                 'description': 'در پیاده\u200cسازی پروتکل دسکتاپ از راه دور (RDP) روی ویندوز، آسیب\u200cپذیری اجرای '
                                'کد از راه دور وجود دارد. این آسیب\u200cپذیری به دلیل نحوه دسترسی RDP به شیء حافظه است '
                                'که به درستی مقداردهی یا حذف نشده است. مهاجم می\u200cتواند با ارسال بسته\u200cهای RDP '
                                'خاص سیستم را وادار به اجرای کد دلخواه کند.',
                 'solution': 'بروزرسانی\u200cهای ویندوز را نصب کنید. مایکروسافت اصلاحاتی برای ویندوز XP، 2003، Vista، '
                             '2008، 7 و 2008 R2 منتشر کرده است. برای ویندوز 2000 نیز نیاز به قرارداد پشتیبانی ویژه با '
                             'مایکروسافت است.',
                 'see_also': 'https://docs.microsoft.com/en-us/security-updates/SecurityBulletins/2012/ms12-020'},
    '69552': {   'pluginName': 'پیکربندی ناامن Oracle TNS',
                 'description': 'Oracle TNS اجازه می\u200cدهد سرویس\u200cها از هاست\u200cهای راه دور ثبت شوند. مهاجم '
                                'می\u200cتواند از این مسئله برای هدایت داده\u200cها از سرور یا کلاینت پایگاه داده به '
                                'سیستم دلخواه خود استفاده کند. این امکان به مهاجم اجازه می\u200cدهد نمونه\u200cهای '
                                'پایگاه داده را دستکاری کند و حملات Denial of Service انجام دهد.',
                 'solution': 'دستورالعمل\u200cهای Oracle را اعمال کنید.',
                 'see_also': 'https://web.archive.org/web/20170224151815/https://blogs.oracle.com/security/entry/security_alert_for_cve_2012\n'
                             'https://www.oracle.com/technetwork/topics/security/alert-cve-2012-1675-1608180.html\n'
                             'https://seclists.org/fulldisclosure/2012/Apr/204'},
    '55786': {   'pluginName': 'شناسایی نسخه پشتیبانی نشده Oracle Database',
                 'cve': 'CVE-2024-22252, CVE-2024-22253, CVE-2024-22254, CVE-2024-22255',
                 'description': 'بر اساس نسخه گزارش شده، نسخه نصب شده Oracle Database روی میزبان مورد نظر دیگر '
                                'پشتیبانی نمی\u200cشود. عدم پشتیبانی به این معنی است که هیچ وصله امنیتی جدیدی توسط '
                                'فروشنده برای این محصول منتشر نخواهد شد و در نتیجه احتمال وجود '
                                'آسیب\u200cپذیری\u200cهای امنیتی در این نسخه بسیار بالا است.',
                 'solution': 'سیستم را به نسخه\u200cای از Oracle Database که در حال حاضر پشتیبانی می\u200cشود ارتقا '
                             'دهید.',
                 'severity': '4',
                 'risk_factor': 'Critical',
                 'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:C/I:C/A:C',
                 'plugin_output': 'منبع نسخه: TNSLSNR برای: نسخه 11.2.0.3.0 نسخه نصب شده: 11.2.0.3.0 نسخه\u200cهای '
                                  'پشتیبانی شده: 19c / 21c',
                 'see_also': 'http://www.nessus.org/u?ccd068d1',
                 'plugin_type': 'combined',
                 'unsupported_by_vendor': 'true'},
    '90022': {   'pluginName': 'OpenSSH کمتر از 7.2 دور زدن امنیتی بازگشت X11 غیرقابل اعتماد',
                 'description': 'بر اساس بنر شناسایی شده، نسخه OpenSSH در حال اجرا روی میزبان مورد نظر قدیمی\u200cتر '
                                'از 7.2 است. این نسخه به دلیل یک آسیب\u200cپذیری در ssh(1) که هنگام بازگشت از انتقال '
                                'غیرقابل اعتماد X11 به انتقال قابل اعتماد (وقتی افزونه SECURITY توسط سرور X غیرفعال '
                                'شده باشد) رخ می\u200cدهد، آسیب\u200cپذیر است. این آسیب\u200cپذیری می\u200cتواند منجر '
                                'به اتصالات X11 غیرقابل اعتماد شود که توسط مهاجم از راه دور قابل سوءاستفاده است.',
                 'solution': 'سیستم را به OpenSSH نسخه 7.2 یا بالاتر ارتقا دهید.',
                 'severity': '4',
                 'risk_factor': 'High',
                 'cve': 'CVE-2016-1908',
                 'cvss3_base_score': '9.8',
                 'cvss3_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                 'cvss_base_score': '7.5',
                 'plugin_output': 'منبع نسخه: SSH-2.0-OpenSSH_6.6\nنسخه نصب شده: 6.6\nنسخه اصلاح شده: 7.2',
                 'see_also': 'http://www.openssh.com/txt/release-7.2',
                 'vuln_publication_date': '2016/02/29',
                 'patch_publication_date': '2016/02/29',
                 'exploit_available': 'false',
                 'exploitability_ease': 'No known exploits are available'},
    '176249': {   'pluginName': 'ESXi < 7.0 Reflected Denial of Service',
                  'description': 'میزبان VMware ESXi راه دور نسخه کمتر از 7.0 دارد و تحت تاثیر آسیب\u200cپذیری منع '
                                 'سرویس بازتابی است. پروتکل Service Location Protocol (SLP) به مهاجم غیرمجاز اجازه '
                                 'می\u200cدهد سرویس\u200cهای دلخواه را ثبت کند که می\u200cتواند برای انجام حمله منع '
                                 'سرویس با فاکتور تقویت قابل توجه استفاده شود. توجه داشته باشید که Nessus صرفاً به '
                                 'نسخه گزارش شده توسط برنامه اتکا کرده است و تست مستقیمی انجام نداده است.',
                  'solution': 'ESXi را به نسخه 7.0 U2c، ESXi 8.0 GA یا نسخه\u200cهای جدیدتر ارتقا دهید یا پروتکل SLP '
                              'را غیرفعال کنید.',
                  'severity': '3',
                  'risk_factor': 'High',
                  'cvss_base_score': '7.8',
                  'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:N/I:N/A:C',
                  'plugin_output': 'نسخه ESXi: 6.7\nنسخه اصلاح شده: 7.0',
                  'see_also': 'http://www.nessus.org/u?117c4e79\nhttps://kb.vmware.com/s/article/76372',
                  'plugin_type': 'remote',
                  'exploit_available': 'true',
                  'exploitability_ease': 'Exploits are available'},
    '192568': {   'pluginName': 'VMware ESXi 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0016)',
                  'description': 'نسخه VMware ESXi نصب شده روی میزبان راه دور قبل از 6.7 P07 یا 7.x قبل از 7.0 Update '
                                 '3e است. بنابراین تحت تأثیر چندین آسیب\u200cپذیری است که در توصیه\u200cنامه '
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
                                 'اعتماد کرده است.',
                  'solution': 'به VMware ESXi نسخه 6.7 P07 یا 7.0 U3e یا نسخه\u200cهای بالاتر ارتقاء دهید.',
                  'severity': '2',
                  'risk_factor': 'Low',
                  'cvss_base_score': '2.1',
                  'cvss_vector': 'CVSS2#AV:L/AC:L/Au:N/C:P/I:N/A:N',
                  'cvss3_base_score': '5.5',
                  'cvss3_vector': 'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
                  'plugin_type': 'remote',
                  'plugin_publication_date': '2024/03/26',
                  'plugin_modification_date': '2024/05/20',
                  'synopsis': 'میزبان راه دور VMware ESXi تحت تأثیر چندین آسیب\u200cپذیری است.',
                  'plugin_output': 'ESXi version    : 6.7\n'
                                   'Installed build : 18828794\n'
                                   'Fixed build     : 6.7 P07 (19898906)',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0016.html',
                  'exploit_available': 'false',
                  'exploitability_ease': 'No known exploits are available'},
    '168828': {   'pluginName': 'ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0030)',
                  'description': 'میزبان VMware ESXi راه دور با نسخه 6.5، 6.7 یا 7.0 به چندین آسیب\u200cپذیری مبتلا '
                                 'است، به شرح زیر:\n'
                                 '- یک مشکل خرابی حافظه که می\u200cتواند منجر به فرار از سندباکس ESXi شود. '
                                 '(CVE-2022-31696)\n'
                                 '- آسیب\u200cپذیری سرریز هِیپ که می\u200cتواند برای افشای اطلاعات مورد سوء استفاده '
                                 'قرار گیرد. (CVE-2022-31699)\n'
                                 'توجه داشته باشید که Nessus فقط به نسخه گزارش شده توسط برنامه اتکا کرده و تست مستقیمی '
                                 'انجام نداده است.',
                  'solution': 'به\u200cروزرسانی یا رفع\u200cمشکل مناسب را طبق توصیه تولیدکننده اعمال کنید.',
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
                  'iava': '2022-A-0513'},
    '152102': {   'pluginName': 'Microsoft Windows EFSRPC NTLM Reflection Elevation of Privilege (PetitPotam) (Remote)',
                  'description': 'میزبان راه دور تحت تأثیر آسیب\u200cپذیری افزایش امتیاز NTLM Reflection شناخته شده به '
                                 'نام "PetitPotam" قرار دارد. یک مهاجم از راه دور و بدون احراز هویت می\u200cتواند با '
                                 'ارسال درخواست خاص EFSRPC، میزبان آسیب\u200cپذیر را مجبور به اتصال به سرور مخرب کند. '
                                 'سپس مهاجم می\u200cتواند از یک NTLM relay برای جعل هویت میزبان هدف و احراز هویت در '
                                 'سرویس\u200cهای راه دور استفاده کند.\n'
                                 '\n'
                                 'یکی از سناریوهای حمله که در KB5005413 توضیح داده شده، استفاده از این آسیب\u200cپذیری '
                                 'برای شروع جلسه NTLM به عنوان حساب ماشین کنترل\u200cکننده دامنه است. این جلسه سپس به '
                                 'یک میزبان Active Directory Certificate Services (AD CS) منتقل می\u200cشود تا '
                                 'گواهی\u200cنامه دریافت شود. این گواهی\u200cنامه می\u200cتواند برای حرکت جانبی در '
                                 'محیط دامنه استفاده شود.',
                  'solution': 'بروزرسانی\u200cهای ارائه شده توسط تولیدکننده را اعمال کنید. اختیاری: به '
                              'راهنمایی\u200cهای مایکروسافت در KB5005413 برای کاهش ریسک مراجعه کنید. همچنین '
                              'می\u200cتوان فیلترهای RPC را برای مسدود کردن دسترسی از راه دور به UUID های رابط مورد '
                              'نیاز برای این آسیب\u200cپذیری پیاده\u200cسازی کرد.',
                  'severity': '3',
                  'risk_factor': 'Medium',
                  'cvss_base_score': '7.5',
                  'cvss_vector': 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
                  'plugin_output': 'Nessus توانست آسیب\u200cپذیری انعکاس NTLM را با ارسال درخواست زیر بهره\u200cبرداری '
                                   'کند:\n'
                                   '0x00:  20 00 00 00 00 00 00 00 20 00 00 00 5C 00 5C 00\n'
                                   '0x10:  31 00 37 00 32 00 2E 00 31 00 36 00 2E 00 38 00\n'
                                   '0x20:  2E 00 31 00 30 00 5C 00 74 00 65 00 73 00 74 00\n'
                                   '0x30:  5C 00 53 00 65 00 74 00 74 00 69 00 6E 00 67 00\n'
                                   '0x40:  73 00 2E 00 69 00 6E 00 69 00 00 00 00 00 00 00\n'
                                   '0x50:  00 00\n'
                                   '\n'
                                   'و پاسخ زیر را دریافت کرد:\n'
                                   '0x00:  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\n'
                                   '0x10:  00 00 00 00 35 00 00 00',
                  'see_also': 'https://github.com/topotam/PetitPotam\n'
                              'https://kb.cert.org/vuls/id/405600\n'
                              'https://msrc.microsoft.com/update-guide/vulnerability/ADV210003\n'
                              'http://www.nessus.org/u?d0ab9e93',
                  'plugin_type': 'remote',
                  'exploit_available': 'true',
                  'exploitability_ease': 'Exploits are available',
                  'exploited_by_malware': 'true',
                  'exploited_by_nessus': 'true',
                  'iava': '2021-A-0374-S'},
    '42873': {   'pluginName': 'پشتیبانی از مجموعه رمزهای SSL با قدرت متوسط (SWEET32)',
                 'description': 'میزبان راه دور از cipherهایی در SSL استفاده می\u200cکند که رمزنگاری با قدرت متوسط '
                                'ارائه می\u200cدهند. از دید Nessus، رمزنگاری متوسط شامل الگوریتم\u200cهایی با طول کلید '
                                'بین 64 بیت تا کمتر از 112 بیت، یا استفاده از مجموعه رمزنگاری 3DES است.\n'
                                '\n'
                                'اگر مهاجم در همان شبکه فیزیکی میزبان باشد، دور زدن رمزنگاری متوسط به\u200cطور '
                                'قابل\u200cتوجهی آسان\u200cتر است.',
                 'solution': 'در صورت امکان، نرم\u200cافزار آسیب\u200cپذیر را طوری پیکربندی کنید که از cipherهای با '
                             'قدرت متوسط استفاده نکند.',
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
                 'synopsis': 'سرویس راه دور از cipherهای با قدرت رمزنگاری متوسط در SSL پشتیبانی می\u200cکند.',
                 'vuln_publication_date': '2016/08/24',
                 'plugin_output': 'Cipherهای با قدرت متوسط (کلید بین ۶۴ تا کمتر از ۱۱۲ بیت یا 3DES):\n'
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
                                  '(Auth)، روش رمزنگاری متقارن (Encrypt)، کد احراز پیام (MAC)',
                 'cve': ['CVE-2016-2183'],
                 'see_also': 'https://www.openssl.org/blog/blog/2016/08/24/sweet32/\nhttps://sweet32.info'},
    '84638': {   'pluginName': 'OpenSSH کمتر از 6.9 آسیب\u200cپذیری\u200cهای متعدد',
                 'description': 'طبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور قدیمی\u200cتر از 6.9 است. '
                                'بنابراین آسیب\u200cپذیر به چندین مشکل امنیتی زیر است:\n'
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
                                '- خطای خواندن خارج از محدوده هنگام پردازش گزینه EscapeChar در پیکربندی.',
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
                 'synopsis': 'سرور SSH نصب\u200cشده روی میزبان راه دور به چندین آسیب\u200cپذیری امنیتی دچار است.',
                 'vuln_publication_date': '2015/07/01',
                 'plugin_output': 'منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'
                                  '  نسخه نصب\u200cشده     : 6.6\n'
                                  '  نسخه اصلاح\u200cشده   : 6.9',
                 'cve': ['CVE-2015-5352'],
                 'bid': ['75525'],
                 'see_also': 'http://www.openssh.com/txt/release-6.9\nhttp://www.nessus.org/u?725c4682'},
    '106608': {   'pluginName': 'OpenSSH 5.4 کمتر از 7.1p2 آسیب\u200cپذیری\u200cهای متعدد',
                  'description': 'طبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور یکی از موارد زیر است:\n'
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
                                 'گزارش\u200cشده توسط خود نرم\u200cافزار استناد کرده است.',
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
                  'synopsis': 'سرور SSH نصب\u200cشده روی میزبان راه دور دارای چندین آسیب\u200cپذیری امنیتی است.',
                  'vuln_publication_date': '2016/01/14',
                  'plugin_output': 'منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'
                                   '  نسخه نصب\u200cشده     : 6.6\n'
                                   '  نسخه اصلاح\u200cشده   : 7.1p2 / 7.2',
                  'cve': ['CVE-2016-0777', 'CVE-2016-0778'],
                  'bid': ['80695', '80698'],
                  'see_also': 'http://www.openssh.com/txt/release-7.1p2'},
    '93194': {   'pluginName': 'OpenSSH کمتر از 7.3 آسیب\u200cپذیری\u200cهای متعدد',
                 'description': 'طبق بنر سرویس، نسخه OpenSSH در حال اجرا روی میزبان راه دور قبل از 7.3 است.\n'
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
                                'اعلام\u200cشده توسط برنامه استناد کرده است.',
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
                 'synopsis': 'سرور SSH نصب\u200cشده روی میزبان راه دور دارای چندین آسیب\u200cپذیری امنیتی است.',
                 'vuln_publication_date': '2016/08/01',
                 'plugin_output': 'منبع نسخه        : SSH-2.0-OpenSSH_6.6\n'
                                  '  نسخه نصب\u200cشده     : 6.6\n'
                                  '  نسخه اصلاح\u200cشده   : 7.3',
                 'cve': ['CVE-2015-8325', 'CVE-2016-6515', 'CVE-2016-6210'],
                 'bid': ['86187', '92212'],
                 'see_also': 'http://www.openssh.com/txt/release-7.3\n'
                             'https://marc.info/?l=openbsd-announce&m=147005433429403'},
    '96151': {   'pluginName': 'OpenSSH کمتر از 7.4 آسیب\u200cپذیری\u200cهای متعدد',
                 'description': 'طبق بنر برنامه، نسخه OpenSSH که روی هاست راه دور اجرا می\u200cشود، قدیمی\u200cتر از '
                                '7.4 است و بنابراین به چندین آسیب\u200cپذیری مختلف دچار است:\n'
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
                                'توسط برنامه اکتفا کرده است.',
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
                 'synopsis': 'سرور SSH در هاست راه دور به چندین آسیب\u200cپذیری دچار است.',
                 'vuln_publication_date': '2016/12/19',
                 'plugin_output': 'Version source    : SSH-2.0-OpenSSH_6.6\n'
                                  '  Installed version : 6.6\n'
                                  '  Fixed version     : 7.4',
                 'cve': ['CVE-2016-10009', 'CVE-2016-10010', 'CVE-2016-10011', 'CVE-2016-10012', 'CVE-2016-10708'],
                 'bid': ['94968', '94972', '94975', '94977'],
                 'see_also': 'http://www.openssh.com/txt/release-7.4'},
    '35291': {   'pluginName': 'گواهینامه SSL امضا شده با الگوریتم هش ضعیف',
                 'description': 'خدمت راه دور از یک زنجیره گواهینامه SSL استفاده می\u200cکند که با الگوریتم هش ضعیف '
                                '(مانند MD2، MD4، MD5 یا SHA1) امضا شده است. این الگوریتم\u200cهای امضا به حملات '
                                'برخورد (collision attacks) آسیب\u200cپذیر هستند. یک مهاجم می\u200cتواند از این '
                                'آسیب\u200cپذیری استفاده کرده و گواهینامه\u200cای با همان امضای دیجیتال تولید کند و '
                                'خود را به عنوان سرویس آسیب\u200cدیده جا بزند.\n'
                                '\n'
                                'توجه داشته باشید که این افزونه تمام زنجیره\u200cهای گواهینامه SSL امضا شده با SHA-1 '
                                'که بعد از 1 ژانویه 2017 منقضی می\u200cشوند را به عنوان آسیب\u200cپذیر گزارش '
                                'می\u200cکند. این مطابق با روند حذف تدریجی الگوریتم هش SHA-1 توسط گوگل است.\n'
                                '\n'
                                'گواهینامه\u200cهایی که در پایگاه داده CA مربوط به Nessus (known_CA.inc) قرار دارند، '
                                'نادیده گرفته شده\u200cاند.',
                 'solution': 'با مرکز صدور گواهینامه تماس گرفته و درخواست صدور مجدد گواهینامه SSL با الگوریتم هش '
                             'قوی\u200cتر کنید.',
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
                 'see_also': 'https://tools.ietf.org/html/rfc3279\n'
                             'http://www.nessus.org/u?9bb87bf2\n'
                             'http://www.nessus.org/u?e120eea1\n'
                             'http://www.nessus.org/u?5d894816\n'
                             'http://www.nessus.org/u?51db68aa\n'
                             'http://www.nessus.org/u?9dc7bfba',
                 'plugin_output': 'گواهینامه\u200cهای زیر بخشی از زنجیره گواهینامه ارسال شده توسط هاست راه دور '
                                  'بوده\u200cاند، اما حاوی هش\u200cهایی هستند که ضعیف محسوب می\u200cشوند.\n'
                                  '\n'
                                  'Subject             : CN=SSL_Self_Signed_Fallback\n'
                                  'Signature Algorithm : SHA-1 With RSA Encryption\n'
                                  'Valid From          : May 07 07:13:59 2025 GMT\n'
                                  'Valid To            : May 07 07:13:59 2055 GMT\n'
                                  'Raw PEM certificate : \n'
                                  '-----BEGIN CERTIFICATE-----\n'
                                  'MIIDADCCAeigAwIBAgIQP+kqXuZHf7FJJIl/Gt/jBzANBgkqhkiG9w0BAQUFADA7MTkwNwYDVQQDHjAAUwBTAEwAXwBTAGUAbABmAF8AUwBpAGcAbgBlAGQAXwBGAGEAbABsAGIAYQBjAGswIBcNMjUwNTA3MDcxMzU5WhgPMjA1NTA1MDcwNzEzNTlaMDsxOTA3BgNVBAMeMABTAFMATABfAFMAZQBsAGYAXwBTAGkAZwBuAGUAZABfAEYAYQBsAGwAYgBhAGMAazCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMUciNdyTC3ZPR2W7yKdnxGKoGUaIkpXU4xubw6XLQPm3X5C3bAvUaszm+jwR8AvJ2r2MH2xLsDZaMhczmDpWH6woH3yYrk0cbU66QqNfb6brK/WewKZdO4OvvSi9z2mqaagd6VctaM8HHGMMisccPGaL+8aJMOU1QKR67dFMgGgkXbAeTG68p1TWDRUdQb5IeBA8FSeX8iujQpB2MJWY48uDhCPD+2QWmihQWFqxjC7JYftK24oWxdtmI8RWOY0uHXtWp/yoaQLtX35Tnc3kwCyNlZBO1Up3H1dxMlPQb2sma1/RFgomYR6g2LnQjSx/GcC91POpWpgnODNlOwZzg0CAwEAATANBgkqhkiG9w0BAQUFAAOCAQEAp51716ym5YICIAf3z3DsV+WoFXmSnqtw4543yttQSUb60hdq4x2gn2WzOBXqeWrDhRieT2GcBNQfXf4OsIsoPa6z1H5rKLM2VGZ6W2x6xMx797Uys1BKyPS/8R+6Pg/nTbDB0xFzpUrxjvw8zSZJutdoI7nvJwEX12g5gwi24trvJYNtXn8s017xKsSYLMsvsCnVqu0oO1jN2XSILehb5NZuc5FV0vXCscaVVxsUCXa8ju2a1vug8FzjkKnm99xUy1TsPZ/HhIoQu5oLvHYIHqVPahmFFnmux1XI182TKb/V5r4rtvE+76/n3qE7emCvfoU0gWrxFmZL3R48M/gzBQ==\n'
                                  '-----END CERTIFICATE-----'},
    '57582': {   'pluginName': 'SSL Self-Signed Certificate',
                 'description': 'زنجیره گواهی X.509 این سرویس توسط یک مرجع صدور گواهی معتبر امضا نشده است. اگر میزبان '
                                'راه دور یک سرویس عمومی و در محیط تولید باشد، این موضوع باعث می\u200cشود استفاده از '
                                'SSL بی\u200cفایده شود، چرا که هر کسی می\u200cتواند حمله مرد میانی (MITM) علیه میزبان '
                                'راه دور انجام دهد.\n'
                                '\n'
                                'توجه داشته باشید که این پلاگین زنجیره\u200cهایی که به گواهی\u200cهایی ختم '
                                'می\u200cشوند که خودامضا نیستند اما توسط یک مرجع صدور گواهی ناشناخته امضا شده\u200cاند '
                                'را بررسی نمی\u200cکند.',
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
                 'synopsis': 'زنجیره گواهی SSL این سرویس با یک گواهی خودامضا و ناشناخته به پایان می\u200cرسد.',
                 'plugin_output': 'گواهی زیر در رأس زنجیره گواهی ارسال\u200cشده توسط میزبان راه دور یافت شد، اما '
                                  'خودامضا است و در لیست مراجع صدور گواهی شناخته شده نیست:\n'
                                  '\n'
                                  '|-Subject : CN=CA/DC=VCWan/DC=Local/C=US/ST=California/O=VCWan.tamin.org/OU=VMware '
                                  'Engineering'},
    '51192': {   'pluginName': 'SSL Certificate Cannot Be Trusted',
                 'description': 'گواهی X.509 سرور قابل اعتماد نیست. این وضعیت ممکن است به سه صورت رخ دهد که زنجیره '
                                'اعتماد در آنها شکسته می\u200cشود:\n'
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
                                'افزایش می\u200cدهد.',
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
                 'plugin_output': 'گواهی زیر در رأس زنجیره گواهی ارسال\u200cشده توسط میزبان راه دور یافت شد، اما توسط '
                                  'یک مرجع صدور گواهی ناشناس امضا شده است:\n'
                                  '\n'
                                  '|-Subject : C=US/ST=California/L=Palo Alto/O=VMware/OU=VMware '
                                  'Engineering/CN=esx2.shroudehen.org/E=vmca@vmware.com\n'
                                  '|-Issuer  : CN=CA/DC=VCWan/DC=Local/C=US/ST=California/O=VCWan.tamin.org/OU=VMware '
                                  'Engineering'},
    '192466': {   'pluginName': 'VMware ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0020)',
                  'description': 'میزبان راه دور VMware ESXi نسخه 6.5، 6.7 یا 7.0 است و تحت تأثیر چندین '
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
                                 'اعتماد کرده است.',
                  'solution': 'پچ یا راه\u200cحل مناسب ارائه شده در توصیه\u200cنامه فروشنده را اعمال کنید.',
                  'severity': '2',
                  'risk_factor': 'Medium',
                  'cvss_base_score': '6.8',
                  'cvss_vector': 'CVSS2#AV:N/AC:L/Au:S/C:C/I:N/A:N',
                  'cvss3_base_score': '6.5',
                  'cvss3_vector': 'CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',
                  'plugin_type': 'remote',
                  'plugin_publication_date': '2024/03/22',
                  'plugin_modification_date': '2024/03/25',
                  'synopsis': 'میزبان راه دور VMware ESXi تحت تأثیر چندین آسیب\u200cپذیری است.',
                  'plugin_output': 'ESXi version    : 6.7\nInstalled build : 18828794\nFixed build     : 19997733',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0020.html',
                  'exploit_available': 'false',
                  'exploitability_ease': 'No known exploits are available',
                  'vmsa': '2022-0020',
                  'cea-id': 'CEA-2022-0026',
                  'vuln_publication_date': '2022/07/12',
                  'xref': ['VMSA:2022-0020', 'CEA-ID:CEA-2022-0026']},
    '11138': {   'pluginName': 'Citrix Published Applications Remote Enumeration',
                 'description': 'امکان دارد یک مهاجم از راه دور بتواند برنامه\u200cهای منتشر شده که روی سرور Citrix '
                                'آسیب\u200cپذیر مجاز هستند را فهرست کند.',
                 'solution': 'برای نکات امنیتی مرتبط با این سرویس، به توصیه\u200cنامه\u200cهای مرجع شده مراجعه کنید.',
                 'severity': '2',
                 'risk_factor': 'Medium',
                 'cvss_base_score': '5.0',
                 'cvss_vector': 'CVSS2#AV:N/AC:L/Au:N/C:P/I:N/A:N',
                 'cvss_temporal_score': '3.7',
                 'cvss_temporal_vector': 'CVSS2#E:U/RL:OF/RC:C',
                 'plugin_type': 'remote',
                 'plugin_publication_date': '2002/10/09',
                 'plugin_modification_date': '2020/12/22',
                 'synopsis': 'سرویس راه دور Citrix تحت تأثیر آسیب\u200cپذیری افشای اطلاعات است.',
                 'exploit_available': 'true',
                 'exploitability_ease': 'No exploit is required',
                 'script_version': '1.26',
                 'see_also': 'https://packetstormsecurity.com/files/29932/hackingcitrix.txt.html\n'
                             'https://seclists.org/bugtraq/2002/Sep/292'},
    '162529': {   'pluginName': 'SMB NULL Session Authentication (Domain Controller)',
                  'description': 'میزبان راه دور در حال اجرای پروتکل SMB است. امکان ورود به pipe های netlogon، lsarpc '
                                 'یا samr با استفاده از جلسه NULL (بدون نام کاربری یا رمز عبور) وجود دارد.\n'
                                 '\n'
                                 'با توجه به پیکربندی، ممکن است مهاجم از راه دور و بدون احراز هویت بتواند از این '
                                 'آسیب\u200cپذیری برای کسب اطلاعات در مورد میزبان راه دور استفاده کند.',
                  'solution': 'لطفاً با فروشنده محصول تماس بگیرید تا راه\u200cحل\u200cهای پیشنهادی را دریافت کنید.',
                  'severity': '0',
                  'risk_factor': 'None',
                  'plugin_type': 'remote',
                  'plugin_publication_date': '2022/06/24',
                  'plugin_modification_date': '2022/06/24',
                  'synopsis': 'امکان ورود به میزبان ویندوز راه دور با استفاده از جلسه NULL وجود دارد.',
                  'plugin_output': 'امکان اتصال به pipeهای زیر وجود داشت:\n  - netlogon\n  - lsarpc\n  - samr'},
    '104743': {   'pluginName': 'TLS Version 1.0 Protocol Detection',
                  'description': 'سرویس راه دور اتصالات رمزنگاری شده با استفاده از TLS نسخه 1.0 را می\u200cپذیرد. TLS '
                                 '1.0 دارای تعدادی اشکال رمزنگاری است. پیاده\u200cسازی\u200cهای مدرن TLS 1.0 برخی از '
                                 'این مشکلات را کاهش داده\u200cاند، اما نسخه\u200cهای جدیدتر TLS مانند 1.2 و 1.3 برای '
                                 'مقابله با این اشکالات طراحی شده\u200cاند و باید هر زمان ممکن استفاده شوند.\n'
                                 '\n'
                                 'از 31 مارس 2020، نقاط پایانی که TLS 1.2 یا بالاتر را فعال نکرده\u200cاند، دیگر '
                                 'به\u200cدرستی با مرورگرهای اصلی و فروشندگان بزرگ کار نخواهند کرد.\n'
                                 '\n'
                                 'استاندارد PCI DSS نسخه 3.2 الزامی می\u200cکند که TLS 1.0 به طور کامل تا 30 ژوئن 2018 '
                                 'غیرفعال شود، به جز ترمینال\u200cهای POS POI (و نقاط پایان SSL/TLS که به آن\u200cها '
                                 'متصل می\u200cشوند) که بتوان تأیید کرد در برابر هیچ آسیب\u200cپذیری '
                                 'شناخته\u200cشده\u200cای آسیب\u200cپذیر نیستند.',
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
                  'synopsis': 'سرویس راه دور ترافیک را با استفاده از نسخه قدیمی TLS رمزنگاری می\u200cکند.',
                  'plugin_output': 'TLSv1 فعال است و سرور حداقل یک الگوریتم رمزنگاری پشتیبانی می\u200cکند.',
                  'script_version': '1.10',
                  'see_also': 'https://tools.ietf.org/html/draft-ietf-tls-oldversions-deprecate-00',
                  'xref': 'CWE:327'},
    '157288': {   'pluginName': 'TLS Version 1.1 Deprecated Protocol',
                  'description': 'سرویس راه دور اتصالات رمزنگاری شده با استفاده از TLS 1.1 را می\u200cپذیرد. TLS 1.1 '
                                 'از الگوریتم\u200cهای رمزنگاری جدید و توصیه\u200cشده پشتیبانی نمی\u200cکند. '
                                 'الگوریتم\u200cهایی که رمزنگاری را پیش از محاسبه MAC انجام می\u200cدهند و '
                                 'حالت\u200cهای رمزنگاری احراز هویت\u200cشده مانند GCM با TLS 1.1 قابل استفاده '
                                 'نیستند.\n'
                                 '\n'
                                 'از تاریخ 31 مارس 2020، نقاط پایانی که از TLS 1.2 یا بالاتر پشتیبانی نمی\u200cکنند، '
                                 'دیگر به\u200cدرستی با مرورگرها و فروشندگان بزرگ کار نخواهند کرد.',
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
                  'synopsis': 'سرویس راه دور ترافیک را با استفاده از نسخه قدیمی TLS رمزنگاری می\u200cکند.',
                  'plugin_output': 'TLSv1.1 فعال است و سرور حداقل یک الگوریتم رمزنگاری را پشتیبانی می\u200cکند.',
                  'script_version': '1.4',
                  'see_also': 'https://datatracker.ietf.org/doc/html/rfc8996, http://www.nessus.org/u?c8ae820d',
                  'xref': 'CWE:327'},
    '45411': {   'pluginName': 'SSL Certificate with Wrong Hostname',
                 'description': 'فیلد commonName (CN) در گواهی SSL ارائه\u200cشده برای این سرویس مربوط به ماشین دیگری '
                                'است.',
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
                 'plugin_output': 'شناسه\u200cهایی که Nessus شناسایی کرده:\n'
                                  '\n'
                                  '  182.16.142.9\n'
                                  '  182.16.142.9\n'
                                  '\n'
                                  'Common Name در گواهی:\n'
                                  '\n'
                                  '  ShobAD1.ShRoudehen.org',
                 'script_version': '1.20'},
    '10539': {   'pluginName': 'DNS Server Recursive Query Cache Poisoning Weakness',
                 'description': 'امکان دارد سرور DNS راه دور، به درخواست\u200cهایی برای نام\u200cهای دامنهٔ شخص ثالث '
                                'پاسخ دهد.\n'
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
                                'منع سرویس (DoS) به عنوان واسطه استفاده شود.',
                 'solution': 'محدودسازی پرس\u200cوجوهای بازگشتی فقط به میزبان\u200cهایی که باید از این سرور DNS '
                             'استفاده کنند (مانند میزبان\u200cهای LAN).\n'
                             '\n'
                             'در BIND 8 می\u200cتوانید از دستور `allow-recursion` در بخش `options` فایل named.conf '
                             'استفاده کنید.\n'
                             'در BIND 9، ابتدا یک گروه از آدرس\u200cهای داخلی را با `acl` تعریف کرده و سپس در بلوک '
                             'options بنویسید:\n'
                             '`allow-recursion { hosts_defined_in_acl };`\n'
                             '\n'
                             'اگر از نرم\u200cافزار DNS دیگری استفاده می\u200cکنید، به مستندات آن مراجعه کنید.',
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
                 'synopsis': 'سرور DNS راه دور اجازه اجرای query بازگشتی از سمت میزبان اسکن را می\u200cدهد.',
                 'plugin_output': '',
                 'script_version': '1.48',
                 'see_also': 'http://www.nessus.org/u?c4dcf24a',
                 'xref': 'CERT-CC:CA-1997-22',
                 'cve': 'CVE-1999-0024',
                 'bid': ['136', '678'],
                 'cpe': 'cpe:/a:isc:bind'},
    '187315': {   'pluginName': 'SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795)',
                  'cve': 'CVE-2023-48795',
                  'severity': '2',
                  'description': 'سرور SSH از راه دور در برابر ضعف امنیتی "حذف پیشوند" در حملات مرد میانی (Terrapin) '
                                 'آسیب\u200cپذیر است. این ضعف به مهاجم مرد میانی امکان می\u200cدهد که بررسی یکپارچگی '
                                 'را دور بزند و امنیت ارتباط را کاهش دهد.\n'
                                 '\n'
                                 'توجه داشته باشید این بررسی تنها در صورتی انجام می\u200cشود که سرور SSH از الگوریتم '
                                 'ChaCha20-Poly1305 یا CBC با حالت Encrypt-then-MAC پشتیبانی کند و از روش\u200cهای '
                                 'مقابله با ضعف در تبادل کلید استفاده نکرده باشد. این بررسی نسخه نرم\u200cافزار '
                                 'آسیب\u200cپذیر را بررسی نمی\u200cکند.',
                  'solution': 'با فروشنده تماس بگیرید تا نسخه\u200cای با روش\u200cهای مقابله در تبادل کلید دریافت کنید '
                              'یا الگوریتم\u200cهای آسیب\u200cپذیر را غیرفعال کنید.',
                  'see_also': 'https://terrapin-attack.com/'},
    '10759': {   'pluginName': 'Web Server HTTP Header Internal IP Disclosure',
                 'cve': 'CVE-2000-0649',
                 'severity': '1',
                 'description': 'این آسیب\u200cپذیری ممکن است آدرس\u200cهای IP داخلی که معمولاً پشت فایروال NAT یا '
                                'سرور پروکسی مخفی شده\u200cاند را افشا کند.\n'
                                '\n'
                                'برای مثال، نسخه پیش\u200cفرض Microsoft IIS 4.0 این مشکل را دارد. این ضعف ممکن است '
                                'سایر وب\u200cسرورها، اپلیکیشن\u200cهای وب، پراکسی\u200cهای وب، Load Balancer ها و '
                                'تنظیمات نادرست مرتبط با ریدایرکت را نیز تحت تأثیر قرار دهد.',
                 'solution': 'پیکربندی پیشنهادی توسط فروشنده را اعمال کنید.',
                 'see_also': 'http://www.nessus.org/u?fe24f941\n'
                             'http://www.nessus.org/u?8e23582e\n'
                             'http://www.nessus.org/u?4eedfe2d'},
    '70658': {   'pluginName': 'SSH Server CBC Mode Ciphers Enabled',
                 'cve': 'CVE-2008-5161',
                 'severity': '1',
                 'description': 'سرور SSH به گونه\u200cای پیکربندی شده که از رمزنگاری با روش Cipher Block Chaining '
                                '(CBC) پشتیبانی می\u200cکند. این روش ممکن است به مهاجم امکان دهد پیام '
                                'رمزنگاری\u200cشده را به متن اصلی تبدیل کند.\n'
                                '\n'
                                'توجه داشته باشید که این بررسی تنها گزینه\u200cهای پیکربندی شده در SSH را بررسی '
                                'می\u200cکند و نسخه آسیب\u200cپذیر نرم\u200cافزار را بررسی نمی\u200cکند.',
                 'solution': 'با فروشنده تماس بگیرید یا از مستندات محصول برای غیرفعال\u200cسازی CBC و استفاده از '
                             'روش\u200cهای رمزنگاری امن\u200cتر مانند CTR یا GCM استفاده کنید.',
                 'see_also': ''},
    '153953': {   'pluginName': 'SSH Weak Key Exchange Algorithms Enabled',
                  'cve': '',
                  'severity': '1',
                  'description': 'سرور SSH به\u200cگونه\u200cای پیکربندی شده که اجازه استفاده از الگوریتم\u200cهای '
                                 'تبادل کلید ضعیف را می\u200cدهد.\n'
                                 '\n'
                                 'طبق سند پیشنهادی IETF با عنوان RFC9142، برخی الگوریتم\u200cها نباید استفاده شوند، '
                                 'مانند:\n'
                                 '\n'
                                 '  diffie-hellman-group-exchange-sha1\n'
                                 '  diffie-hellman-group1-sha1\n'
                                 '  gss-gex-sha1-*\n'
                                 '  gss-group1-sha1-*\n'
                                 '  gss-group14-sha1-*\n'
                                 '  rsa1024-sha1\n'
                                 '\n'
                                 'توجه کنید که این بررسی تنها گزینه\u200cهای فعال در SSH را بررسی می\u200cکند و نسخه '
                                 'نرم\u200cافزار را بررسی نمی\u200cکند.',
                  'solution': 'با فروشنده تماس بگیرید یا طبق مستندات، الگوریتم\u200cهای ضعیف را غیرفعال کنید.',
                  'see_also': 'https://datatracker.ietf.org/doc/html/rfc9142'},
    '78479': {   'pluginName': 'SSLv3 Padding Oracle On Downgraded Legacy Encryption Vulnerability (POODLE)',
                 'cve': 'CVE-2014-3566',
                 'severity': '1',
                 'description': 'سیستم میزبان به ضعف امنیتی افشای اطلاعات در حملات مرد میانی (MitM) موسوم به POODLE '
                                'آسیب\u200cپذیر است. این ضعف ناشی از نحوه مدیریت بایت\u200cهای padding در رمزگشایی '
                                'پیام\u200cهای رمزنگاری\u200cشده در حالت CBC در SSL 3.0 است.\n'
                                '\n'
                                'مهاجم می\u200cتواند در صورتی که بتواند اپلیکیشن قربانی را مجبور به ارسال مکرر داده '
                                'مشابه کند، یک بایت از متن رمزنگاری\u200cشده را تنها با 256 تلاش رمزگشایی کند.\n'
                                '\n'
                                'در صورتی که هر دو سمت ارتباط (کاربر و سرور) از SSLv3 پشتیبانی کنند، امکان بازگشت به '
                                'نسخه SSLv3 حتی در صورت پشتیبانی از TLS وجود دارد.\n'
                                '\n'
                                'مکانیزم TLS Fallback SCSV برای جلوگیری از این حملات بدون تأثیر بر کلاینت\u200cهای '
                                'قدیمی پیشنهاد شده، ولی فقط در صورتی عمل می\u200cکند که هم سرور و هم کلاینت از آن '
                                'پشتیبانی کنند.\n'
                                '\n'
                                'این آسیب\u200cپذیری مربوط به خود استاندارد SSLv3 است نه یک پیاده\u200cسازی خاص. تنها '
                                'راه مقابله کامل، غیرفعال\u200cسازی SSLv3 است.',
                 'solution': 'SSLv3 را غیرفعال کنید.\n'
                             '\n'
                             'در صورتی که غیرفعال\u200cسازی فوری ممکن نیست، مکانیزم TLS Fallback SCSV را فعال کنید تا '
                             'زمان قطع کامل پشتیبانی از SSLv3.',
                 'see_also': 'https://www.imperialviolet.org/2014/10/14/poodle.html\n'
                             'https://www.openssl.org/~bodo/ssl-poodle.pdf\n'
                             'https://tools.ietf.org/html/draft-ietf-tls-downgrade-scsv-00'},
    '69551': {   'pluginName': 'SSL Certificate Chain Contains RSA Keys Less Than 2048 bits',
                 'cve': '',
                 'description': 'حداقل یکی از گواهی\u200cهای X.509 ارسال\u200cشده توسط میزبان راه\u200cدور دارای کلیدی '
                                'با طول کمتر از 2048 بیت است. بر اساس استانداردهای صنعت که توسط انجمن CA/B تعریف شده، '
                                'گواهی\u200cهایی که پس از 1 ژانویه 2014 صادر می\u200cشوند باید حداقل 2048 بیت باشند.\n'
                                '\n'
                                'برخی مرورگرها ممکن است پس از این تاریخ کلیدهای کمتر از 2048 بیت را رد کنند. همچنین '
                                'برخی فروشندگان گواهی SSL ممکن است این گواهی\u200cها را پیش از این تاریخ ابطال کنند.\n'
                                '\n'
                                'توجه داشته باشید که Nessus گواهی\u200cهای ریشه\u200cای با کلید RSA کمتر از 2048 بیت '
                                'را در صورتی که قبل از 31 دسامبر 2010 صادر شده باشند، آسیب\u200cپذیر محسوب '
                                'نمی\u200cکند.',
                 'solution': 'گواهی با کلید RSA کمتر از 2048 بیت را با کلید قوی\u200cتر جایگزین کرده و تمامی '
                             'گواهی\u200cهایی که توسط آن امضا شده\u200cاند را مجدداً صادر کنید.',
                 'severity': '1',
                 'see_also': 'https://www.cabforum.org/wp-content/uploads/Baseline_Requirements_V1.pdf'},
    '25492': {   'pluginName': 'Firebird DataBase Server fbserver.exe p_cnct_count Value Remote Overflow',
                 'cve': 'CVE-2007-3181',
                 'description': 'نسخه Firebird نصب\u200cشده روی میزبان راه\u200cدور دارای آسیب\u200cپذیری overflow در '
                                'روتین پردازش پروتکل خود است. با ارسال درخواست خاصی از نوع "op_connect"، مهاجم '
                                'می\u200cتواند کدی را با دسترسی SYSTEM روی میزبان اجرا کند.',
                 'solution': 'به نسخه 2.0.1 یا بالاتر Firebird به\u200cروزرسانی کنید.',
                 'severity': '4',
                 'see_also': 'http://dvlabs.tippingpoint.com/advisory/TPTI-07-11\nhttp://www.nessus.org/u?1cb912c4'},
    '71049': {   'pluginName': 'SSH Weak MAC Algorithms Enabled',
                 'cve': '',
                 'description': 'سرور SSH پیکربندی شده تا الگوریتم\u200cهای MAC ضعیف مانند MD5 یا الگوریتم\u200cهای 96 '
                                'بیتی را بپذیرد.\n'
                                '\n'
                                'توجه: این افزونه فقط گزینه\u200cهای پیکربندی سرور SSH را بررسی می\u200cکند و نسخه '
                                'نرم\u200cافزار را بررسی نمی\u200cکند.',
                 'solution': 'با فروشنده تماس بگیرید یا مستندات محصول را بررسی کنید تا الگوریتم\u200cهای ضعیف مانند '
                             'MD5 و 96 بیتی را غیرفعال کنید.',
                 'severity': '1',
                 'see_also': ''},
    '10407': {   'pluginName': 'X Server Detection',
                 'cve': '',
                 'description': 'میزبان راه\u200cدور یک سرور X11 را اجرا می\u200cکند. X11 یک پروتکل client-server است '
                                'که برای نمایش برنامه\u200cهای گرافیکی راه\u200cدور به کار می\u200cرود.\n'
                                '\n'
                                'از آن\u200cجا که ترافیک X11 رمزگذاری نمی\u200cشود، ممکن است یک مهاجم بتواند اطلاعات '
                                'تبادل\u200cشده را شنود کند.',
                 'solution': 'دسترسی به این پورت را محدود کنید. در صورتی که از X11 استفاده نمی\u200cشود، پشتیبانی TCP '
                             'را در آن غیرفعال نمایید (-nolisten tcp).',
                 'severity': '1',
                 'see_also': ''},
    '30218': {   'pluginName': 'Terminal Services Encryption Level is not FIPS-140 Compliant',
                 'cve': '',
                 'description': 'سطح رمزگذاری سرویس Terminal Services در میزبان راه\u200cدور با استاندارد FIPS-140 '
                                'مطابقت ندارد.',
                 'solution': 'سطح رمزگذاری RDP را به گزینه 4 یعنی FIPS Compliant تغییر دهید.',
                 'severity': '1',
                 'see_also': ''},
    '151665': {   'pluginName': 'ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2021-0014)',
                  'cve': 'CVE-2021-21994, CVE-2021-21995',
                  'description': 'میزبان VMware ESXi با نسخه\u200cهای 6.5، 6.7 یا 7.0 دارای چندین آسیب\u200cپذیری '
                                 'است:\n'
                                 '\n'
                                 '- سرویس SFCB در ESXi دارای آسیب\u200cپذیری bypass احراز هویت است که مهاجم '
                                 'می\u200cتواند با ارسال درخواست خاصی به پورت 5989 آن را دور بزند. (CVE-2021-21994)\n'
                                 '\n'
                                 '- سرویس OpenSLP دارای آسیب\u200cپذیری DoS به دلیل خواندن خارج از محدوده در heap است '
                                 'که ممکن است با ارسال داده به پورت 427 باعث اختلال شود. (CVE-2021-21995)\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus فقط بر اساس نسخه گزارش\u200cشده برنامه، این '
                                 'آسیب\u200cپذیری\u200cها را اعلام می\u200cکند و تست مستقیمی انجام نمی\u200cدهد.',
                  'solution': 'وصله امنیتی مناسب را بر اساس راهنمایی فروشنده اعمال نمایید.',
                  'severity': '4',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2021-0014.html'},
    '146827': {   'pluginName': 'ESXi 6.5 / 6.7 / 7.0 RCE (VMSA-2021-0002)',
                  'cve': 'CVE-2021-21974',
                  'description': 'هاست VMware ESXi راه دور با نسخه\u200cهای 6.5، 6.7 یا 7.0، دارای آسیب\u200cپذیری '
                                 'اجرای کد از راه دور است. OpenSLP که در ESXi استفاده می\u200cشود (نسخه 7.0 قبل از '
                                 'ESXi70U1c-17325551، نسخه 6.7 قبل از ESXi670-202102401-SG، نسخه 6.5 قبل از '
                                 'ESXi650-202102101-SG) دارای آسیب\u200cپذیری سرریز پشته (heap-overflow) است. مهاجم '
                                 'مخربی که در همان سگمنت شبکه هاست ESXi حضور دارد و به پورت 427 دسترسی دارد، '
                                 'می\u200cتواند این مشکل را فعال کند و باعث اجرای کد از راه دور شود. توجه داشته باشید '
                                 'که Nessus این مشکل را تست نکرده و تنها به شماره نسخه گزارش\u200cشده توسط برنامه '
                                 'وابسته است.',
                  'solution': 'نصب پچ مناسب طبق توصیه\u200cهای ارائه\u200cشده در اطلاعیه فروشنده.',
                  'severity': '3',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2021-0002.html\n'
                              'http://www.nessus.org/u?090c6180'},
    '158494': {   'pluginName': 'ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2022-0004)',
                  'cve': 'CVE-2021-22040, CVE-2021-22041, CVE-2021-22042, CVE-2021-22043, CVE-2021-22050',
                  'description': 'هاست VMware ESXi راه دور با نسخه\u200cهای 6.5، 6.7 یا 7.0، دارای چندین '
                                 'آسیب\u200cپذیری است، از جمله: 1) آسیب\u200cپذیری استفاده پس از آزادسازی '
                                 '(use-after-free) در کنترلر XHCI USB در ESXi، Workstation و Fusion. مهاجم مخرب با '
                                 'دسترسی\u200cهای مدیریتی محلی روی ماشین مجازی می\u200cتواند این مشکل را برای اجرای کد '
                                 'به\u200cعنوان فرآیند VMX ماشین مجازی روی هاست بهره\u200cبرداری کند (CVE-2021-22040). '
                                 '2) آسیب\u200cپذیری دوبار-گرفتن (double-fetch) در کنترلر UHCI USB در ESXi، '
                                 'Workstation و Fusion، که به مهاجم با دسترسی\u200cهای مدیریتی محلی اجازه اجرای کد '
                                 'به\u200cعنوان فرآیند VMX را می\u200cدهد (CVE-2021-22041). 3) آسیب\u200cپذیری دسترسی '
                                 'غیرمجاز در ESXi به دلیل دسترسی VMX به بلیط\u200cهای احراز هویت settingsd. مهاجم با '
                                 'دسترسی\u200cهای محدود به فرآیند VMX می\u200cتواند به سرویس settingsd با امتیازات '
                                 'بالا دسترسی پیدا کند (CVE-2021-22042). توجه داشته باشید که Nessus این مشکلات را تست '
                                 'نکرده و تنها به شماره نسخه گزارش\u200cشده توسط برنامه وابسته است.',
                  'solution': 'نصب پچ مناسب طبق توصیه\u200cهای ارائه\u200cشده در اطلاعیه فروشنده.',
                  'severity': '3',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2022-0004.html'},
    '143221': {   'pluginName': 'ESXi 6.5 / 6.7 / 7.0 Multiple Vulnerabilities (VMSA-2020-0026)',
                  'cve': 'CVE-2020-4004, CVE-2020-4005',
                  'description': 'بر اساس شماره نسخه گزارش\u200cشده، هاست VMware ESXi راه دور با نسخه\u200cهای 6.5، '
                                 '6.7 یا 7.0 دارای چندین آسیب\u200cپذیری است: 1) خطای استفاده پس از آزادسازی '
                                 '(use-after-free) در کنترلر XHCI USB، که به مهاجم محلی بدون احراز هویت با '
                                 'دسترسی\u200cهای مدیریتی محلی روی ماشین مجازی اجازه می\u200cدهد کد را به\u200cعنوان '
                                 'فرآیند VMX ماشین مجازی روی هاست اجرا کند (CVE-2020-4004). 2) آسیب\u200cپذیری افزایش '
                                 'امتیاز در ESXi به دلیل مدیریت نادرست برخی تماس\u200cهای سیستمی. مهاجم محلی احراز '
                                 'هویت\u200cشده با دسترسی\u200cهای فرآیند VPM می\u200cتواند با ترکیب این مشکل با '
                                 'CVE-2020-4004، امتیازات بالاتری کسب کند (CVE-2020-4005). توجه داشته باشید که Nessus '
                                 'این مشکلات را تست نکرده و تنها به شماره نسخه گزارش\u200cشده توسط برنامه وابسته است.',
                  'solution': 'نصب پچ مناسب طبق توصیه\u200cهای ارائه\u200cشده در اطلاعیه فروشنده.',
                  'severity': '3',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2020-0026.html'},
    '83875': {   'pluginName': 'SSL/TLS Diffie-Hellman Modulus <= 1024 Bits (Logjam)',
                 'cve': 'CVE-2015-4000',
                 'description': 'هاست راه دور از اتصالات SSL/TLS با یک یا چند مدول Diffie-Hellman کمتر یا برابر با '
                                '1024 بیت پشتیبانی می\u200cکند. از طریق تحلیل رمزنگاری، شخص ثالث ممکن است بتواند راز '
                                'مشترک را در مدت زمان کوتاهی (بسته به اندازه مدول و منابع مهاجم) پیدا کند. این ممکن '
                                'است به مهاجم اجازه دهد متن ساده را بازیابی کند یا یکپارچگی اتصالات را نقض کند.',
                 'solution': 'پیکربندی مجدد سرویس برای استفاده از مدول Diffie-Hellman منحصربه\u200cفرد با اندازه 2048 '
                             'بیت یا بیشتر.',
                 'severity': '1',
                 'see_also': 'https://weakdh.org/'},
    '65821': {   'pluginName': 'SSL RC4 Cipher Suites Supported (Bar Mitzvah)',
                 'cve': 'CVE-2013-2566, CVE-2015-2808',
                 'description': 'هاست راه دور از رمزنگاری RC4 در یک یا چند مجموعه رمز (cipher suites) پشتیبانی '
                                'می\u200cکند. رمز RC4 در تولید جریان شبه\u200cتصادفی بایت\u200cها دارای نقص است، '
                                'به\u200cطوری که انحرافات کوچکی در جریان ایجاد می\u200cشود و تصادفی بودن آن کاهش '
                                'می\u200cیابد. اگر متن ساده به\u200cطور مکرر رمزنگاری شود (مانند کوکی\u200cهای HTTP) و '
                                'مهاجم بتواند تعداد زیادی (ده\u200cها میلیون) متن رمز شده به دست آورد، ممکن است بتواند '
                                'متن ساده را استخراج کند.',
                 'solution': 'در صورت امکان، برنامه آسیب\u200cپذیر را پیکربندی مجدد کنید تا از رمزهای RC4 استفاده '
                             'نشود. استفاده از TLS 1.2 با مجموعه\u200cهای AES-GCM، با توجه به پشتیبانی مرورگر و سرور '
                             'وب، توصیه می\u200cشود.',
                 'severity': '2',
                 'see_also': 'https://www.rc4nomore.com/\n'
                             'http://www.nessus.org/u?ac7327a0\n'
                             'http://cr.yp.to/talks/2013.03.12/slides.pdf\n'
                             'http://www.isg.rhul.ac.uk/tls/\n'
                             'https://www.imperva.com/docs/HII_Attacking_SSL_when_using_RC4.pdf'},
    '15901': {   'pluginName': 'SSL Certificate Expiry',
                 'cve': '',
                 'description': 'این پلاگین تاریخ انقضای گواهی\u200cنامه\u200cهای مرتبط با سرویس\u200cهای '
                                'فعال\u200cشده با SSL را در هدف بررسی می\u200cکند و گزارش می\u200cدهد که آیا '
                                'گواهی\u200cنامه\u200cای منقضی شده است یا خیر.',
                 'solution': 'خرید یا تولید گواهی\u200cنامه SSL جدید برای جایگزینی با گواهی\u200cنامه موجود.',
                 'severity': '2',
                 'see_also': ''},
    '85382': {   'pluginName': 'OpenSSH < 7.0 Multiple Vulnerabilities',
                 'cve': 'CVE-2015-5600, CVE-2015-6563, CVE-2015-6564, CVE-2015-6565',
                 'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 7.0 است و دارای '
                                'چندین آسیب\u200cپذیری است: 1) آسیب\u200cپذیری دور زدن امنیتی در تابع '
                                'kbdint_next_device() در فایل auth2-chall.c، که امکان دور زدن MaxAuthTries در احراز '
                                'هویت تعاملی کیبورد را فراهم می\u200cکند. مهاجم راه دور می\u200cتواند با استفاده از یک '
                                'رشته تعاملی کیبورد دستکاری\u200cشده، هزاران بار همان روش احراز هویت را امتحان کند، که '
                                'منجر به حمله brute-force یا انکار سرویس می\u200cشود (CVE-2015-5600). 2) '
                                'آسیب\u200cپذیری دور زدن امنیتی در sshd به دلیل مدیریت نادرست داده\u200cهای نام کاربری '
                                'در درخواست\u200cهای MONITOR_REQ_PAM_INIT_CTX، که به مهاجم محلی امکان حمله جعل هویت را '
                                'می\u200cدهد (فقط در Portable OpenSSH) (CVE-2015-6563). 3) آسیب\u200cپذیری افزایش '
                                'امتیاز در sshd به دلیل خطای استفاده پس از آزادسازی در درخواست '
                                'MONITOR_REQ_PAM_FREE_CTX، که به مهاجم محلی امکان کسب امتیازات بالاتر را می\u200cدهد '
                                '(فقط در Portable OpenSSH) (CVE-2015-6564). 4) آسیب\u200cپذیری اجرای دستور محلی در '
                                'sshd به دلیل تنظیم مجوزهای قابل\u200cنوشتن جهانی برای TTYها، که به مهاجم محلی امکان '
                                'تزریق دنباله\u200cهای فرار ترمینال برای اجرای دستورات کاربران واردشده را می\u200cدهد '
                                '(CVE-2015-6565).',
                 'solution': 'ارتقا به OpenSSH نسخه 7.0 یا بالاتر.',
                 'severity': '2',
                 'see_also': 'http://www.openssh.com/txt/release-7.0'},
    '90023': {   'pluginName': 'OpenSSH < 7.2p2 X11Forwarding xauth Command Injection',
                 'cve': 'CVE-2016-3115',
                 'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 7.2p2 است و دارای '
                                'آسیب\u200cپذیری دور زدن امنیتی به دلیل عدم تصفیه مناسب اعتبارنامه\u200cهای X11 است. '
                                'مهاجم راه دور احراز هویت\u200cشده می\u200cتواند با استفاده از اعتبارنامه\u200cهای '
                                'دستکاری\u200cشده، دستورات xauth دلخواه را تزریق کند، که منجر به دسترسی خواندن و نوشتن '
                                'به فایل\u200cهای دلخواه، اتصال به پورت\u200cهای محلی، یا انجام حملات بیشتر روی xauth '
                                'می\u200cشود. توجه داشته باشید که بهره\u200cبرداری از این آسیب\u200cپذیری نیازمند فعال '
                                'بودن X11Forwarding است.',
                 'solution': 'ارتقا به OpenSSH نسخه 7.2p2 / 7.3 یا بالاتر.',
                 'severity': '2',
                 'see_also': 'http://www.openssh.com/txt/release-7.2p2\nhttp://www.openssh.com/txt/x11fwd.adv'},
    '99359': {   'pluginName': 'OpenSSH < 7.5',
                 'cve': '',
                 'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 7.5 است و دارای '
                                'آسیب\u200cپذیری افشای اطلاعات است: نقص زمانی نامشخص در اقدامات متقابل اوراکل پدینگ '
                                'CBC در توابع ssh و sshd، که به مهاجم راه دور بدون احراز هویت امکان افشای اطلاعات حساس '
                                'را می\u200cدهد. توجه داشته باشید که کلاینت OpenSSH به\u200cطور پیش\u200cفرض رمزهای '
                                'CBC را غیرفعال می\u200cکند، اما sshd آن\u200cها را به\u200cعنوان گزینه\u200cهای با '
                                'اولویت پایین ارائه می\u200cدهد، که در نسخه\u200cهای آینده به\u200cطور پیش\u200cفرض '
                                'حذف خواهند شد. Nessus این مشکلات را تست نکرده و تنها به شماره نسخه گزارش\u200cشده '
                                'توسط برنامه وابسته است.',
                 'solution': 'ارتقا به OpenSSH نسخه 7.5 یا بالاتر.',
                 'severity': '2',
                 'see_also': 'http://www.openssh.com/txt/release-7.5'},
    '103781': {   'pluginName': 'OpenSSH < 7.6',
                  'cve': 'CVE-2017-15906',
                  'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 7.6 است و دارای '
                                 'آسیب\u200cپذیری دور زدن محدودیت ایجاد فایل است. این مشکل در تابع process_open در '
                                 'فایل sftp-server.c به کاربران احراز هویت\u200cشده اجازه می\u200cدهد فایل\u200cهای با '
                                 'طول صفر را بدون توجه به پیکربندی ایجاد کنند. توجه داشته باشید که Nessus این مشکلات '
                                 'را تست نکرده و تنها به شماره نسخه گزارش\u200cشده توسط برنامه وابسته است.',
                  'solution': 'ارتقا به OpenSSH نسخه 7.6 یا بالاتر.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?09ca048b\n'
                              'http://www.nessus.org/u?96a8ea52\n'
                              'http://www.openssh.com/txt/release-7.6'},
    '159490': {   'pluginName': 'OpenSSH < 7.8',
                  'cve': 'CVE-2018-15473',
                  'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 7.8 است و دارای '
                                 'آسیب\u200cپذیری افشای اطلاعات در فایل\u200cهای auth2-gss.c، auth2-hostbased.c و '
                                 'auth2-pubkey به دلیل عدم تأخیر برای کاربران نامعتبر در حال احراز هویت است. مهاجم راه '
                                 'دور بدون احراز هویت می\u200cتواند با استفاده از بسته\u200cهای دستکاری\u200cشده، '
                                 'کاربران را شناسایی کند. توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به '
                                 'شماره نسخه گزارش\u200cشده توسط برنامه وابسته است.',
                  'solution': 'ارتقا به OpenSSH نسخه 7.8 یا بالاتر.',
                  'severity': '2',
                  'see_also': 'https://www.openwall.com/lists/oss-security/2018/08/15/5\n'
                              'https://www.openssh.com/txt/release-7.8'},
    '159491': {   'pluginName': 'OpenSSH < 8.0',
                  'cve': 'CVE-2018-20685, CVE-2019-6109, CVE-2019-6110, CVE-2019-6111',
                  'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور قبل از 8.0 است و دارای '
                                 'چندین آسیب\u200cپذیری است: 1) آسیب\u200cپذیری دور زدن مجوز به دلیل اعتبارسنجی نادرست '
                                 'نام دایرکتوری، که به مهاجم راه دور بدون احراز هویت امکان می\u200cدهد با استفاده از '
                                 'سرور scp دستکاری\u200cشده، مجوزهای دایرکتوری را در کلاینت تغییر دهد '
                                 '(CVE-2018-20685). 2) چندین آسیب\u200cپذیری دانلود فایل دلخواه به دلیل اعتبارسنجی '
                                 'نادرست نام شیء و خروجی stderr، که به مهاجم راه دور بدون احراز هویت امکان می\u200cدهد '
                                 'با سرور scp دستکاری\u200cشده، فایل\u200cهای مخفی اضافی را در انتقال وارد کند '
                                 '(CVE-2019-6109، CVE-2019-6110). 3) آسیب\u200cپذیری نوشتن فایل دلخواه به دلیل '
                                 'اعتبارسنجی نادرست نام شیء، که به مهاجم راه دور بدون احراز هویت امکان می\u200cدهد با '
                                 'سرور scp دستکاری\u200cشده، فایل\u200cهای دلخواه را در دایرکتوری کلاینت بازنویسی کند '
                                 '(CVE-2019-6111). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره '
                                 'نسخه گزارش\u200cشده توسط برنامه وابسته است.',
                  'solution': 'ارتقا به OpenSSH نسخه 8.0 یا بالاتر.',
                  'severity': '2',
                  'see_also': 'https://sintonen.fi/advisories/scp-client-multiple-vulnerabilities.txt\n'
                              'https://www.openssh.com/txt/release-8.0'},
    '187201': {   'pluginName': 'OpenSSH < 9.6 Multiple Vulnerabilities',
                  'cve': 'CVE-2023-48795, CVE-2023-51384, CVE-2023-51385',
                  'description': 'نسخه OpenSSH نصب\u200cشده روی هاست راه دور قبل از 9.6 است و دارای چندین '
                                 'آسیب\u200cپذیری است: 1) حمله Terrapin که به مهاجم مرد میانی (MITM) امکان می\u200cدهد '
                                 'با ارسال پیام\u200cهای اضافی قبل از شروع رمزنگاری و حذف تعداد برابر پیام\u200cهای '
                                 'متوالی پس از شروع رمزنگاری، یکپارچگی پروتکل انتقال SSH اولیه را به\u200cصورت محدود '
                                 'نقض کند. این حمله، اگرچه از نظر رمزنگاری نوآورانه است، تأثیر امنیتی محدودی دارد، '
                                 'زیرا تنها امکان حذف پیام\u200cهای متوالی را فراهم می\u200cکند و حذف اکثر '
                                 'پیام\u200cها در این مرحله از پروتکل مانع احراز هویت کاربر شده و باعث توقف اتصال '
                                 'می\u200cشود. جدی\u200cترین تأثیر شناسایی\u200cشده این است که مهاجم می\u200cتواند '
                                 'پیام SSH2_MSG_EXT_INFO را قبل از شروع احراز هویت حذف کند و برخی ویژگی\u200cهای '
                                 'مبهم\u200cسازی زمان\u200cبندی keystroke معرفی\u200cشده در OpenSSH 9.5 را غیرفعال '
                                 'کند. OpenSSH 9.6 این ضعف پروتکل را با افزونه جدید strict KEX برطرف می\u200cکند که در '
                                 'صورت پشتیبانی کلاینت و سرور به\u200cصورت خودکار فعال می\u200cشود (CVE-2023-48795). '
                                 '2) در ssh-agent، هنگام افزودن کلیدهای خصوصی مبتنی بر PKCS#11 با مشخص کردن '
                                 'محدودیت\u200cهای مقصد، اگر توکن PKCS#11 چندین کلید بازگرداند، تنها کلید اول '
                                 'محدودیت\u200cها را اعمال می\u200cکرد. این مشکل روی کلیدهای خصوصی معمولی، '
                                 'توکن\u200cهای FIDO و کلیدهای بدون محدودیت تأثیری ندارد (CVE-2023-51384). 3) در ssh، '
                                 'اگر نام کاربری یا هاست\u200cنیم غیرمعتبر حاوی کاراکترهای shell به ssh ارسال شود و '
                                 'ProxyCommand، LocalCommand یا match exec از توکن\u200cهای گسترش مانند %u یا %h '
                                 'استفاده کند، مهاجمی که بتواند نام\u200cهای کاربری/هاست\u200cنیم دلخواه ارائه دهد، '
                                 'ممکن است تزریق دستور انجام دهد. این مشکل می\u200cتواند در مواردی مانند '
                                 'زیرماژول\u200cهای git رخ دهد. OpenSSH 9.6 اکنون اکثر کاراکترهای shell را از '
                                 'نام\u200cهای کاربری و هاست\u200cنیم ارائه\u200cشده از طریق خط فرمان ممنوع '
                                 'می\u200cکند (CVE-2023-51385). توجه داشته باشید که Nessus این مشکلات را تست نکرده و '
                                 'تنها به شماره نسخه گزارش\u200cشده توسط برنامه وابسته است.',
                  'solution': 'ارتقا به OpenSSH نسخه 9.6 یا بالاتر.',
                  'severity': '2',
                  'see_also': 'https://www.openssh.com/txt/release-9.6'},
    '78655': {   'pluginName': 'OpenSSH SSHFP Record Verification Weakness',
                 'cve': 'CVE-2014-2653',
                 'description': 'بر اساس بنر آن، نسخه OpenSSH در حال اجرا روی هاست راه دور بین 6.1 تا 6.6 است و دارای '
                                'آسیب\u200cپذیری دور زدن تأیید هاست مربوط به SSHFP و گواهی\u200cنامه\u200cها است. این '
                                'مشکل می\u200cتواند به سرور SSH مخرب اجازه دهد که کلاینت ارائه\u200cشده به\u200cطور '
                                'نادرست به سرور اعتماد کند.',
                 'solution': 'ارتقا به OpenSSH نسخه 6.7 یا بالاتر یا اعمال پچ ارائه\u200cشده توسط فروشنده.',
                 'severity': '2',
                 'see_also': 'http://thread.gmane.org/gmane.network.openssh.devel/20679\n'
                             'https://tools.ietf.org/html/rfc4255\n'
                             'https://seclists.org/oss-sec/2014/q1/663'},
    '26928': {   'pluginName': 'SSL Weak Cipher Suites Supported',
                 'cve': '',
                 'description': 'هاست راه دور از مجموعه\u200cهای رمز SSL که رمزنگاری ضعیفی ارائه می\u200cدهند پشتیبانی '
                                'می\u200cکند. توجه داشته باشید که بهره\u200cبرداری از این مشکل در صورتی که مهاجم در '
                                'همان شبکه فیزیکی باشد، به\u200cطور قابل\u200cتوجهی آسان\u200cتر است.',
                 'solution': 'در صورت امکان، برنامه آسیب\u200cپذیر را پیکربندی مجدد کنید تا از استفاده از '
                             'مجموعه\u200cهای رمز ضعیف جلوگیری شود.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?6527892d'},
    '91854': {   'pluginName': 'Cisco IOS Zone-Based Firewall Feature Security Bypass (CSCun94946)',
                 'cve': 'CVE-2014-2146',
                 'description': 'بر اساس نسخه گزارش\u200cشده توسط خود دستگاه، نرم\u200cافزار Cisco IOS در حال اجرا روی '
                                'دستگاه راه دور دارای آسیب\u200cپذیری دور زدن امنیتی در قابلیت Zone-Based Firewall به '
                                'دلیل بررسی ناکافی زون برای ترافیک متعلق به جلسات موجود است. مهاجم راه دور بدون احراز '
                                'هویت می\u200cتواند با تزریق ترافیک جعلی که با اتصالات موجود مطابقت دارد، '
                                'محدودیت\u200cهای دسترسی امنیتی را دور زده و به منابع دسترسی پیدا کند.',
                 'solution': 'نصب پچ مربوطه طبق توصیه\u200cهای ارائه\u200cشده در اطلاعیه امنیتی Cisco. به\u200cعنوان '
                             'جایگزین، قابلیت Zone-Based Firewall را طبق توصیه\u200cهای فروشنده غیرفعال کنید.',
                 'severity': '2',
                 'see_also': 'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCun94946\n'
                             'https://tools.cisco.com/security/center/viewAlert.x?alertId=39129\n'
                             'http://www.nessus.org/u?33d9e76a'},
    '93736': {   'pluginName': 'Cisco IOS IKEv1 Packet Handling Remote Information Disclosure '
                               '(cisco-sa-20160916-ikev1) (BENIGNCERTAIN)',
                 'cve': 'CVE-2016-6415',
                 'description': 'بر اساس نسخه و پیکربندی گزارش\u200cشده توسط خود دستگاه، نرم\u200cافزار Cisco IOS در '
                                'حال اجرا روی دستگاه راه دور دارای آسیب\u200cپذیری افشای اطلاعات، معروف به '
                                'BENIGNCERTAIN، در زیرسیستم Internet Key Exchange نسخه 1 (IKEv1) به دلیل مدیریت نادرست '
                                'درخواست\u200cهای مذاکره امنیتی IKEv1 است. مهاجم راه دور بدون احراز هویت می\u200cتواند '
                                'با استفاده از بسته IKEv1 دستکاری\u200cشده، محتوای حافظه را افشا کند، که منجر به افشای '
                                'اطلاعات محرمانه مانند اعتبارنامه\u200cها و تنظیمات پیکربندی می\u200cشود. '
                                'BENIGNCERTAIN یکی از چندین آسیب\u200cپذیری و اکسپلویت گروه Equation است که در تاریخ '
                                '14/08/2016 توسط گروهی به نام Shadow Brokers افشا شد.',
                 'solution': 'ارتقا به نسخه ثابت\u200cشده مربوطه طبق Cisco bug ID CSCvb29204.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?b7f2c76c\n'
                             'http://www.nessus.org/u?4c7e0cf3\n'
                             'https://blogs.cisco.com/security/shADOW-brokers'},
    '97991': {   'pluginName': 'Cisco IOS Cluster Management Protocol Telnet Option Handling RCE '
                               '(cisco-sa-20170317-cmp)',
                 'cve': 'CVE-2017-3881',
                 'description': 'بر اساس نسخه و پیکربندی گزارش\u200cشده توسط خود دستگاه، نرم\u200cافزار Cisco IOS در '
                                'حال اجرا روی دستگاه راه دور دارای آسیب\u200cپذیری اجرای کد از راه دور در زیرسیستم '
                                'Cluster Management Protocol (CMP) به دلیل مدیریت نادرست گزینه\u200cهای خاص Telnet '
                                'مرتبط با CMP است. مهاجم راه دور بدون احراز هویت می\u200cتواند با برقراری جلسه Telnet '
                                'با گزینه\u200cهای CMP دستکاری\u200cشده، کد دلخواه اجرا کند.',
                 'solution': 'ارتقا به نسخه ثابت\u200cشده مربوطه طبق Cisco bug ID CSCvd48893. به\u200cعنوان '
                             'راه\u200cحل موقت، پروتکل Telnet را برای اتصالات ورودی غیرفعال کنید.',
                 'severity': '4',
                 'see_also': 'http://www.nessus.org/u?7cb68237'},
    '99687': {   'pluginName': 'Cisco IOS EnergyWise DoS (cisco-sa-20170419-energywise)',
                 'cve': 'CVE-2017-3860, CVE-2017-3861, CVE-2017-3862, CVE-2017-3863',
                 'description': 'بر اساس نسخه گزارش\u200cشده توسط خود دستگاه، نرم\u200cافزار Cisco IOS در حال اجرا روی '
                                'دستگاه راه دور دارای چندین آسیب\u200cپذیری سرریز بافر به دلیل تجزیه نادرست '
                                'بسته\u200cهای EnergyWise است. مهاجم راه دور بدون احراز هویت می\u200cتواند با ارسال '
                                'بسته\u200cهای IPv4 EnergyWise دستکاری\u200cشده، باعث ایجاد وضعیت انکار سرویس شود. '
                                'توجه داشته باشید که بسته\u200cهای IPv6 نمی\u200cتوانند برای بهره\u200cبرداری از این '
                                'مشکلات استفاده شوند و قابلیت EnergyWise به\u200cطور پیش\u200cفرض در دستگاه\u200cهای '
                                'Cisco IOS فعال نیست.',
                 'solution': 'ارتقا به نسخه ثابت\u200cشده مربوطه طبق Cisco Security Advisory '
                             'cisco-sa-20170419-energywise.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?7d2ebdad\n'
                             'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCur29331\n'
                             'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCut47751\n'
                             'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCut50727\n'
                             'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCuu76493'},
    '131394': {   'pluginName': 'Cisco IOS OSPF LSA Manipulation (cisco-sa-20170727-ospf)',
                  'cve': 'CVE-2017-6770',
                  'description': 'بر اساس نسخه گزارش\u200cشده توسط خود دستگاه، Cisco IOS دارای آسیب\u200cپذیری در '
                                 'پایگاه داده Link State Advertisement (LSA) پروتکل مسیریابی Open Shortest Path First '
                                 '(OSPF) است. مهاجم راه دور بدون احراز هویت می\u200cتواند با تزریق بسته\u200cهای LSA '
                                 'نوع 1 دستکاری\u200cشده، جدول مسیریابی روتر هدف را خالی کرده و به\u200cروزرسانی LSA '
                                 'نوع 1 دستکاری\u200cشده را در دامنه OSPF AS منتشر کند، که به مهاجم امکان رهگیری یا '
                                 'مسدود کردن ترافیک را می\u200cدهد. بهره\u200cبرداری موفق از این آسیب\u200cپذیری '
                                 'نیازمند تعیین دقیق برخی پارامترهای پایگاه داده LSA در روتر هدف است. توجه داشته باشید '
                                 'که Nessus این مشکل را تست نکرده و تنها به شماره نسخه گزارش\u200cشده توسط برنامه '
                                 'وابسته است.',
                  'solution': 'ارتقا به نسخه ثابت\u200cشده مربوطه طبق Cisco bug ID(s) CSCva74756.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?5c4d1c57\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCva74756'},
    '103693': {   'pluginName': 'Cisco IOS Software Internet Key Exchange Denial of Service Vulnerability',
                  'cve': 'CVE-2017-12237',
                  'description': 'بر اساس نسخه گزارش\u200cشده توسط خود دستگاه، Cisco IOS دارای یک یا چند '
                                 'آسیب\u200cپذیری است که می\u200cتواند باعث ایجاد وضعیت انکار سرویس در عملکرد Internet '
                                 'Key Exchange (IKE) شود. برای اطلاعات بیشتر به Cisco BIDs و Cisco Security Advisory '
                                 'مراجعه کنید.',
                  'solution': 'ارتقا به نسخه ثابت\u200cشده مربوطه طبق Cisco bug ID(s) CSCvc41277.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?2e9f54a3\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvc41277'},
    '103675': {   'pluginName': 'Cisco IOS Software Plug-and-Play PKI API Certificate Validation Vulnerability',
                  'cve': 'CVE-2017-12228',
                  'description': 'بر اساس نسخه گزارش\u200cشده توسط خود دستگاه، Cisco IOS دارای یک یا چند '
                                 'آسیب\u200cپذیری در API گواهی\u200cنامه Plug-and-Play PKI است که می\u200cتواند '
                                 'اعتبارسنجی گواهی\u200cنامه را تحت تأثیر قرار دهد. برای اطلاعات بیشتر به Cisco BIDs و '
                                 'Cisco Security Advisory مراجعه کنید.',
                  'solution': 'ارتقا به نسخه ثابت\u200cشده مربوطه طبق Cisco bug ID(s) CSCvc33171.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?5d9fc170\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvc33171'},
    '103670': {   'pluginName': 'Cisco IOS Software PROFINET denial of service (cisco-sa-20170927-profinet)',
                  'cve': 'CVE-2017-12235',
                  'description': 'بر اساس نسخه و پیکربندی گزارش\u200cشده توسط خود دستگاه، نرم\u200cافزار Cisco IOS در '
                                 'حال اجرا روی دستگاه راه دور دارای آسیب\u200cپذیری انکار سرویس در قابلیت PROFINET '
                                 'Discovery and Configuration Protocol (PN-DCP) است. مهاجم راه دور بدون احراز هویت '
                                 'می\u200cتواند با ارسال درخواست\u200cهای PN-DCP دستکاری\u200cشده، باعث توقف پردازش '
                                 'ترافیک توسط سوئیچ شود، که نیازمند راه\u200cاندازی مجدد دستگاه برای بازیابی عملکرد '
                                 'است.',
                  'solution': 'ارتقا به نسخه ثابت\u200cشده مربوطه طبق Cisco bug ID CSCuz47179.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?9b66383b'},
    '109087': {   'pluginName': 'Cisco IOS DHCP Multiple Vulnerabilities',
                  'cve': 'CVE-2018-0172, CVE-2018-0173, CVE-2018-0174',
                  'description': 'بر اساس نسخه گزارش\u200cشده توسط خود دستگاه، نرم\u200cافزار Cisco IOS در حال اجرا '
                                 'روی دستگاه راه دور دارای چندین آسیب\u200cپذیری انکار سرویس در پیاده\u200cسازی کلاینت '
                                 'DHCP هنگام تجزیه بسته\u200cهای DHCP است. مهاجم راه دور بدون احراز هویت می\u200cتواند '
                                 'با استفاده از بسته\u200cهای DHCP دستکاری\u200cشده، باعث راه\u200cاندازی مجدد دستگاه '
                                 'شود.',
                  'solution': 'ارتقا به نسخه ثابت\u200cشده مربوطه طبق Cisco bug ID CSCvg62730، CSCvg62754 و '
                              'CSCuh91645.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?bfe8b7e0\n'
                              'http://www.nessus.org/u?2af6e16d\n'
                              'http://www.nessus.org/u?570bb167\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvg62730\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvg62754\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCuh91645\n'
                              'https://www.tenable.com/security/research/tra-2018-06'},
    '131321': {   'pluginName': 'Cisco IOS Software Internet Key Exchange Version 1 DoS (cisco-sa-20180328-ike-dos)',
                  'cve': 'CVE-2018-0159',
                  'description': 'بر اساس نسخه گزارش\u200cشده توسط خود دستگاه، Cisco IOS دارای آسیب\u200cپذیری انکار '
                                 'سرویس (DoS) در عملکرد Internet Key Exchange نسخه 1 (IKEv1) به دلیل اعتبارسنجی نادرست '
                                 'بسته\u200cهای خاص IKEv1 است. مهاجم راه دور بدون احراز هویت می\u200cتواند با ارسال '
                                 'بسته\u200cهای IKEv1 دستکاری\u200cشده به دستگاه هدف در طول مذاکره IKE، باعث '
                                 'راه\u200cاندازی مجدد دستگاه و ایجاد وضعیت انکار سرویس شود. توجه داشته باشید که '
                                 'Nessus این مشکل را تست نکرده و تنها به شماره نسخه گزارش\u200cشده توسط برنامه وابسته '
                                 'است.',
                  'solution': 'ارتقا به نسخه ثابت\u200cشده مربوطه طبق Cisco bug ID(s) CSCuj73916.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?690fd60e\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCuj73916'},
    '108880': {   'pluginName': 'Cisco IOS Software Link Layer Discovery Protocol Buffer Overflow Vulnerabilities '
                                '(cisco-sa-20180328-lldp)',
                  'cve': 'CVE-2018-0167, CVE-2018-0175',
                  'description': 'بر اساس نسخه گزارش\u200cشده توسط خود دستگاه، Cisco IOS دارای یک یا چند '
                                 'آسیب\u200cپذیری سرریز بافر در پروتکل Link Layer Discovery Protocol (LLDP) است. برای '
                                 'اطلاعات بیشتر به Cisco BIDs و Cisco Security Advisory مراجعه کنید.',
                  'solution': 'ارتقا به نسخه ثابت\u200cشده مربوطه طبق Cisco bug ID(s) CSCvd73487 و CSCvd73664.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?9b0c7a7a\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvd73487\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvd73664'},
    '131322': {   'pluginName': 'Cisco IOS Software Smart Install DoS (cisco-sa-20180328-smi)',
                  'cve': 'CVE-2018-0156',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری انکار سرویس '
                                 '(DoS) در قابلیت Smart Install قرار دارد که به دلیل اعتبارسنجی نادرست داده\u200cهای '
                                 'بسته است. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با ارسال بسته\u200cای '
                                 'دستکاری\u200cشده به دستگاه آسیب\u200cپذیر روی پورت TCP 4786، باعث ری\u200cاستارت '
                                 'دستگاه شود. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید. '
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvd40673 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?c08d6c6a\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvd40673'},
    '108722': {   'pluginName': 'Cisco IOS Software Smart Install Remote Code Execution Vulnerability',
                  'cve': 'CVE-2018-0171',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر یک یا چند آسیب\u200cپذیری قرار '
                                 'دارد. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvg76186 ارجاع شده است، ارتقا دهید.',
                  'severity': '4',
                  'see_also': 'http://www.nessus.org/u?09597efb\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvg76186'},
    '117944': {   'pluginName': 'Cisco IOS Software Cluster Management Protocol DoS Vulnerability '
                                '(cisco-sa-20180926-cmp)',
                  'cve': 'CVE-2018-0475',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر یک یا چند آسیب\u200cپذیری قرار '
                                 'دارد. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvg48576 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?1a1a387f\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvg48576'},
    '123792': {   'pluginName': 'Cisco IOS Software Hot Standby Router Protocol Information Leak Vulnerability',
                  'cve': 'CVE-2019-1761',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS Software تحت تأثیر آسیب\u200cپذیری در '
                                 'زیرساخت Hot Standby Router Protocol (HSRP) قرار دارد که به یک مهاجم بدون احراز هویت '
                                 'و مجاور اجازه می\u200cدهد اطلاعات حساس را از دستگاه آسیب\u200cپذیر دریافت کند. این '
                                 'آسیب\u200cپذیری به دلیل مقداردهی ناکافی حافظه است. مهاجم می\u200cتواند با دریافت '
                                 'ترافیک HSRPv2 از یک عضو HSRP مجاور، اطلاعات حساس را به دست آورد. برای اطلاعات بیشتر، '
                                 'به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvj98575 ارجاع شده است، ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?46d52b7a\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvj98575'},
    '130092': {   'pluginName': 'Cisco IOS Software IP Service Level Agreement Denial of Service Vulnerability',
                  'cve': 'CVE-2019-1737',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS Software تحت تأثیر آسیب\u200cپذیری در '
                                 'پردازش بسته\u200cهای IP Service Level Agreement (SLA) قرار دارد که به یک مهاجم راه '
                                 'دور بدون احراز هویت اجازه می\u200cدهد باعث اختلال در رابط و در نهایت ایجاد شرایط '
                                 'انکار سرویس (DoS) در دستگاه آسیب\u200cپذیر شود. این آسیب\u200cپذیری به دلیل مدیریت '
                                 'نادرست منابع سوکت در کد برنامه IP SLA responder است. مهاجم می\u200cتواند با ارسال '
                                 'بسته\u200cهای IP SLA دستکاری\u200cشده به دستگاه، این آسیب\u200cپذیری را '
                                 'بهره\u200cبرداری کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه '
                                 'کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvf37838 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?74b82563\n'
                              'http://tools.cisco.com/security/center/viewErp.x?alertId=ERP-71135\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvf37838'},
    '127049': {   'pluginName': 'Cisco IOS Software Network Plug-and-Play Agent Certificate Validation Vulnerability',
                  'cve': 'CVE-2019-1748',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS Software تحت تأثیر آسیب\u200cپذیری در عامل '
                                 'Cisco Network Plug-and-Play (PnP) قرار دارد که به یک مهاجم راه دور بدون احراز هویت '
                                 'اجازه می\u200cدهد به داده\u200cهای حساس دسترسی غیرمجاز پیدا کند. این آسیب\u200cپذیری '
                                 'به دلیل اعتبارسنجی ناکافی گواهی\u200cنامه\u200cها است. مهاجم می\u200cتواند با ارائه '
                                 'گواهی\u200cنامه\u200cای دستکاری\u200cشده به دستگاه آسیب\u200cپذیر، حملات مرد میانی '
                                 'را انجام دهد تا اطلاعات محرمانه را رمزگشایی یا تغییر دهد. برای اطلاعات بیشتر، به '
                                 'Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را '
                                 'تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug IDs CSCvf36269 و CSCvg01089 ارجاع شده '
                              'است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?9f246a7b\n'
                              'http://tools.cisco.com/security/center/viewErp.x?alertId=ERP-71135\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvf36269\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvg01089'},
    '133000': {   'pluginName': 'Cisco IOS Web UI Cross-Site Request Forgery (cisco-sa-20200108-ios-csrf)',
                  'cve': 'CVE-2019-16009',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری Cross-Site '
                                 'Request Forgery (CSRF) در رابط کاربری وب به دلیل حفاظت ناکافی در برابر CSRF است. یک '
                                 'مهاجم راه دور بدون احراز هویت می\u200cتواند با فریب کاربر رابط برای دنبال کردن یک '
                                 'لینک مخرب، اقدامات دلخواه را با سطح دسترسی کاربر هدف انجام دهد. اگر کاربر دارای '
                                 'امتیازات مدیریتی باشد، مهاجم می\u200cتواند پیکربندی را تغییر دهد، دستورات را اجرا '
                                 'کند یا دستگاه را ری\u200cاستارت کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره '
                                 'امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به '
                                 'شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvq66030 ارجاع شده است، ارتقا دهید '
                              'یا راه\u200cحل موقت ذکرشده در مشاوره را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?e39a8725\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvq66030'},
    '148221': {   'pluginName': 'Cisco IOS Software Common Industrial Protocol Privilege Escalation '
                                '(cisco-sa-XE-SAP-OPLbze68)',
                  'cve': 'CVE-2021-1392',
                  'description': 'یک آسیب\u200cپذیری در مجوزهای دستور CLI در Cisco IOS Software به یک مهاجم محلی احراز '
                                 'هویت\u200cشده اجازه می\u200cدهد رمز عبور Common Industrial Protocol (CIP) را بازیابی '
                                 'کند و سپس دستگاه را به\u200cعنوان کاربر مدیریتی از راه دور پیکربندی کند. این '
                                 'آسیب\u200cپذیری به دلیل تخصیص نادرست مجوزها به دستور show cip security CLI است. '
                                 'مهاجم می\u200cتواند با اجرای این دستور، رمز عبور CIP را بازیابی کرده و دستگاه را '
                                 'پیکربندی کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvu58224 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?c5e5f5d9\n'
                              'http://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74408\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvu58224'},
    '192250': {   'pluginName': 'Cisco IOS Software Command Authorization Bypass (cisco-sa-aaascp-Tyj4fEJm)',
                  'cve': 'CVE-2023-20186',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری در قابلیت '
                                 'Authentication, Authorization, and Accounting (AAA) است که به یک مهاجم راه دور احراز '
                                 'هویت\u200cشده با امتیازات سطح 15 اجازه می\u200cدهد با استفاده از Secure Copy '
                                 'Protocol (SCP) دستورات را دور زده و فایل\u200cها را به یا از سیستم فایل دستگاه منتقل '
                                 'کند. این آسیب\u200cپذیری به دلیل پردازش نادرست دستورات SCP در بررسی\u200cهای مجوز '
                                 'AAA است. مهاجم می\u200cتواند با استفاده از SCP از یک ماشین خارجی به دستگاه متصل شده '
                                 'و پیکربندی را تغییر دهد یا فایل\u200cها را منتقل کند. برای اطلاعات بیشتر، به Cisco '
                                 'BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCwe55871 ارجاع شده است، ارتقا دهید.',
                  'severity': '4',
                  'see_also': 'http://www.nessus.org/u?6736c09f\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwe55871'},
    '183215': {   'pluginName': 'Cisco IOS Software Group Encrypted Transport VPN Out of Bounds Write '
                                '(cisco-sa-getvpn-rce-g8qR68sx)',
                  'cve': 'CVE-2023-20109',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری در قابلیت Group '
                                 'Encrypted Transport VPN (GET VPN) است که به یک مهاجم راه دور احراز هویت\u200cشده با '
                                 'کنترل مدیریتی روی یک عضو گروه یا سرور کلید اجازه می\u200cدهد کد دلخواه را اجرا کند '
                                 'یا دستگاه را خراب کند. این آسیب\u200cپذیری به دلیل اعتبارسنجی ناکافی ویژگی\u200cها '
                                 'در پروتکل\u200cهای Group Domain of Interpretation (GDOI) و G-IKEv2 است. مهاجم '
                                 'می\u200cتواند با به خطر انداختن سرور کلید یا تغییر پیکربندی عضو گروه، این '
                                 'آسیب\u200cپذیری را بهره\u200cبرداری کند. برای اطلاعات بیشتر، به بخش جزئیات مشاوره '
                                 'Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug IDs CSCwe14195، CSCwe24118، CSCwf49531 '
                              'ارجاع شده است، ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?cf42c207\n'
                              'http://www.nessus.org/u?f3520ae2\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwe14195\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwe24118\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwf49531'},
    '198146': {   'pluginName': 'Cisco IOS Software Internet Key Exchange Version 1 Fragmentation DoS '
                                '(cisco-sa-ikev1-NO2ccFWz)',
                  'cve': 'CVE-2024-20307, CVE-2024-20308',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر چندین آسیب\u200cپذیری در کد '
                                 'تکه\u200cتکه\u200cسازی IKEv1 است که به یک مهاجم راه دور بدون احراز هویت اجازه '
                                 'می\u200cدهد با ارسال بسته\u200cهای UDP دستکاری\u200cشده، باعث سرریز یا کمبود heap '
                                 'شده و دستگاه را ری\u200cاستارت کند، که منجر به شرایط انکار سرویس (DoS) می\u200cشود. '
                                 'این آسیب\u200cپذیری به دلیل بازسازی نادرست بسته\u200cهای تکه\u200cتکه\u200cشده IKEv1 '
                                 'است و می\u200cتواند از طریق ترافیک IPv4 و IPv6 فعال شود. برای اطلاعات بیشتر، به '
                                 'Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug IDs CSCwf11183، CSCwh66334 ارجاع شده است، '
                              'ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?edd2acb0\n'
                              'http://www.nessus.org/u?a1da659d\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwf11183\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwh66334'},
    '137835': {   'pluginName': 'Cisco IOS Internet Key Exchange Version 2 DoS (cisco-sa-ikev2-9p23Jj2a)',
                  'cve': 'CVE-2020-3230',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری انکار سرویس '
                                 '(DoS) در پیاده\u200cسازی Internet Key Exchange (IKE) نسخه 2 به دلیل مدیریت نادرست '
                                 'بسته\u200cهای IKEv2 SA-Init است. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با '
                                 'ارسال بسته\u200cهای IKEv2 SA-Init دستکاری\u200cشده به هاست آسیب\u200cپذیر، باعث '
                                 'شرایط انکار سرویس شود. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco '
                                 'مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvp44397 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?00835fb7\n'
                              'http://tools.cisco.com/security/center/viewErp.x?alertId=ERP-73388\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvp44397'},
    '141116': {   'pluginName': 'Cisco IOS Software Information Disclosure (cisco-sa-info-disclosure-V4BmJBNF)',
                  'cve': 'CVE-2020-3477',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری افشای اطلاعات '
                                 'است که به یک مهاجم محلی احراز هویت\u200cشده اجازه می\u200cدهد به فایل\u200cهای موجود '
                                 'در سیستم فایل flash: به دلیل محدودیت\u200cهای ناکافی در اجرای یک دستور خاص دسترسی '
                                 'پیدا کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvu10399 ارجاع شده است، ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?b353e4e6\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvu10399'},
    '142473': {   'pluginName': 'Cisco IOS Software PROFINET DoS (cisco-sa-profinet-J9QMCHPB)',
                  'cve': 'CVE-2020-3409',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری انکار سرویس است '
                                 'که به یک مهاجم مجاور بدون احراز هویت اجازه می\u200cدهد دستگاه را خراب کرده و '
                                 'ری\u200cاستارت کند، که منجر به شرایط انکار سرویس (DoS) می\u200cشود. برای اطلاعات '
                                 'بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug IDs CSCvr83393، CSCvs48147 ارجاع شده است، '
                              'ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?cff4d72b\n'
                              'http://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74268\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvr83393\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvs48147'},
    '165676': {   'pluginName': 'Cisco IOS Software SSH DoS (cisco-sa-ssh-excpt-dos-FzOBQTnk)',
                  'cve': 'CVE-2022-20920',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS Software و Cisco IOS XE Software تحت تأثیر '
                                 'آسیب\u200cپذیری انکار سرویس است که به یک مهاجم راه دور احراز هویت\u200cشده اجازه '
                                 'می\u200cدهد با اتصال مداوم به دستگاه و ارسال درخواست\u200cهای SSH خاص، دستگاه را '
                                 'ری\u200cاستارت کند. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه '
                                 'کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvx63027 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?8ebb8198\n'
                              'https://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74745\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvx63027'},
    '137654': {   'pluginName': 'Cisco IOS, IOS XE, and NX-OS Software Security Group Tag Exchange Protocol Denial of '
                                'Service Vulnerability (cisco-sa-sxp-68TEVzR)',
                  'cve': 'CVE-2020-3228',
                  'description': 'یک آسیب\u200cپذیری انکار سرویس (DoS) در پروتکل Security Group Tag Exchange Protocol '
                                 '(SXP) در Cisco IOS Software، Cisco IOS XE Software و Cisco NX-OS Software به دلیل '
                                 'مدیریت نادرست بسته\u200cهای SXP دستکاری\u200cشده وجود دارد. یک مهاجم راه دور بدون '
                                 'احراز هویت می\u200cتواند با ارسال بسته\u200cهای SXP خاص به دستگاه، باعث '
                                 'ری\u200cاستارت دستگاه و ایجاد شرایط انکار سرویس شود.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug IDs CSCvd71220، CSCvp96954، CSCvt30182 '
                              'ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?cc568213\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvd71220\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvp96954\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvt30182'},
    '137630': {   'pluginName': 'Cisco IOS and IOS XE Software Tcl Arbitrary Code Execution '
                                '(cisco-sa-tcl-ace-C9KuVKmm)',
                  'cve': 'CVE-2020-3204',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری اجرای کد دلخواه '
                                 'است که به یک مهاجم محلی احراز هویت\u200cشده با امتیازات EXEC ممتاز اجازه می\u200cدهد '
                                 'کد دلخواه را با امتیازات root در سیستم\u200cعامل زیرین اجرا کند. این آسیب\u200cپذیری '
                                 'به دلیل اعتبارسنجی ناکافی ورودی داده\u200cهای ارسالی به مفسر Tcl است. '
                                 'بهره\u200cبرداری موفق می\u200cتواند باعث خرابی حافظه یا اجرای کد با امتیازات root '
                                 'شود. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvq05584 ارجاع شده است، ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?7843b571\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvq05584'},
    '154234': {   'pluginName': 'Cisco IOS Software TrustSec CLI Parser DoS (cisco-sa-trustsec-dos-7fuXDR2)',
                  'cve': 'CVE-2021-34699',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری در '
                                 'تجزیه\u200cکننده TrustSec CLI است که به یک مهاجم راه دور احراز هویت\u200cشده اجازه '
                                 'می\u200cدهد با درخواست اجرای دستور CLI خاص از طریق رابط وب، دستگاه را ری\u200cاستارت '
                                 'کند و شرایط انکار سرویس (DoS) ایجاد کند. این آسیب\u200cپذیری به دلیل تعامل نادرست '
                                 'بین رابط وب و تجزیه\u200cکننده CLI است. برای اطلاعات بیشتر، به Cisco BIDs و مشاوره '
                                 'امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به '
                                 'شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCvx66699 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?c00ec9af\n'
                              'http://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74581\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvx66699'},
    '10969': {   'pluginName': 'SNMP Request Cisco Router Information Disclosure',
                 'cve': '',
                 'description': 'با ارسال درخواست\u200cهای SNMP با OID 1.3.6.1.4.1.9.1 می\u200cتوان مدل سیستم Cisco '
                                'راه دور را شناسایی کرد. مهاجم می\u200cتواند از این اطلاعات برای کسب دانش بیشتر درباره '
                                'هاست راه دور استفاده کند.',
                 'solution': 'اگر از سرویس SNMP استفاده نمی\u200cکنید، آن را روی هاست راه دور غیرفعال کنید یا '
                             'بسته\u200cهای UDP ورودی به این پورت را فیلتر کنید.',
                 'severity': '1',
                 'see_also': 'ftp://ftp.cisco.com/pub/mibs/v1/CISCO-PRODUCTS-MIB-V1SMI.my\n'
                             'ftp://ftp.cisco.com/pub/mibs/v2/CISCO-PRODUCTS-MIB.my'},
    '90355': {   'pluginName': 'Cisco IOS IKEv2 Fragmentation DoS (cisco-sa-20160323-ios-ikev2)',
                 'cve': 'CVE-2016-1344',
                 'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS Software تحت تأثیر آسیب\u200cپذیری انکار '
                                'سرویس در زیرساخت Internet Key Exchange نسخه 2 (IKEv2) به دلیل مدیریت نادرست '
                                'بسته\u200cهای تکه\u200cتکه\u200cشده IKEv2 است. یک مهاجم راه دور بدون احراز هویت '
                                'می\u200cتواند با ارسال بسته\u200cهای UDP دستکاری\u200cشده، دستگاه را ری\u200cاستارت '
                                'کند. این مشکل فقط دستگاه\u200cهایی را تحت تأثیر قرار می\u200cدهد که '
                                'تکه\u200cتکه\u200cسازی IKEv2 فعال باشد و برای هر نوع VPN مبتنی بر IKEv2 پیکربندی شده '
                                'باشند.',
                 'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCux38417 ارجاع شده است، ارتقا دهید یا '
                             'راه\u200cحل موقت ذکرشده در مشاوره فروشنده را اعمال کنید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?9feec3b3\nhttps://www.tenable.com/security/research/tra-2016-06'},
    '131164': {   'pluginName': 'Cisco IOS AAA Login DoS (cisco-sa-20160928-aaados)',
                  'cve': 'CVE-2016-6393',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری انکار سرویس '
                                 '(DoS) در سرویس Authentication, Authorization, and Accounting (AAA) برای اتصال SSH '
                                 'راه دور است. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با تلاش برای احراز هویت '
                                 'به دستگاه هدف، باعث توقف پاسخگویی دستگاه شود. برای اطلاعات بیشتر، به Cisco BIDs و '
                                 'مشاوره امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus این مشکل را تست نکرده و '
                                 'تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCuy87667 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?1c26f7fa\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCuy87667'},
    '108956': {   'pluginName': 'Cisco IOS Software DNS Forwarder Denial of Service Vulnerability '
                                '(cisco-sa-20160928-dns)',
                  'cve': 'CVE-2016-6380',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر یک یا چند آسیب\u200cپذیری است. '
                                 'برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCup90532 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?37daabf8\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCup90532'},
    '94762': {   'pluginName': 'Cisco IOS IKEv1 Fragmentation DoS (cisco-sa-20160928-ios-ikev1)',
                 'cve': 'CVE-2016-6381',
                 'description': 'بر اساس نسخه خودگزارش\u200cشده و پیکربندی، Cisco IOS Software تحت تأثیر '
                                'آسیب\u200cپذیری انکار سرویس در زیرساخت Internet Key Exchange نسخه 1 (IKEv1) به دلیل '
                                'مدیریت نادرست بسته\u200cهای تکه\u200cتکه\u200cشده IKEv1 است. یک مهاجم راه دور بدون '
                                'احراز هویت می\u200cتواند با ارسال بسته\u200cهای IKEv1 دستکاری\u200cشده، دستگاه را '
                                'ری\u200cاستارت کند.',
                 'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCuy47382 ارجاع شده است، ارتقا دهید. '
                             'به\u200cعنوان راه\u200cحل موقت، تکه\u200cتکه\u200cسازی IKEv2 را می\u200cتوان با استفاده '
                             'از دستور "no crypto isakmp fragmentation" غیرفعال کرد. اما اگر تکه\u200cتکه\u200cسازی '
                             'IKEv1 مورد نیاز باشد، هیچ راه\u200cحل موقتی برای این آسیب\u200cپذیری وجود ندارد.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?30c88959'},
    '130766': {   'pluginName': 'Cisco IOS Smart Install Memory Leak (cisco-sa-20160928-smi)',
                  'cve': 'CVE-2016-6385',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری انکار سرویس '
                                 '(DoS) در قابلیت Smart Install به دلیل مدیریت نادرست پارامترهای لیست تصویر است. یک '
                                 'مهاجم راه دور بدون احراز هویت می\u200cتواند با ارسال بسته\u200cهای Smart Install '
                                 'دستکاری\u200cشده به پورت TCP 4786، باعث نشت حافظه در سوئیچ Cisco شده و در نهایت '
                                 'دستگاه را ری\u200cاستارت کند، که منجر به شرایط انکار سرویس می\u200cشود. برای اطلاعات '
                                 'بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید. توجه داشته باشید که Nessus '
                                 'این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCuy82367 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?b04d6eae\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCuy82367'},
    '99026': {   'pluginName': 'Cisco IOS DHCP Client DoS (cisco-sa-20170322-dhcpc)',
                 'cve': 'CVE-2017-3864',
                 'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS Software تحت تأثیر آسیب\u200cپذیری انکار '
                                'سرویس در پیاده\u200cسازی کلاینت DHCP هنگام تجزیه بسته\u200cهای DHCP است. یک مهاجم راه '
                                'دور بدون احراز هویت می\u200cتواند با ارسال بسته\u200cهای DHCP دستکاری\u200cشده، '
                                'دستگاه را ری\u200cاستارت کند.',
                 'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug ID CSCuu43892 ارجاع شده است، ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?0d54a2ce\n'
                             'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCuu43892'},
    '103565': {   'pluginName': 'Cisco IOS Software DHCP Remote Code Execution Vulnerability',
                  'cve': 'CVE-2017-12240',
                  'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر یک یا چند آسیب\u200cپذیری است. '
                                 'برای اطلاعات بیشتر، به Cisco BIDs و مشاوره امنیتی Cisco مراجعه کنید.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در Cisco bug IDs CSCsm45390 و CSCuw77959 ارجاع شده '
                              'است، ارتقا دهید.',
                  'severity': '4',
                  'see_also': 'http://www.nessus.org/u?5aee7830\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCsm45390\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCuw77959'},
    '72582': {   'pluginName': 'Unsupported Cisco Operating System',
                 'cve': '',
                 'description': 'بر اساس نسخه گزارش\u200cشده، سیستم\u200cعامل Cisco منسوخ شده و دیگر پشتیبانی '
                                'نمی\u200cشود. عدم پشتیبانی به این معناست که هیچ وصله امنیتی جدیدی برای محصول توسط '
                                'فروشنده منتشر نخواهد شد. در نتیجه، احتمالاً حاوی آسیب\u200cپذیری\u200cهای امنیتی است.',
                 'solution': 'به سیستم\u200cعامل Cisco که در حال حاضر پشتیبانی می\u200cشود، ارتقا دهید.',
                 'severity': '4',
                 'see_also': ''},
    '82571': {   'pluginName': 'Cisco IOS Software TCP CIP DoS',
                 'cve': 'CVE-2015-0647, CVE-2015-0648, CVE-2015-0649',
                 'description': 'بر اساس نسخه خودگزارش\u200cشده، Cisco IOS Software تحت تأثیر چندین نقص در '
                                'پیاده\u200cسازی Common Industrial Protocol (CIP) است که به یک مهاجم راه دور بدون '
                                'احراز هویت اجازه می\u200cدهد شرایط انکار سرویس (DoS) ایجاد کند، به شرح زیر: - انکار '
                                'سرویس (ری\u200cاستارت دستگاه) از طریق بسته\u200cهای UDP CIP نادرست (CVE-2015-0647). - '
                                'انکار سرویس (مصرف حافظه) از طریق بسته\u200cهای TCP CIP دستکاری\u200cشده '
                                '(CVE-2015-0648). - انکار سرویس (ری\u200cاستارت دستگاه) از طریق بسته\u200cهای TCP CIP '
                                'نادرست (CVE-2015-0640). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به '
                                'شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره فروشنده را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?8dadcf82\n'
                             'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCum98371\n'
                             'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCun49658\n'
                             'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCun63514'},
    '175373': {   'pluginName': 'Microsoft Message Queuing RCE (CVE-2023-21554, QueueJumper)',
                  'cve': 'CVE-2023-21554',
                  'description': 'Microsoft Message Queuing در هاست راه دور تحت تأثیر آسیب\u200cپذیری اجرای کد از راه '
                                 'دور است. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با استفاده از یک پیام '
                                 'دستکاری\u200cشده، کد دلخواه را روی هاست راه دور اجرا کند.',
                  'solution': 'به\u200cروزرسانی\u200cها را مطابق با مشاوره فروشنده اعمال کنید.',
                  'severity': '4',
                  'see_also': 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-21554\n'
                              'http://www.nessus.org/u?383fb650'},
    '174226': {   'pluginName': 'QNAP QTS Buffer Overflow Vulnerability in Samba (QSA-23-03)',
                  'cve': 'CVE-2022-42898',
                  'description': 'نسخه QNAP QTS نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری سرریز بافر است '
                                 'که در مشاوره QSA-23-03 ارجاع شده است. تجزیه PAC در MIT Kerberos 5 (krb5) قبل از '
                                 'نسخه\u200cهای 1.19.4 و 1.20.x قبل از 1.20.1 دارای سرریزهای عددی است که ممکن است در '
                                 'پلتفرم\u200cهای 32 بیتی منجر به اجرای کد از راه دور (در KDC، kadmind یا سرور برنامه '
                                 'GSS یا Kerberos) شود و در سایر پلتفرم\u200cها باعث انکار سرویس گردد. این مشکل در '
                                 'krb5_pac_parse در lib/krb5/krb/pac.c رخ می\u200cدهد. Heimdal قبل از 7.7.1 نیز نقص '
                                 'مشابهی دارد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-03 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-03'},
    '174225': {   'pluginName': 'QNAP QTS / QuTS hero Buffer Overflow Vulnerabilities in Samba (QSA-23-02)',
                  'cve': 'CVE-2022-3437, CVE-2022-3592',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره QSA-23-02 ارجاع شده\u200cاند: - آسیب\u200cپذیری '
                                 'سرریز بافر مبتنی بر heap در روال\u200cهای unwrap_des() و unwrap_des3() در GSSAPI '
                                 'Heimdal که امکان سرریز بافر محدود در حافظه تخصیص\u200cشده توسط malloc() را '
                                 'می\u200cدهد و می\u200cتواند منجر به انکار سرویس (DoS) شود (CVE-2022-3437). - '
                                 'آسیب\u200cپذیری دنبال کردن لینک نمادین در Samba که به کاربر اجازه می\u200cدهد لینک '
                                 'نمادینی ایجاد کند که باعث می\u200cشود "smbd" از مسیر اشتراک پیکربندی\u200cشده خارج '
                                 'شود و به فایل\u200cهای محدود شده در سیستم فایل سرور دیگر دسترسی پیدا کند '
                                 '(CVE-2022-3592). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره '
                                 'نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-02 را اعمال کنید.',
                  'severity': '2',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-02'},
    '174224': {   'pluginName': 'QNAP QTS / QuTS hero Vulnerabilities in QTS, QuTS hero, QuTScloud, and QVP '
                                '(QSA-23-06)',
                  'cve': 'CVE-2022-27597, CVE-2022-27598',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره QSA-23-06 ارجاع شده\u200cاند. این '
                                 'آسیب\u200cپذیری\u200cها به کاربران راه دور احراز هویت\u200cشده اجازه می\u200cدهند '
                                 'مقادیر محرمانه را به دست آورند. این آسیب\u200cپذیری\u200cها سیستم\u200cعامل\u200cهای '
                                 'QNAP شامل QTS، QuTS hero، QuTScloud و QVP (دستگاه\u200cهای QVR Pro) را تحت تأثیر '
                                 'قرار می\u200cدهند. توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به '
                                 'شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-06 را اعمال کنید.',
                  'severity': '1',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-06'},
    '180014': {   'pluginName': 'QNAP QTS / QuTS hero DoS (QSA-23-09)',
                  'cve': 'CVE-2022-27600',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'انکار سرویس است. یک مهاجم راه دور می\u200cتواند این مشکل را بهره\u200cبرداری کند تا '
                                 'باعث مصرف غیرقابل کنترل منابع شده و شرایط انکار سرویس (DoS) ایجاد کند. توجه داشته '
                                 'باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه '
                                 'وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-09 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-09'},
    '174233': {   'pluginName': 'QNAP QTS / QuTS hero RCE (QSA-23-10)',
                  'cve': 'CVE-2023-23355',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'اجرای کد از راه دور است. در صورت بهره\u200cبرداری، این آسیب\u200cپذیری به کاربران '
                                 'راه دور احراز هویت\u200cشده اجازه می\u200cدهد دستورات دلخواه را از طریق '
                                 'دستگاه\u200cهای QNAP آسیب\u200cپذیر اجرا کنند. توجه داشته باشید که Nessus این مشکل '
                                 'را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-10 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-10'},
    '173793': {   'pluginName': 'QNAP QTS / QuTS hero Vulnerability in sudo (QSA-23-11)',
                  'cve': 'CVE-2023-22809',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری در '
                                 'sudo است که در مشاوره QSA-23-11 ارجاع شده است. در نسخه\u200cهای Sudo قبل از '
                                 '1.9.12p2، قابلیت sudoedit (یا -e) به دلیل مدیریت نادرست آرگومان\u200cهای اضافی در '
                                 'متغیرهای محیطی کاربر (SUDO_EDITOR، VISUAL و EDITOR)، به مهاجم محلی اجازه می\u200cدهد '
                                 'ورودی\u200cهای دلخواه را به لیست فایل\u200cهای پردازش اضافه کند، که می\u200cتواند '
                                 'منجر به افزایش امتیازات شود. این مشکل در نسخه\u200cهای 1.8.0 تا 1.9.12.p1 وجود دارد. '
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-11 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-11'},
    '174232': {   'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities in OpenSSL (QSA-23-15)',
                  'cve': 'CVE-2022-4304, CVE-2022-4450, CVE-2023-0215, CVE-2023-0286',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر چندین '
                                 'آسیب\u200cپذیری در OpenSSL است که در مشاوره QSA-23-15 ارجاع شده\u200cاند: - یک کانال '
                                 'جانبی مبتنی بر زمان\u200cبندی در پیاده\u200cسازی رمزگشایی RSA در OpenSSL وجود دارد '
                                 'که می\u200cتواند برای بازیابی متن ساده در حملات سبک Bleichenbacher استفاده شود '
                                 '(CVE-2022-4304). - تابع PEM_read_bio_ex() در صورت پردازش فایل PEM با داده صفر بایت، '
                                 'باعث آزادسازی دوگانه بافر می\u200cشود که می\u200cتواند منجر به خرابی و انکار سرویس '
                                 'شود (CVE-2022-4450). - تابع BIO_new_NDEF در صورت استفاده نادرست، باعث استفاده پس از '
                                 'آزادسازی می\u200cشود که می\u200cتواند منجر به خرابی شود (CVE-2023-0215). - یک '
                                 'آسیب\u200cپذیری سردرگمی نوع در پردازش آدرس X.400 در GeneralName X.509 ممکن است به '
                                 'مهاجم اجازه دهد محتویات حافظه را بخواند یا انکار سرویس ایجاد کند (CVE-2023-0286). '
                                 'توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-15 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-15'},
    '184809': {   'pluginName': 'QNAP QTS / QuTS hero Command Injection (QSA-23-31)',
                  'cve': 'CVE-2023-23368',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'تزریق دستور سیستم\u200cعامل است که در مشاوره QSA-23-31 ارجاع شده است. این '
                                 'آسیب\u200cپذیری به کاربران اجازه می\u200cدهد از طریق شبکه دستورات را اجرا کنند. این '
                                 'مشکل در نسخه\u200cهای QTS 5.0.1.2376 build 20230421 و بالاتر، QTS 4.5.4.2374 build '
                                 '20230416 و بالاتر، QuTS hero h5.0.1.2376 build 20230421 و بالاتر، QuTS hero '
                                 'h4.5.4.2374 build 20230417 و بالاتر، و QuTScloud c5.0.1.2374 و بالاتر برطرف شده است. '
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-31 را اعمال کنید.',
                  'severity': '4',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-31'},
    '183038': {   'pluginName': 'QNAP QTS / QuTS hero Vulnerability in QTS, QuTS hero, and QuTScloud (QSA-23-37)',
                  'cve': 'CVE-2023-32971, CVE-2023-32972',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره QSA-23-37 ارجاع شده\u200cاند. یک آسیب\u200cپذیری '
                                 'کپی بافر بدون بررسی اندازه ورودی گزارش شده است که چندین نسخه سیستم\u200cعامل QNAP را '
                                 'تحت تأثیر قرار می\u200cدهد. در صورت بهره\u200cبرداری، این آسیب\u200cپذیری به مدیران '
                                 'احراز هویت\u200cشده اجازه می\u200cدهد از طریق شبکه کد اجرا کنند. توجه داشته باشید که '
                                 'Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته '
                                 'است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-37 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-37'},
    '183300': {   'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities (QSA-23-41)',
                  'cve': 'CVE-2023-32970, CVE-2023-32973',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره QSA-23-41 ارجاع شده\u200cاند: - یک آسیب\u200cپذیری '
                                 'ارجاع به اشاره\u200cگر NULL گزارش شده است که چندین نسخه سیستم\u200cعامل QNAP را تحت '
                                 'تأثیر قرار می\u200cدهد و به مدیران احراز هویت\u200cشده اجازه می\u200cدهد از طریق '
                                 'شبکه حمله انکار سرویس (DoS) انجام دهند. QES تحت تأثیر نیست (CVE-2023-32970). - یک '
                                 'آسیب\u200cپذیری کپی بافر بدون بررسی اندازه ورودی گزارش شده است که به مدیران احراز '
                                 'هویت\u200cشده اجازه می\u200cدهد از طریق شبکه کد اجرا کنند (CVE-2023-32973). توجه '
                                 'داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده '
                                 'برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-41 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-41'},
    '190555': {   'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities in QTS, QuTS hero (QSA-23-57)',
                  'cve': 'CVE-2023-47218, CVE-2023-50358',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره QSA-23-57 ارجاع شده\u200cاند. یک آسیب\u200cپذیری '
                                 'تزریق دستور سیستم\u200cعامل گزارش شده است که چندین نسخه سیستم\u200cعامل QNAP را تحت '
                                 'تأثیر قرار می\u200cدهد. در صورت بهره\u200cبرداری، این آسیب\u200cپذیری به کاربران '
                                 'اجازه می\u200cدهد از طریق شبکه دستورات را اجرا کنند (CVE-2023-47218، '
                                 'CVE-2023-50358). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره '
                                 'نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-57 را اعمال کنید.',
                  'severity': '2',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-57'},
    '180254': {   'pluginName': 'QNAP QTS / QuTS hero Vulnerability in QTS and QuTS hero (QSA-23-60)',
                  'cve': 'CVE-2023-34971',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'است که در مشاوره QSA-23-60 ارجاع شده است. یک آسیب\u200cپذیری در قدرت رمزنگاری ناکافی '
                                 'گزارش شده است که سیستم\u200cعامل\u200cهای QNAP را تحت تأثیر قرار می\u200cدهد. در '
                                 'صورت بهره\u200cبرداری، این آسیب\u200cپذیری ممکن است به کلاینت\u200cهای شبکه محلی '
                                 'اجازه دهد داده\u200cها را با استفاده از حملات brute force از طریق بردارهای نامشخص '
                                 'رمزگشایی کنند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-60 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-60'},
    '159568': {   'pluginName': 'QNAP QTS / QuTS hero Insufficient HTTP Security Headers (QSA-21-03)',
                  'cve': 'CVE-2018-19957',
                  'description': 'نسخه QNAP QTS یا QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'مربوط به هدرهای امنیتی HTTP ناکافی است. این آسیب\u200cپذیری به مهاجمان راه دور اجازه '
                                 'می\u200cدهد حملات امنیتی و حریم خصوصی را انجام دهند. توجه داشته باشید که Nessus این '
                                 'مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در مشاوره QSA-21-03 ارجاع شده است، ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-03'},
    '159576': {   'pluginName': 'QNAP QTS / QuTS hero Out-of-Bounds Read (QSA-21-27)',
                  'cve': 'CVE-2021-20254',
                  'description': 'نسخه QNAP QTS یا QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'خواندن خارج از محدوده در SMB است. یک مهاجم راه دور احراز هویت\u200cشده می\u200cتواند '
                                 'از این آسیب\u200cپذیری برای به دست آوردن اطلاعات حساس بهره\u200cبرداری کند. توجه '
                                 'داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده '
                                 'برنامه وابسته است.',
                  'solution': 'راه\u200cحل موقت را اعمال کنید و به نسخه اصلاح\u200cشده مربوطه که در مشاوره QSA-21-27 '
                              'ارجاع شده است، ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-27'},
    '159569': {   'pluginName': 'QNAP QTS / QuTS hero Out-of-Bounds Read (QSA-21-40)',
                  'cve': 'CVE-2021-3712',
                  'description': 'نسخه QNAP QTS یا QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'خواندن خارج از محدوده در OpenSSL است که به مهاجمان راه دور بدون احراز هویت اجازه '
                                 'می\u200cدهد داده\u200cهای حافظه را افشا کنند یا شرایط انکار سرویس (DoS) ایجاد کنند. '
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در مشاوره QSA-21-40 ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-40'},
    '159536': {   'pluginName': 'QNAP QTS / QuTS hero Information Disclosure (QSA-21-53)',
                  'cve': 'CVE-2021-34347',
                  'description': 'نسخه QNAP QTS یا QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'افشای اطلاعات است. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره '
                                 'نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل موقت را اعمال کنید و به نسخه اصلاح\u200cشده مربوطه که در مشاوره QSA-21-53 '
                              'ارجاع شده است، ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-53'},
    '159512': {   'pluginName': 'QNAP QTS / QuTS Hero Arbitrary Code Execution (QSA-21-57)',
                  'cve': '',
                  'description': 'نسخه QNAP QTS / QuTS Hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'اجرای کد دلخواه است. یک مهاجم راه دور بدون احراز هویت می\u200cتواند از این '
                                 'آسیب\u200cپذیری برای دور زدن احراز هویت و اجرای دستورات دلخواه بهره\u200cبرداری کند. '
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در مشاوره QSA-21-57 ارجاع شده است، ارتقا دهید.',
                  'severity': '4',
                  'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-57'},
    '159513': {   'pluginName': 'QNAP QTS / QuTS Hero DEADBOLT Ransomware (QSA-22-02)',
                  'cve': '',
                  'description': 'نسخه QNAP QTS / QuTS Hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'اجرای کد دلخواه است که توسط باج\u200cافزار DEADBOLT به طور فعال مورد '
                                 'بهره\u200cبرداری قرار می\u200cگیرد. این باج\u200cافزار فایل\u200cها را رمزنگاری '
                                 'می\u200cکند، آن\u200cها را با پسوند .deadbolt تغییر نام می\u200cدهد و صفحه ورود را '
                                 'با یادداشت باج\u200cگیری تسخیر می\u200cکند. تحقیقات QNAP نشان داد که باج\u200cافزار '
                                 'از آسیب\u200cپذیری ذکرشده در QSA-21-57 بهره\u200cبرداری می\u200cکند. توجه داشته '
                                 'باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه '
                                 'وابسته است.',
                  'solution': 'به نسخه اصلاح\u200cشده مربوطه که در مشاوره QSA-22-02 ارجاع شده است، ارتقا دهید.',
                  'severity': '4',
                  'see_also': 'https://www.qnap.com/en/security-advisory/qsa-22-02\n'
                              'https://www.qnap.com/en/security-advisory/qsa-21-57'},
    '97994': {   'pluginName': 'Microsoft IIS 6.0 Unsupported Version Detection',
                 'cve': '',
                 'description': 'بر اساس شماره نسخه خودگزارش\u200cشده، نصب Microsoft Internet Information Services '
                                '(IIS) 6.0 روی هاست راه دور دیگر پشتیبانی نمی\u200cشود. عدم پشتیبانی به این معناست که '
                                'هیچ وصله امنیتی جدیدی برای محصول توسط فروشنده منتشر نخواهد شد. در نتیجه، احتمالاً '
                                'حاوی آسیب\u200cپذیری\u200cهای امنیتی است.',
                 'solution': 'به نسخه\u200cای از Microsoft IIS که در حال حاضر پشتیبانی می\u200cشود، ارتقا دهید.',
                 'severity': '4',
                 'see_also': 'http://www.nessus.org/u?d99a8431\n'
                             'https://www.microsoft.com/en-us/cloud-platform/windows-server-2003'},
    '15984': {   'pluginName': 'NFS Share User Mountable',
                 'cve': '',
                 'description': 'Nessus توانست برخی از اشتراک\u200cهای NFS صادرشده توسط سرور راه دور را مونت کند یا '
                                'اطلاعات حساسی مانند فهرست دایرکتوری را افشا کند. یک مهاجم ممکن است از این مشکل برای '
                                'دسترسی به خواندن و احتمالاً نوشتن فایل\u200cها روی هاست راه دور بهره\u200cبرداری کند. '
                                'توجه داشته باشید که برای مونت کردن اشتراک\u200cهای راه دور نیازی به امتیازات root '
                                'نبود، زیرا پورت منبع برای مونت کردن اشتراک\u200cها بالاتر از 1024 بود.',
                 'solution': 'NFS را روی هاست راه دور طوری پیکربندی کنید که فقط هاست\u200cهای مجاز بتوانند '
                             'اشتراک\u200cهای راه دور را مونت کنند. سرور NFS راه دور باید درخواست\u200cهای مونت از '
                             'پورت\u200cهای غیرممتاز را مسدود کند.',
                 'severity': '3',
                 'see_also': ''},
    '11356': {   'pluginName': 'NFS Exported Share Information Disclosure',
                 'cve': 'CVE-1999-0170, CVE-1999-0211, CVE-1999-0554',
                 'description': 'حداقل یکی از اشتراک\u200cهای NFS صادرشده توسط سرور راه دور توسط هاست اسکن\u200cکننده '
                                'قابل مونت بود. یک مهاجم ممکن است از این مشکل برای خواندن (و احتمالاً نوشتن) '
                                'فایل\u200cها روی هاست راه دور بهره\u200cبرداری کند. توجه: اشتراک\u200cهایی که توسط '
                                'ACL شامل IP هاست Nessus محافظت شده\u200cاند، تست نشده\u200cاند.',
                 'solution': 'NFS را روی هاست راه دور طوری پیکربندی کنید که فقط هاست\u200cهای مجاز بتوانند '
                             'اشتراک\u200cهای راه دور را مونت کنند.',
                 'severity': '4',
                 'see_also': ''},
    '24244': {   'pluginName': 'Microsoft .NET Custom Errors Not Set',
                 'cve': '',
                 'description': 'سرور وب ASP.NET راه دور طوری پیکربندی شده است که پیام\u200cهای خطای مفصل را نمایش '
                                'دهد، که ممکن است منجر به افشای اطلاعات حساس درباره نصب راه دور (مانند مسیر سرور وب) '
                                'یا برنامه\u200cهای ASP.NET راه دور شود.',
                 'solution': 'سرور را طوری پیکربندی کنید که گزینه "customErrors mode" به جای "Off" روی "On" تنظیم شود.',
                 'severity': '2',
                 'see_also': ''},
    '197849': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.29 multiple vulnerabilities',
                  'cve': 'CVE-2019-12418, CVE-2019-12418',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.29 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.29_security-9 ارجاع شده '
                                 'است. هنگامی که Apache Tomcat 9.0.0.M1 تا 9.0.28 با JMX Remote Lifecycle Listener '
                                 'پیکربندی شده باشد، یک مهاجم محلی بدون دسترسی به فرآیند یا فایل\u200cهای پیکربندی '
                                 'Tomcat می\u200cتواند رجیستری RMI را دستکاری کند تا حمله مرد میانی انجام دهد و '
                                 'نام\u200cهای کاربری و رمزهای عبور مورد استفاده برای دسترسی به رابط JMX را به دست '
                                 'آورد. مهاجم می\u200cتواند از این اعتبار برای دسترسی به رابط JMX و کنترل کامل بر '
                                 'نمونه Tomcat به دست آورد. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به '
                                 'شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.29 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?cffecfde\nhttp://www.nessus.org/u?e72f505e'},
    '132419': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.30',
                  'cve': 'CVE-2019-17563',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.30 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.30_security-9 ارجاع شده '
                                 'است. هنگام استفاده از احراز هویت FORM در Apache Tomcat 9.0.0.M1 تا 9.0.29، یک پنجره '
                                 'زمانی محدود وجود داشت که مهاجم می\u200cتوانست حمله تثبیت جلسه (session fixation) '
                                 'انجام دهد. این پنجره زمانی برای بهره\u200cبرداری عملی بسیار محدود در نظر گرفته شد، '
                                 'اما برای احتیاط، به\u200cعنوان یک آسیب\u200cپذیری امنیتی در نظر گرفته شده است. توجه '
                                 'داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده '
                                 'برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.30 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?99a9c9f4\nhttp://www.nessus.org/u?ba131b16'},
    '133845': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.31 multiple vulnerabilities',
                  'cve': 'CVE-2019-17569, CVE-2020-1935, CVE-2020-1938',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.31 است و تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.31_security-9 ارجاع '
                                 'شده\u200cاند: - در صورت دسترسی مهاجم به پورت AJP در Apache Tomcat 9.0.0.M1 تا '
                                 '9.0.30، می\u200cتواند فایل\u200cهای دلخواه را بازگرداند یا فایل\u200cها را '
                                 'به\u200cعنوان JSP پردازش کند، که امکان اجرای کد از راه دور را فراهم می\u200cکند '
                                 '(CVE-2020-1938). - کد تجزیه هدر HTTP در Apache Tomcat روشی را برای تجزیه پایان خط '
                                 'استفاده کرد که به هدرهای نامعتبر HTTP اجازه می\u200cداد به\u200cعنوان معتبر تجزیه '
                                 'شوند، و این می\u200cتوانست منجر به HTTP Request Smuggling شود (CVE-2020-1935). - '
                                 'بازسازی در Apache Tomcat 9.0.28 تا 9.0.30 باعث رگرسیون شد که هدرهای '
                                 'Transfer-Encoding نامعتبر را به اشتباه پردازش می\u200cکرد و امکان HTTP Request '
                                 'Smuggling را فراهم می\u200cکرد (CVE-2019-17569). توجه داشته باشید که Nessus این '
                                 'مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.31 یا بالاتر ارتقا دهید.',
                  'severity': '4',
                  'see_also': 'http://www.nessus.org/u?03d0b614\n'
                              'http://www.nessus.org/u?2280d951\n'
                              'http://www.nessus.org/u?3b723448\n'
                              'http://www.nessus.org/u?401ca5f1\n'
                              'http://www.nessus.org/u?a4e13da6\n'
                              'http://www.nessus.org/u?8e640f05\n'
                              'http://www.nessus.org/u?cbc3d54e\n'
                              'http://www.nessus.org/u?ebdb0ad0'},
    '136806': {   'pluginName': 'Apache Tomcat 9.0.0 < 9.0.35',
                  'cve': 'CVE-2020-9484',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.35 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.35_security-9 ارجاع شده '
                                 'است. در Apache Tomcat 9.0.0.M1 تا 9.0.34، اگر مهاجم بتواند محتوای و نام فایل را روی '
                                 'سرور کنترل کند، سرور با PersistenceManager و FileStore پیکربندی شده باشد، و '
                                 'sessionAttributeValueClassNameFilter روی null تنظیم شده باشد یا فیلتر به اندازه کافی '
                                 'ملایم باشد، مهاجم می\u200cتواند با درخواست دستکاری\u200cشده، اجرای کد از راه دور را '
                                 'از طریق سریال\u200cزدایی فایل تحت کنترل خود فعال کند. توجه داشته باشید که همه شرایط '
                                 'ذکرشده باید برقرار باشد تا حمله موفق شود. همچنین، Nessus این مشکل را تست نکرده و '
                                 'تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.35 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?1c58824c'},
    '138098': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.36',
                  'cve': 'CVE-2020-11996',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.36 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.36_security-9 ارجاع شده '
                                 'است. یک دنباله خاص از درخواست\u200cهای HTTP/2 به Apache Tomcat 9.0.0.M1 تا 9.0.35 '
                                 'می\u200cتواند باعث استفاده بالای CPU برای چند ثانیه شود. اگر تعداد کافی از این '
                                 'درخواست\u200cها روی اتصالات HTTP/2 همزمان ارسال شود، سرور ممکن است پاسخگو نباشد. '
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.36 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?e98498cd\nhttp://www.nessus.org/u?45bd805e'},
    '138591': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.37 multiple vulnerabilities',
                  'cve': 'CVE-2020-13934, CVE-2020-13935',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.37 است و تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.37_security-9 ارجاع '
                                 'شده\u200cاند: - طول بار در فریم WebSocket در Apache Tomcat 9.0.0.M1 تا 9.0.36 به '
                                 'درستی اعتبارسنجی نشده و می\u200cتواند باعث حلقه بی\u200cنهایت شود، که چندین درخواست '
                                 'با طول بار نامعتبر می\u200cتواند منجر به انکار سرویس شود (CVE-2020-13935). - یک '
                                 'اتصال مستقیم h2c به Apache Tomcat 9.0.0.M1 تا 9.0.36 پردازشگر HTTP/1.1 را پس از '
                                 'ارتقا به HTTP/2 آزاد نکرد، که در صورت تعداد کافی از این درخواست\u200cها '
                                 'می\u200cتواند باعث OutOfMemoryException و انکار سرویس شود (CVE-2020-13934). توجه '
                                 'داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده '
                                 'برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.37 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?5733e550\n'
                              'http://www.nessus.org/u?d81c5cba\n'
                              'http://www.nessus.org/u?37703c60'},
    '141446': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.38',
                  'cve': 'CVE-2020-13943',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.38 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.38_security-9 ارجاع شده '
                                 'است. اگر یک کلاینت HTTP/2 در Apache Tomcat 9.0.0.M1 تا 9.0.37 از حداکثر تعداد '
                                 'جریان\u200cهای همزمان توافق\u200cشده برای یک اتصال فراتر رود (در نقض پروتکل HTTP/2)، '
                                 'ممکن است یک درخواست بعدی روی آن اتصال شامل هدرهای HTTP از درخواست قبلی باشد، که '
                                 'می\u200cتواند منجر به نمایش پاسخ\u200cهای غیرمنتظره برای منابع به کاربران شود. توجه '
                                 'داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده '
                                 'برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.38 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?0656cf04\nhttp://www.nessus.org/u?771617a1'},
    '147164': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.43 multiple vulnerabilities',
                  'cve': 'CVE-2021-25122, CVE-2021-25329',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.43 است و تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.43_security-9 ارجاع '
                                 'شده\u200cاند: - اصلاح CVE-2020-9484 ناقص بود و در شرایط خاص پیکربندی، Apache Tomcat '
                                 '9.0.0.M1 تا 9.0.41 همچنان در برابر CVE-2020-9484 آسیب\u200cپذیر بود '
                                 '(CVE-2021-25329). - هنگام پاسخ به درخواست\u200cهای اتصال h2c جدید در Apache Tomcat '
                                 '9.0.0.M1 تا 9.0.41، هدرهای درخواست و مقدار محدودی از بدنه درخواست از یک درخواست به '
                                 'درخواست دیگر کپی می\u200cشد، به طوری که کاربر A و کاربر B ممکن است نتایج درخواست '
                                 'کاربر A را ببینند (CVE-2021-25122). توجه داشته باشید که Nessus این مشکلات را تست '
                                 'نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.43 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?00b2f5b4\n'
                              'http://www.nessus.org/u?c6d3f1a3\n'
                              'http://www.nessus.org/u?7051ce31'},
    '144050': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.40 multiple vulnerabilities',
                  'cve': 'CVE-2020-17527, CVE-2021-24122',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.40 است و تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.40_security-9 ارجاع '
                                 'شده\u200cاند. هنگام ارائه منابع از یک مکان شبکه\u200cای با استفاده از سیستم فایل '
                                 'NTFS، Apache Tomcat نسخه\u200cهای 10.0.0-M1 تا 10.0.0-M9، 9.0.0.M1 تا 9.0.39، 8.5.0 '
                                 'تا 8.5.59 و 7.0.0 تا 7.0.106 در برخی پیکربندی\u200cها مستعد افشای کد منبع JSP بودند. '
                                 'دلیل اصلی، رفتار غیرمنتظره API JRE File.getCanonicalPath() بود که به نوبه خود ناشی '
                                 'از رفتار ناسازگار API ویندوز (FindFirstFileW) در برخی شرایط بود (CVE-2021-24122). در '
                                 'حالی که بررسی اشکال 64830 نشان داد که Apache Tomcat 10.0.0-M1 تا 10.0.0-M9، 9.0.0-M1 '
                                 'تا 9.0.39 و 8.5.0 تا 8.5.59 می\u200cتوانستند مقدار هدر درخواست HTTP از جریان قبلی '
                                 'دریافت\u200cشده در یک اتصال HTTP/2 را برای درخواست مرتبط با جریان بعدی استفاده کنند. '
                                 'این ممکن است به خطا و بسته شدن اتصال HTTP/2 منجر شود، اما احتمال نشت اطلاعات بین '
                                 'درخواست\u200cها وجود دارد (CVE-2020-17527). توجه داشته باشید که Nessus این مشکلات را '
                                 'تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.40 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?13c2f9e9\n'
                              'http://www.nessus.org/u?145171fc\n'
                              'http://www.nessus.org/u?2a924804\n'
                              'https://bz.apache.org/bugzilla/show_bug.cgi?id=64830'},
    '194473': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.44 multiple vulnerabilities',
                  'cve': 'CVE-2021-41079, CVE-2024-21733',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.44 است و تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.44_security-9 ارجاع '
                                 'شده\u200cاند. Apache Tomcat 8.5.0 تا 8.5.63، 9.0.0-M1 تا 9.0.43 و 10.0.0-M1 تا '
                                 '10.0.2 بسته\u200cهای TLS ورودی را به درستی اعتبارسنجی نکردند. وقتی Tomcat برای '
                                 'استفاده از NIO+OpenSSL یا NIO2+OpenSSL برای TLS پیکربندی شده بود، یک بسته '
                                 'دستکاری\u200cشده می\u200cتوانست باعث حلقه بی\u200cنهایت شود که منجر به انکار سرویس '
                                 'می\u200cشود (CVE-2021-41079). آسیب\u200cپذیری تولید پیام خطا حاوی اطلاعات حساس در '
                                 'Apache Tomcat نسخه\u200cهای 8.5.7 تا 8.5.63 و 9.0.0-M11 تا 9.0.43 وجود دارد. کاربران '
                                 'باید به نسخه 8.5.64 یا 9.0.44 ارتقا دهند که این مشکل را برطرف می\u200cکند '
                                 '(CVE-2024-21733). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره '
                                 'نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.44 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?7878fefa\n'
                              'http://www.nessus.org/u?aea68c3e\n'
                              'http://www.nessus.org/u?daa9612c'},
    '197830': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.46',
                  'cve': 'CVE-2021-30640',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.46 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.46_security-9 ارجاع شده '
                                 'است. یک آسیب\u200cپذیری در JNDI Realm از Apache Tomcat به مهاجم اجازه می\u200cدهد با '
                                 'استفاده از تغییرات نام کاربری معتبر احراز هویت کند یا برخی از حفاظت\u200cهای '
                                 'ارائه\u200cشده توسط LockOut Realm را دور بزند. این مشکل Apache Tomcat نسخه\u200cهای '
                                 '10.0.0-M1 تا 10.0.5، 9.0.0.M1 تا 9.0.45 و 8.5.0 تا 8.5.65 را تحت تأثیر قرار '
                                 'می\u200cدهد (CVE-2021-30640). توجه داشته باشید که Nessus این مشکل را تست نکرده و '
                                 'تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.46 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?cccadfc4\n'
                              'http://www.nessus.org/u?a4512076\n'
                              'http://www.nessus.org/u?aae142a7\n'
                              'http://www.nessus.org/u?496ee7c6\n'
                              'http://www.nessus.org/u?fc773f1c\n'
                              'http://www.nessus.org/u?1e7f15c3\n'
                              'http://www.nessus.org/u?2ec11b5e\n'
                              'http://www.nessus.org/u?bce99b1b\n'
                              'https://bz.apache.org/bugzilla/show_bug.cgi?id=65224\n'
                              'http://www.nessus.org/u?afd6b0c0'},
    '152182': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.48',
                  'cve': 'CVE-2021-33037',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.48 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.48_security-9 ارجاع شده '
                                 'است. Apache Tomcat نسخه\u200cهای 10.0.0-M1 تا 10.0.6، 9.0.0.M1 تا 9.0.46 و 8.5.0 تا '
                                 '8.5.66 هدر درخواست transfer-encoding HTTP را در برخی شرایط به درستی تجزیه نکردند که '
                                 'منجر به امکان درخواست smuggling می\u200cشود. به\u200cطور خاص: Tomcat هدر انتقال '
                                 'کدگذاری را نادیده گرفت اگر کلاینت اعلام کرد فقط پاسخ HTTP/1.0 را قبول می\u200cکند؛ '
                                 'Tomcat کدگذاری شناسایی را رعایت کرد؛ و Tomcat اطمینان حاصل نکرد که اگر کدگذاری '
                                 'تکه\u200cای موجود باشد، آخرین کدگذاری باشد (CVE-2021-33037). توجه داشته باشید که '
                                 'Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته '
                                 'است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.48 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?3abdcc43\n'
                              'http://www.nessus.org/u?c2af8a80\n'
                              'http://www.nessus.org/u?d8db985a\n'
                              'http://www.nessus.org/u?19f14e83'},
    '166906': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.68',
                  'cve': 'CVE-2022-42252',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.68 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.68_security-9 ارجاع شده '
                                 'است. اگر Apache Tomcat نسخه\u200cهای 8.5.0 تا 8.5.82، 9.0.0-M1 تا 9.0.67، 10.0.0-M1 '
                                 'تا 10.0.26 یا 10.1.0-M1 تا 10.1.0 با تنظیم rejectIllegalHeader روی false پیکربندی '
                                 'شده باشد (پیش\u200cفرض فقط برای 8.5.x)، Tomcat درخواست حاوی هدر Content-Length '
                                 'نامعتبر را رد نکرد، که امکان حمله smuggling درخواست را فراهم می\u200cکند اگر Tomcat '
                                 'پشت یک پروکسی معکوس باشد که درخواست با هدر نامعتبر را رد نکند (CVE-2022-42252). توجه '
                                 'داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده '
                                 'برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.68 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?0e8e4f33\nhttp://www.nessus.org/u?ccba8e49'},
    '160894': {   'pluginName': 'Apache Tomcat 9.0.13 < 9.0.63',
                  'cve': 'CVE-2022-29885',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.63 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.63_security-9 ارجاع شده '
                                 'است. مستندات Apache Tomcat نسخه\u200cهای 10.1.0-M1 تا 10.1.0-M14، 10.0.0-M1 تا '
                                 '10.0.20، 9.0.13 تا 9.0.62 و 8.5.38 تا 8.5.78 به اشتباه بیان کرد که '
                                 'EncryptInterceptor امکان اجرای خوشه\u200cبندی Tomcat را در شبکه غیرقابل اعتماد فراهم '
                                 'می\u200cکند. این درست نبود. در حالی که EncryptInterceptor حفاظت از محرمانگی و '
                                 'یکپارچگی را فراهم می\u200cکند، در برابر همه خطرات مرتبط با اجرا در شبکه غیرقابل '
                                 'اعتماد، به\u200cویژه خطرات انکار سرویس، محافظت نمی\u200cکند (CVE-2022-29885). توجه '
                                 'داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده '
                                 'برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.63 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?718f086d\nhttp://www.nessus.org/u?1c4c7b12'},
    '171657': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.71',
                  'cve': 'CVE-2023-24998',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.71 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.71_security-9 ارجاع شده '
                                 'است. Apache Commons FileUpload قبل از نسخه 1.5 تعداد بخش\u200cهای درخواست را محدود '
                                 'نمی\u200cکند، که امکان دارد مهاجم با بارگذاری مخرب یا مجموعه\u200cای از '
                                 'بارگذاری\u200cها باعث انکار سرویس شود. توجه داشته باشید که مانند همه '
                                 'محدودیت\u200cهای بارگذاری فایل، گزینه جدید پیکربندی (FileUploadBase#setFileCountMax) '
                                 'به\u200cصورت پیش\u200cفرض فعال نیست و باید به\u200cصراحت پیکربندی شود '
                                 '(CVE-2023-24998). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره '
                                 'نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.71 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?4e5de685\nhttp://www.nessus.org/u?47f6bf65'},
    '173251': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.72',
                  'cve': 'CVE-2023-28708',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.72 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.72_security-9 ارجاع شده '
                                 'است. هنگام استفاده از RemoteIpFilter با درخواست\u200cهای دریافت\u200cشده از پروکسی '
                                 'معکوس از طریق HTTP که هدر X-Forwarded-Proto را روی https تنظیم کرده\u200cاند، '
                                 'کوکی\u200cهای جلسه ایجادشده توسط Apache Tomcat نسخه\u200cهای 11.0.0-M1 تا 11.0.0-M2، '
                                 '10.1.0-M1 تا 10.1.5، 9.0.0-M1 تا 9.0.71 و 8.5.0 تا 8.5.85 شامل ویژگی secure نبودند. '
                                 'این می\u200cتوانست باعث انتقال کوکی جلسه از طریق کانال ناامن توسط عامل کاربر شود '
                                 '(CVE-2023-28708). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره '
                                 'نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.72 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?f8a9d8a\n'
                              'https://bz.apache.org/bugzilla/show_bug.cgi?id=66471\n'
                              'http://www.nessus.org/u?fa600361'},
    '180194': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.80',
                  'cve': 'CVE-2023-41080',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.80 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.80_security-9 ارجاع شده '
                                 'است. آسیب\u200cپذیری تغییر مسیر URL به سایت غیرقابل اعتماد (Open Redirect) در ویژگی '
                                 'احراز هویت FORM در Apache Tomcat وجود دارد. این مشکل Apache Tomcat نسخه\u200cهای '
                                 '11.0.0-M1 تا 11.0.0-M10، 10.1.0-M1 تا 10.0.12، 9.0.0-M1 تا 9.0.79 و 8.5.0 تا 8.5.92 '
                                 'را تحت تأثیر قرار می\u200cدهد. این آسیب\u200cپذیری به برنامه وب ROOT (پیش\u200cفرض) '
                                 'محدود است (CVE-2023-41080). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها '
                                 'به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.80 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?8401198b\nhttp://www.nessus.org/u?b28e3588'},
    '182809': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.81 multiple vulnerabilities',
                  'cve': 'CVE-2023-42794, CVE-2023-42795, CVE-2023-44487, CVE-2023-45648',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.81 است و تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.81_security-9 ارجاع '
                                 'شده\u200cاند. اعتبارسنجی نادرست ورودی در Apache Tomcat نسخه\u200cهای 11.0.0-M1 تا '
                                 '11.0.0-M11، 10.1.0-M1 تا 10.1.13، 9.0.0-M1 تا 9.0.81 و 8.5.0 تا 8.5.93 هدرهای تریلر '
                                 'HTTP را به درستی تجزیه نکرد، که می\u200cتوانست باعث شود Tomcat یک درخواست را '
                                 'به\u200cعنوان چندین درخواست پردازش کند و منجر به امکان smuggling درخواست شود '
                                 '(CVE-2023-45648). پروتکل HTTP/2 به دلیل لغو سریع درخواست\u200cها امکان انکار سرویس '
                                 '(مصرف منابع سرور) را فراهم می\u200cکند، که در بازه آگوست تا اکتبر 2023 مورد '
                                 'بهره\u200cبرداری قرار گرفت (CVE-2023-44487). آسیب\u200cپذیری پاکسازی ناقص در Apache '
                                 'Tomcat می\u200cتوانست باعث نشت اطلاعات از درخواست/پاسخ فعلی به درخواست بعدی شود '
                                 '(CVE-2023-42795). نسخه داخلی Commons FileUpload در Apache Tomcat 9.0.70 تا 9.0.80 یک '
                                 'بازسازی در حال پیشرفت را شامل می\u200cشد که در صورت باز نشدن جریانی برای فایل '
                                 'بارگذاری\u200cشده در ویندوز، می\u200cتوانست باعث انکار سرویس شود (CVE-2023-42794). '
                                 'توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.81 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?285c784f\n'
                              'http://www.nessus.org/u?ce3035d3\n'
                              'http://www.nessus.org/u?6e5b0c6b\n'
                              'http://www.nessus.org/u?da979f13\n'
                              'http://www.nessus.org/u?763fc1f5'},
    '186365': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.83',
                  'cve': 'CVE-2023-46589',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.83 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.83_security-9 ارجاع شده '
                                 'است. اعتبارسنجی نادرست ورودی در Apache Tomcat نسخه\u200cهای 11.0.0-M1 تا 11.0.0-M10، '
                                 '10.1.0-M1 تا 10.1.15، 9.0.0-M1 تا 9.0.82 و 8.5.0 تا 8.5.95 هدرهای تریلر HTTP را به '
                                 'درستی تجزیه نکرد. هدر تریلری که از حد اندازه هدر فراتر می\u200cرفت، می\u200cتوانست '
                                 'باعث شود Tomcat یک درخواست را به\u200cعنوان چندین درخواست پردازش کند و منجر به امکان '
                                 'smuggling درخواست شود وقتی پشت یک پروکسی معکوس باشد. کاربران باید به نسخه '
                                 '11.0.0-M11، 10.1.16، 9.0.83 یا 8.5.96 ارتقا دهند که این مشکل را برطرف می\u200cکند '
                                 '(CVE-2023-46589). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره '
                                 'نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.83 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?21205614\nhttp://www.nessus.org/u?dc19921c'},
    '192042': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.86 multiple vulnerabilities',
                  'cve': 'CVE-2024-23672, CVE-2024-24549',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.86 است و تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.86_security-9 ارجاع '
                                 'شده\u200cاند. آسیب\u200cپذیری انکار سرویس از طریق پاکسازی ناقص در Apache Tomcat '
                                 'امکان نگه داشتن اتصالات WebSocket توسط کلاینت\u200cهای WebSocket را فراهم '
                                 'می\u200cکرد که منجر به مصرف منابع افزایش\u200cیافته می\u200cشود. این مشکل Apache '
                                 'Tomcat نسخه\u200cهای 11.0.0-M1 تا 11.0.0-M16، 10.1.0-M1 تا 10.1.18، 9.0.0-M1 تا '
                                 '9.0.85 و 8.5.0 تا 8.5.98 را تحت تأثیر قرار می\u200cدهد (CVE-2024-23672). '
                                 'آسیب\u200cپذیری انکار سرویس به دلیل اعتبارسنجی نادرست ورودی برای درخواست\u200cهای '
                                 'HTTP/2 در Apache Tomcat، در صورتی که درخواست از محدودیت\u200cهای پیکربندی\u200cشده '
                                 'برای هدرها فراتر رود، جریان HTTP/2 تا پس از پردازش همه هدرها ریست نمی\u200cشد '
                                 '(CVE-2024-24549). کاربران باید به نسخه 11.0.0-M17، 10.1.19، 9.0.86 یا 8.5.99 ارتقا '
                                 'دهند که این مشکل را برطرف می\u200cکند. توجه داشته باشید که Nessus این مشکلات را تست '
                                 'نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.86 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?cffd87b0\n'
                              'http://www.nessus.org/u?77b8126b\n'
                              'http://www.nessus.org/u?d3d2aa27'},
    '201848': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.90',
                  'cve': 'CVE-2024-34750',
                  'description': 'نسخه Tomcat نصب\u200cشده روی هاست راه دور قبل از 9.0.90 است و تحت تأثیر '
                                 'آسیب\u200cپذیری است که در مشاوره fixed_in_apache_tomcat_9.0.90_security-9 ارجاع شده '
                                 'است. آسیب\u200cپذیری مدیریت نادرست شرایط استثنایی و مصرف کنترل\u200cنشده منابع در '
                                 'Apache Tomcat، هنگامی که جریان HTTP/2 را پردازش می\u200cکند، برخی موارد هدرهای بیش '
                                 'از حد HTTP را به درستی مدیریت نکرد. این منجر به شمارش نادرست جریان\u200cهای فعال '
                                 'HTTP/2 شد که باعث استفاده از تایم\u200cاوت بی\u200cنهایت نادرست شد و اجازه داد '
                                 'اتصالاتی که باید بسته می\u200cشدند، باز بمانند. این مشکل Apache Tomcat نسخه\u200cهای '
                                 '11.0.0-M1 تا 11.0.0-M20، 10.1.0-M1 تا 10.1.24 و 9.0.0-M1 تا 9.0.89 را تحت تأثیر قرار '
                                 'می\u200cدهد. کاربران باید به نسخه 11.0.0-M21، 10.1.25 یا 9.0.90 ارتقا دهند که این '
                                 'مشکل را برطرف می\u200cکند (CVE-2024-34750). توجه داشته باشید که Nessus این مشکل را '
                                 'تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.90 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?c0d803ed\nhttp://www.nessus.org/u?9c97b7d7'},
    '159464': {   'pluginName': 'Apache Tomcat 9.0.0.M1 < 9.0.62 Spring4Shell CVE-2021-43980',
                  'cve': 'CVE-2021-43980',
                  'description': 'نسخه Apache Tomcat نصب\u200cشده روی هاست راه دور 9.x قبل از 9.0.62 است. '
                                 'پیاده\u200cسازی ساده\u200cشده خواندن و نوشتن مسدود در Tomcat 10 و به عقب '
                                 'پورت\u200cشده به Tomcat 9.0.47 به بعد، یک اشکال همزمانی طولانی\u200cمدت (اما بسیار '
                                 'سخت برای فعال\u200cسازی) را در Apache Tomcat نسخه\u200cهای 10.1.0 تا 10.1.0-M12، '
                                 '10.0.0-M1 تا 10.0.18، 9.0.0-M1 تا 9.0.60 و 8.5.0 تا 8.5.77 نشان داد که '
                                 'می\u200cتوانست باعث شود اتصالات کلاینت یک نمونه Http11Processor را به اشتراک بگذارند '
                                 'و پاسخ\u200cها یا بخشی از پاسخ\u200cها به کلاینت اشتباه ارسال شود (CVE-2021-43980). '
                                 'توجه: این تغییرات برای کاهش اثرات CVE-2022-22965 است.',
                  'solution': 'به نسخه Apache Tomcat 9.0.62 یا بالاتر ارتقا دهید.',
                  'severity': '1',
                  'see_also': 'http://www.nessus.org/u?f8a02181\nhttp://www.nessus.org/u?a9b73a07'},
    '179655': {   'pluginName': 'ManageEngine OpManager Plus < 12.7.109 / 12.7.110 < 12.7.120 / 12.7.121 < 12.7.131 '
                                'Cross-Site WebSocket Hijacking',
                  'cve': 'CVE-2023-29505',
                  'description': 'نسخه ManageEngine OpManager در حال اجرا روی سرور وب راه دور قبل از 12.7.109، یا نسخه '
                                 '12.7.110 قبل از 12.7.120، یا نسخه 12.7.121 قبل از 12.7.131 است. بنابراین دارای '
                                 'آسیب\u200cپذیری در نقطه پایانی WebSocket است که امکان سرقت WebSocket بین\u200cسایتی '
                                 'را فراهم می\u200cکند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به '
                                 'شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?980f64b4\n'
                              'http://www.nessus.org/u?1981ec1f\n'
                              'http://www.nessus.org/u?4984a655'},
    '202718': {   'pluginName': 'ManageEngine OpManager XSS (CVE-2024-38870)',
                  'cve': 'CVE-2024-38870',
                  'description': 'یک آسیب\u200cپذیری اسکریپت\u200cنویسی بین\u200cسایتی در سرور پروکسی '
                                 'پیکربندی\u200cشده برای ManageEngine OpManager نسخه\u200cهای 12.8.103 و '
                                 'پایین\u200cتر، 12.8.151 تا 12.8.237، یا 12.8.247 تا 12.8.249 وجود دارد. یک '
                                 'آسیب\u200cپذیری XSS ذخیره\u200cشده در گزارش\u200cهای زمان\u200cبندی\u200cشده کشف شد. '
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',
                  'severity': '1',
                  'see_also': 'http://www.nessus.org/u?a432b5eb'},
    '206271': {   'pluginName': 'ManageEngine OpManager RCE (CVE-2024-5466)',
                  'cve': 'CVE-2024-5466',
                  'description': 'Zohocorp ManageEngine OpManager و Remote Monitoring and Management نسخه\u200cهای '
                                 '128329 و پایین\u200cتر در گزینه عامل استقرار آسیب\u200cپذیر به اجرای کد از راه دور '
                                 'احراز هویت\u200cشده هستند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها '
                                 'به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'https://www.manageengine.com/itom/advisory/cve-2024-5466.html'},
    '187974': {   'pluginName': 'ManageEngine OpManager Path Traversal (CVE-2023-47211)',
                  'cve': 'CVE-2023-47211',
                  'description': 'یک آسیب\u200cپذیری پیمایش مسیر در عملکرد uploadMib از ManageEngine OpManager '
                                 '12.7.258 وجود دارد. یک درخواست HTTP دستکاری\u200cشده می\u200cتواند منجر به ایجاد '
                                 'فایل دلخواه شود. مهاجم می\u200cتواند یک فایل MiB مخرب ارسال کند تا این '
                                 'آسیب\u200cپذیری را فعال کند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها '
                                 'به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?e5235351'},
    '204970': {   'pluginName': 'ManageEngine OpManager SQLi (CVE-2024-6748)',
                  'cve': 'CVE-2024-6748',
                  'description': 'Zohocorp ManageEngine OpManager، OpManager Plus، OpManager MSP و RMM نسخه\u200cهای '
                                 '128317 و پایین\u200cتر در نظارت URL آسیب\u200cپذیر به تزریق SQL احراز هویت\u200cشده '
                                 'هستند. توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'https://www.manageengine.com/itom/advisory/cve-2024-6748.html'},
    '166961': {   'pluginName': 'ManageEngine OpManager SQLi (CVE-2022-27908)',
                  'cve': 'CVE-2022-27908',
                  'description': 'نسخه ManageEngine OpManager در حال اجرا روی سرور وب راه دور تحت تأثیر '
                                 'آسیب\u200cپذیری تزریق SQL (SQLi) در ماژول گزارش\u200cهای موجودی است. توجه داشته '
                                 'باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه '
                                 'وابسته است.',
                  'solution': 'ManageEngine OpManager را طبق مشاوره فروشنده ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?f42508db'},
    '121008': {   'pluginName': 'SSL / TLS Certificate Known Hard Coded Private Keys',
                  'cve': 'CVE-2015-6358, CVE-2015-7255, CVE-2015-7256, CVE-2015-7276, CVE-2015-8251',
                  'description': 'هاست راه دور سرویسی را اجرا می\u200cکند که از یک کلید خصوصی SSL/TLS شناخته\u200cشده '
                                 'عمومی استفاده می\u200cکند. مهاجم ممکن است از این کلید برای رمزگشایی ترافیک '
                                 'رهگیری\u200cشده بین کاربران و دستگاه استفاده کند. یک مهاجم راه دور همچنین '
                                 'می\u200cتواند حمله مرد میانی را برای دسترسی به سیستم یا تغییر داده\u200cها در حین '
                                 'انتقال انجام دهد.',
                  'solution': 'در صورت امکان، گواهینامه\u200cهای X.509 را تغییر دهید تا برای دستگاه منحصربه\u200cفرد '
                              'باشند یا با فروشنده برای راهنمایی تماس بگیرید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?48f09948\n'
                              'https://github.com/sec-consult/houseofkeys\n'
                              'https://www.kb.cert.org/vuls/id/566724/'},
    '119780': {   'pluginName': 'Netatalk OpenSession Remote Code Execution',
                  'cve': 'CVE-2018-1160',
                  'description': 'سرور پروتکل فایلینگ اپل (AFP) در حال اجرا روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'اجرای کد از راه دور به دلیل شرایط سرریز بافر هنگام مدیریت درخواست OpenSession است. '
                                 'یک مهاجم راه دور بدون احراز هویت می\u200cتواند از این مشکل از طریق پیام '
                                 'دستکاری\u200cشده برای اجرای کد دلخواه بهره\u200cبرداری کند.',
                  'solution': 'به Netatalk نسخه 3.1.12 یا بالاتر ارتقا دهید.',
                  'severity': '4',
                  'see_also': 'http://netatalk.sourceforge.net/3.1/ReleaseNotes3.1.12.html\n'
                              'http://www.nessus.org/u?6d202fae'},
    '42411': {   'pluginName': 'Microsoft Windows SMB Shares Unprivileged Access',
                 'cve': 'CVE-1999-0519, CVE-1999-0520',
                 'description': 'هاست راه دور دارای یک یا چند اشتراک ویندوز است که می\u200cتوان از طریق شبکه با اعتبار '
                                'ارائه\u200cشده به آن\u200cها دسترسی پیدا کرد. بسته به حقوق اشتراک، ممکن است به مهاجم '
                                'اجازه دهد داده\u200cهای محرمانه را بخواند/بنویسد.',
                 'solution': 'برای محدود کردن دسترسی در ویندوز، اکسپلورر را باز کنید، روی هر اشتراک کلیک راست کنید، به '
                             'تب «اشتراک\u200cگذاری» بروید و روی «مجوزها» کلیک کنید.',
                 'severity': '3',
                 'see_also': ''},
    '90509': {   'pluginName': 'Samba Badlock Vulnerability',
                 'cve': 'CVE-2016-2118',
                 'description': 'نسخه Samba، یک سرور CIFS/SMB برای لینوکس و یونیکس، در حال اجرا روی هاست راه دور تحت '
                                'تأثیر نقصی است که به نام Badlock شناخته می\u200cشود و در پروتکل\u200cهای Security '
                                'Account Manager (SAM) و Local Security Authority (Domain Policy) (LSAD) به دلیل '
                                'مذاکره نادرست سطح احراز هویت از طریق کانال\u200cهای Remote Procedure Call (RPC) وجود '
                                'دارد. یک مهاجم مرد میانی که بتواند ترافیک بین کلاینت و سرور میزبان پایگاه داده SAM را '
                                'رهگیری کند، می\u200cتواند این نقص را برای اجبار به کاهش سطح احراز هویت '
                                'بهره\u200cبرداری کند، که اجازه اجرای تماس\u200cهای شبکه Samba دلخواه در زمینه کاربر '
                                'رهگیری\u200cشده را می\u200cدهد، مانند مشاهده یا تغییر داده\u200cهای امنیتی حساس در '
                                'پایگاه داده Active Directory (AD) یا غیرفعال کردن سرویس\u200cهای حیاتی.',
                 'solution': 'به نسخه Samba 4.2.11 / 4.3.8 / 4.4.2 یا بالاتر ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'http://badlock.org\nhttps://www.samba.org/samba/security/CVE-2016-2118.html'},
    '191711': {   'pluginName': 'VMware ESXi 7.0 / 8.0 Multiple Vulnerabilities (VMSA-2024-0006)',
                  'cve': 'CVE-2024-22252, CVE-2024-22253, CVE-2024-22254, CVE-2024-22255',
                  'description': 'نسخه VMware ESXi نصب\u200cشده روی هاست راه دور قبل از 7.0 Update 3p، 8.0 قبل از 8.0 '
                                 'Update 1d، یا 8.0 قبل از 8.0 Update 2b است و تحت تأثیر چندین آسیب\u200cپذیری است که '
                                 'در مشاوره VMSA-2024-0006 ارجاع شده\u200cاند: VMware ESXi، Workstation و Fusion شامل '
                                 'آسیب\u200cپذیری استفاده پس از آزادسازی در کنترلر USB XHCI (CVE-2024-22252)، '
                                 'آسیب\u200cپذیری استفاده پس از آزادسازی در کنترلر USB UHCI (CVE-2024-22253)، '
                                 'آسیب\u200cپذیری نوشتن خارج از محدوده در VMware ESXi (CVE-2024-22254)، و '
                                 'آسیب\u200cپذیری افشای اطلاعات در کنترلر USB UHCI (CVE-2024-22255). توجه داشته باشید '
                                 'که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه '
                                 'وابسته است.',
                  'solution': 'به VMware ESXi 7.0 Update 3p، 8.0 Update 1d یا 8.0 Update 2b یا بالاتر ارتقا دهید.',
                  'severity': '4',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2024-0006.html'},
    '201125': {   'pluginName': 'VMware ESXi 7.0 / 8.0 Out-of-Bounds read (CVE-2024-37086)',
                  'cve': 'CVE-2024-37086',
                  'description': 'نسخه VMware ESXi نصب\u200cشده روی هاست راه دور قبل از 7.0 Update 3q یا 8.0 قبل از '
                                 '8.0 Update 3 است و تحت تأثیر آسیب\u200cپذیری خواندن خارج از محدوده است که در مشاوره '
                                 'VMSA-2024-0013 ارجاع شده است. توجه داشته باشید که Nessus این مشکلات را تست نکرده و '
                                 'تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به VMware ESXi 7.0 Update 3p، 8.0 Update 1d یا 8.0 Update 2b یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?04fbf245'},
    '81379': {   'pluginName': "Zoho ManageEngine OpManager 'OPM_BVNAME' Multiple Vulnerabilities",
                 'cve': 'CVE-2014-7868, CVE-2016-82014, CVE-2016-82015',
                 'description': 'هاست راه دور نسخه\u200cای از Zoho ManageEngine OpManager را اجرا می\u200cکند که تحت '
                                'تأثیر چندین آسیب\u200cپذیری است: یک آسیب\u200cپذیری تزریق SQL کور به دلیل عدم تصفیه '
                                "مناسب ورودی ارائه\u200cشده توسط کاربر به پارامتر 'OPM_BVNAME' از سرولت APMBVHandler "
                                'وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند از این برای تغییر پایگاه '
                                'داده برنامه و احتمالاً کسب حقوق مدیریتی بهره\u200cبرداری کند (CVE-2014-7868 / '
                                'CVE-2016-82014). یک آسیب\u200cپذیری اسکریپت\u200cنویسی بین\u200cسایتی (XSS) بازتابی '
                                "به دلیل اعتبارسنجی نادرست ورودی ارائه\u200cشده توسط کاربر به پارامتر 'OPM_BVNAME' از "
                                'سرولت APMBVHandler وجود دارد. یک مهاجم وابسته به زمینه می\u200cتواند از طریق درخواست '
                                'دستکاری\u200cشده، کد اسکریپت دلخواه را در جلسه مرورگر کاربر اجرا کند '
                                '(CVE-2016-82015). توجه داشته باشید که آسیب\u200cپذیری\u200cهای تزریق SQL اضافی وجود '
                                'دارد؛ با این حال، Nessus این\u200cها را تست نکرده است.',
                 'solution': 'Zoho وصله\u200cای برای نسخه\u200cهای ManageEngine OpManager 11.3، 11.4 و 11.5 منتشر کرده '
                             'است؛ با این حال، وصله تنها یک اصلاح جزئی است. برای اصلاح کامل به نسخه OpManager 11.6 '
                             'ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?f9f0ae00\nhttps://www.tenable.com/security/research/tra-2016-10'},
    '185897': {   'pluginName': 'QNAP QTS / QuTS hero Command Injection (QSA-23-24)',
                  'cve': 'CVE-2023-23367',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'است که در مشاوره QSA-23-24 ارجاع شده است. یک آسیب\u200cپذیری تزریق دستور '
                                 'سیستم\u200cعامل گزارش شده است که چندین نسخه سیستم\u200cعامل QNAP را تحت تأثیر قرار '
                                 'می\u200cدهد. در صورت بهره\u200cبرداری، این آسیب\u200cپذیری می\u200cتواند به مدیران '
                                 'احراز هویت\u200cشده اجازه دهد از طریق شبکه دستورات را اجرا کنند. این آسیب\u200cپذیری '
                                 'در نسخه\u200cهای QTS 5.0.1.2376 build 20230421 و بالاتر، QuTS hero h5.0.1.2376 build '
                                 '20230421 و بالاتر، و QuTScloud c5.1.0.2498 و بالاتر برطرف شده است (CVE-2023-23367). '
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-24 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-24'},
    '183970': {   'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities in ClamAV (QSA-23-26)',
                  'cve': 'CVE-2023-20032, CVE-2023-20052',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر چندین '
                                 'آسیب\u200cپذیری است که در مشاوره QSA-23-26 ارجاع شده\u200cاند. یک آسیب\u200cپذیری در '
                                 'تجزیه\u200cکننده فایل پارتیشن HFS+ از ClamAV نسخه\u200cهای 1.0.0 و قبل\u200cتر، '
                                 '0.105.1 و قبل\u200cتر، و 0.103.7 و قبل\u200cتر می\u200cتوانست به یک مهاجم راه دور '
                                 'بدون احراز هویت اجازه دهد کد دلخواه را اجرا کند. این آسیب\u200cپذیری به دلیل عدم '
                                 'بررسی اندازه بافر است که ممکن است منجر به سرریز بافر پشته شود. مهاجم می\u200cتواند '
                                 'با ارسال یک فایل پارتیشن HFS+ دستکاری\u200cشده برای اسکن توسط ClamAV این '
                                 'آسیب\u200cپذیری را بهره\u200cبرداری کند (CVE-2023-20032). یک آسیب\u200cپذیری در '
                                 'تجزیه\u200cکننده فایل DMG از ClamAV نسخه\u200cهای 1.0.0 و قبل\u200cتر، 0.105.1 و '
                                 'قبل\u200cتر، و 0.103.7 و قبل\u200cتر می\u200cتوانست به یک مهاجم راه دور بدون احراز '
                                 'هویت اجازه دهد اطلاعات حساس را روی دستگاه تحت تأثیر دسترسی پیدا کند. این به دلیل '
                                 'فعال کردن جایگزینی موجودیت XML است که ممکن است منجر به تزریق موجودیت خارجی XML شود '
                                 '(CVE-2023-20052). توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره '
                                 'نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-26 را اعمال کنید.',
                  'severity': '4',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-26'},
    '184808': {   'pluginName': 'QNAP QTS / QuTS hero SSRF QSA-23-51',
                  'cve': 'CVE-2023-39301',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'است که در مشاوره QSA-23-51 ارجاع شده است. یک آسیب\u200cپذیری جعل درخواست سمت سرور '
                                 '(SSRF) گزارش شده است که چندین نسخه سیستم\u200cعامل QNAP را تحت تأثیر قرار '
                                 'می\u200cدهد. در صورت بهره\u200cبرداری، این آسیب\u200cپذیری می\u200cتواند به کاربران '
                                 'احراز هویت\u200cشده اجازه دهد داده\u200cهای برنامه را از طریق شبکه بخوانند. این '
                                 'آسیب\u200cپذیری در نسخه\u200cهای QTS 5.0.1.2514 build 20230906 و بالاتر، QTS '
                                 '5.1.1.2491 build 20230815 و بالاتر، QuTS hero h5.0.1.2515 build 20230907 و بالاتر، '
                                 'QuTS hero h5.1.1.2488 build 20230812 و بالاتر، و QuTScloud c5.1.0.2498 و بالاتر '
                                 'برطرف شده است (CVE-2023-39301). توجه داشته باشید که Nessus این مشکل را تست نکرده و '
                                 'تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-51 را اعمال کنید.',
                  'severity': '2',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-51'},
    '180276': {   'pluginName': 'QNAP QTS / QuTS hero Vulnerability in QTS and QuTS hero (QSA-23-59)',
                  'cve': 'CVE-2023-34973',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'است که در مشاوره QSA-23-59 ارجاع شده است. یک آسیب\u200cپذیری آنتروپی ناکافی گزارش '
                                 'شده است که سیستم\u200cعامل\u200cهای QNAP را تحت تأثیر قرار می\u200cدهد. در صورت '
                                 'بهره\u200cبرداری، این آسیب\u200cپذیری ممکن است به کاربران راه دور اجازه دهد رازها را '
                                 'از طریق بردارهای نامشخص پیش\u200cبینی کنند. این آسیب\u200cپذیری در نسخه\u200cهای QTS '
                                 '5.0.1.2425 build 20230609 و بالاتر، QTS 5.1.0.2444 build 20230629 و بالاتر، و QuTS '
                                 'hero h5.1.0.2424 build 20230609 و بالاتر برطرف شده است (CVE-2023-34973). توجه داشته '
                                 'باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه '
                                 'وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-59 را اعمال کنید.',
                  'severity': '2',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-59'},
    '159504': {   'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities in Samba (QSA-22-03)',
                  'cve': 'CVE-2021-44141, CVE-2021-44142, CVE-2022-0336',
                  'description': 'نسخه QNAP QTS یا QuTS hero روی هاست راه دور تحت تأثیر چندین آسیب\u200cپذیری در مؤلفه '
                                 'Samba است، به شرح زیر: ماژول vfs_fruit در Samba از ویژگی\u200cهای گسترده فایل (EA، '
                                 'xattr) برای ارائه سازگاری بهبود یافته با کلاینت\u200cهای SMB اپل و قابلیت همکاری با '
                                 'فایل\u200cسرور Netatalk 3 AFP استفاده می\u200cکند. نسخه\u200cهای Samba قبل از '
                                 '4.13.17، 4.14.12 و 4.15.5 با vfs_fruit پیکربندی\u200cشده، امکان خواندن و نوشتن خارج '
                                 'از محدوده در پشته را از طریق ویژگی\u200cهای گسترده فایل دستکاری\u200cشده فراهم '
                                 'می\u200cکنند. یک مهاجم راه دور با دسترسی نوشتن به ویژگی\u200cهای گسترده فایل '
                                 'می\u200cتواند کد دلخواه را با امتیازات smbd، معمولاً root، اجرا کند '
                                 '(CVE-2021-44142). همه نسخه\u200cهای Samba قبل از 4.15.5 در برابر یک کلاینت مخرب که '
                                 'از پیوند سمبلیک سرور برای تعیین وجود فایل یا دایرکتوری در بخشی از سیستم فایل سرور که '
                                 'تحت تعریف اشتراک صادر نشده است، آسیب\u200cپذیر هستند. برای موفقیت این حمله، SMB1 با '
                                 'افزونه\u200cهای یونیکس باید فعال باشد (CVE-2021-44141). کاربران AD Samba که قادر به '
                                 'نوشتن در حساب هستند، می\u200cتوانند سرویس\u200cهای موجود را جعل کنند، ترافیک را '
                                 'رهگیری کنند و باعث انکار سرویس (DoS) شوند (CVE-2022-0336). توجه داشته باشید که '
                                 'Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته '
                                 'است.',
                  'solution': 'راه\u200cحل موقت را اعمال کنید و به نسخه ثابت مربوطه ارجاع\u200cشده در مشاوره QSA-22-03 '
                              'ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/qsa-22-03'},
    '170017': {   'pluginName': 'Cisco TelePresence CE SSRF (cisco-sa-roomos-trav-beFvCcyu)',
                  'cve': 'CVE-2023-20002, CVE-2023-20008',
                  'description': 'طبق نسخه خودگزارش\u200cشده، نرم\u200cافزار Cisco TelePresence Collaboration Endpoint '
                                 'تحت تأثیر آسیب\u200cپذیری جعل درخواست سمت سرور (SSRF) است. به دلیل اعتبارسنجی نادرست '
                                 'ورودی ارائه\u200cشده توسط کاربر، یک مهاجم محلی می\u200cتواند درخواست\u200cهای شبکه '
                                 'دلخواه را که از سیستم تحت تأثیر سرچشمه می\u200cگیرند، ارسال کند. توجه داشته باشید که '
                                 'Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته '
                                 'است.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCwc85914 ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?80b65db2\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc85914'},
    '170018': {   'pluginName': 'Cisco TelePresence CE Arbitrary File Write (cisco-sa-roomos-trav-beFvCcyu)',
                  'cve': 'CVE-2023-20008',
                  'description': 'طبق نسخه خودگزارش\u200cشده، نرم\u200cافزار Cisco TelePresence Collaboration Endpoint '
                                 'تحت تأثیر آسیب\u200cپذیری نوشتن فایل دلخواه است. به دلیل کنترل\u200cهای دسترسی '
                                 'نادرست روی فایل\u200cهای موجود در سیستم محلی، یک مهاجم محلی می\u200cتواند با قرار '
                                 'دادن یک پیوند سمبلیک در مکان خاصی در سیستم فایل محلی، فایل\u200cهای دلخواه را روی '
                                 'دستگاه تحت تأثیر بازنویسی کند. توجه داشته باشید که Nessus این مشکل را تست نکرده و '
                                 'تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCwc47201 ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?80b65db2\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc47201'},
    '174928': {   'pluginName': 'Cisco TelePresence CE and RoomOS Privilege Escalation '
                                '(cisco-sa-roomos-file-write-rHKwegKf)',
                  'cve': 'CVE-2023-20090',
                  'description': 'طبق نسخه خودگزارش\u200cشده، نرم\u200cافزار Cisco TelePresence Collaboration Endpoint '
                                 'تحت تأثیر آسیب\u200cپذیری ارتقا امتیازات است. به دلیل کنترل دسترسی نادرست روی برخی '
                                 'دستورات CLI، یک مهاجم محلی احراز هویت\u200cشده می\u200cتواند با اجرای مجموعه\u200cای '
                                 'از دستورات دستکاری\u200cشده، امتیازات را به root ارتقا دهد. توجه داشته باشید که '
                                 'Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته '
                                 'است.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCwc85883 ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?de1589e7\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc85883'},
    '166375': {   'pluginName': 'Cisco TelePresence CE Path Traversal (cisco-sa-roomos-trav-beFvCcyu) (CSCwb29733)',
                  'cve': 'CVE-2022-20811',
                  'description': 'طبق نسخه خودگزارش\u200cشده، نرم\u200cافزار Cisco TelePresence Collaboration Endpoint '
                                 'تحت تأثیر آسیب\u200cپذیری در xAPI نقطه پایانی ویدیویی Cisco TelePresence CE است که '
                                 'می\u200cتواند به یک مهاجم راه دور احراز هویت\u200cشده اجازه دهد حملات پیمایش '
                                 'دایرکتوری را روی دستگاه تحت تأثیر انجام دهد. این آسیب\u200cپذیری به دلیل اعتبارسنجی '
                                 'ناکافی ورودی ارائه\u200cشده توسط کاربر است. یک مهاجم می\u200cتواند با ارسال یک '
                                 'درخواست دستکاری\u200cشده به xAPI از این آسیب\u200cپذیری بهره\u200cبرداری کند. '
                                 'بهره\u200cبرداری موفق می\u200cتواند به مهاجم اجازه دهد فایل\u200cهای دلخواه را در '
                                 'دستگاه بخواند و بنویسد و امتیازات را از مدیر به root ارتقا دهد. برای '
                                 'بهره\u200cبرداری از این آسیب\u200cپذیری، مهاجم نیاز به حساب مدیر دارد. توجه داشته '
                                 'باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه '
                                 'وابسته است.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCwb29733 ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?bacc02de\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwb29733'},
    '166374': {   'pluginName': 'Cisco TelePresence CE Path Traversal (cisco-sa-roomos-trav-beFvCcyu) (CSCwc21962)',
                  'cve': 'CVE-2022-20776',
                  'description': 'طبق نسخه خودگزارش\u200cشده، نرم\u200cافزار Cisco TelePresence Collaboration Endpoint '
                                 'تحت تأثیر آسیب\u200cپذیری در xAPI نقطه پایانی ویدیویی Cisco TelePresence CE است که '
                                 'می\u200cتواند به یک مهاجم محلی احراز هویت\u200cشده اجازه دهد حملات پیمایش دایرکتوری '
                                 'را روی دستگاه تحت تأثیر انجام دهد. این آسیب\u200cپذیری به دلیل اعتبارسنجی ناکافی '
                                 'ورودی ارائه\u200cشده توسط کاربر است. یک مهاجم می\u200cتواند با ارسال یک درخواست '
                                 'دستکاری\u200cشده به xAPI از این آسیب\u200cپذیری بهره\u200cبرداری کند. '
                                 'بهره\u200cبرداری موفق می\u200cتواند به مهاجم اجازه دهد فایل\u200cهای دلخواه را در '
                                 'دستگاه بخواند و بنویسد و امتیازات را از مدیر به root ارتقا دهد. برای '
                                 'بهره\u200cبرداری از این آسیب\u200cپذیری، مهاجم نیاز به حساب مدیر دارد. توجه داشته '
                                 'باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه '
                                 'وابسته است.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCwc21962 ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?bacc02de\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc21962'},
    '166376': {   'pluginName': 'Cisco TelePresence CE Multiple Vulnerabilities (cisco-sa-roomos-trav-beFvCcyu)',
                  'cve': 'CVE-2022-20953, CVE-2022-20954, CVE-2022-20955',
                  'description': 'طبق نسخه خودگزارش\u200cشده، نرم\u200cافزار Cisco TelePresence Collaboration Endpoint '
                                 'تحت تأثیر چندین آسیب\u200cپذیری است: یک آسیب\u200cپذیری در Cisco TelePresence CE '
                                 'می\u200cتواند به یک مهاجم محلی احراز هویت\u200cشده اجازه دهد اطلاعات حساس را روی '
                                 'دستگاه تحت تأثیر مشاهده کند. این آسیب\u200cپذیری به دلیل تخصیص مجوزهای بیش از حد به '
                                 'دستورات سیستمی وجود دارد. یک مهاجم می\u200cتواند با ارسال یک درخواست '
                                 'دستکاری\u200cشده به دستگاه تحت تأثیر، از این آسیب\u200cپذیری بهره\u200cبرداری کند. '
                                 'بهره\u200cبرداری موفق می\u200cتواند به مهاجم اجازه دهد ضربات کلیدهای کیبورد USB متصل '
                                 'به دستگاه تحت تأثیر را نظارت کند (CVE-2022-20953). یک آسیب\u200cپذیری در CLI از '
                                 'Cisco TelePresence CE می\u200cتواند به یک مهاجم محلی احراز هویت\u200cشده اجازه دهد '
                                 'فایل\u200cهای دلخواه را در سیستم محلی بازنویسی کند. این آسیب\u200cپذیری به دلیل '
                                 'کنترل\u200cهای دسترسی نادرست روی فایل\u200cهای موجود در سیستم فایل محلی است. یک '
                                 'مهاجم می\u200cتواند با قرار دادن یک پیوند سمبلیک در مکان خاصی در سیستم فایل محلی از '
                                 'این آسیب\u200cپذیری بهره\u200cبرداری کند (CVE-2022-20954). آسیب\u200cپذیری مشابه '
                                 'دیگری در Cisco TelePresence CE وجود دارد که به یک مهاجم محلی احراز هویت\u200cشده '
                                 'اجازه می\u200cدهد فایل\u200cهای دلخواه را در سیستم محلی بازنویسی کند '
                                 '(CVE-2022-20955). توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره '
                                 'نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه\u200cهای باگ سیسکو CSCwc47215، CSCwc47220 و '
                              'CSCwc47228 ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?bacc02de\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc47215\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc47220\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwc47228'},
    '149849': {   'pluginName': 'Cisco Telepresence CE Software Unauthorized Token Generation '
                                '(cisco-sa-tp-uathracc-jWNESUfM)',
                  'cve': 'CVE-2020-26068',
                  'description': 'طبق نسخه خودگزارش\u200cشده، نرم\u200cافزار Cisco TelePresence CE تحت تأثیر '
                                 'آسیب\u200cپذیری است. یک آسیب\u200cپذیری در سرویس xAPI از نرم\u200cافزار Cisco '
                                 'Telepresence CE و Cisco RoomOS می\u200cتواند به یک مهاجم راه دور احراز هویت\u200cشده '
                                 'اجازه دهد توکن دسترسی را برای دستگاه تحت تأثیر تولید کند. این آسیب\u200cپذیری به '
                                 'دلیل مجوز دسترسی ناکافی است. یک مهاجم می\u200cتواند با استفاده از سرویس xAPI برای '
                                 'تولید یک توکن خاص از این آسیب\u200cپذیری بهره\u200cبرداری کند. بهره\u200cبرداری موفق '
                                 'می\u200cتواند به مهاجم اجازه دهد از توکن تولیدشده برای فعال کردن ویژگی\u200cهای '
                                 'آزمایشی روی دستگاه که نباید برای کاربران در دسترس باشد، استفاده کند. برای اطلاعات '
                                 'بیشتر، شناسه\u200cهای باگ سیسکو و مشاوره امنیتی سیسکو را ببینید.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCvu31646 ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?a5ffd57b\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvu31646'},
    '137856': {   'pluginName': 'Cisco TelePresence Collaboration Endpoint and RoomOS Software Command Injection '
                                'Vulnerability (cisco-sa-tp-cmd-inj-7ZpWhvZb)',
                  'cve': 'CVE-2020-3336',
                  'description': 'طبق نسخه خودگزارش\u200cشده، نرم\u200cافزار Cisco TelePresence CE تحت تأثیر '
                                 'آسیب\u200cپذیری است. برای اطلاعات بیشتر، شناسه\u200cهای باگ سیسکو و مشاوره امنیتی '
                                 'سیسکو را ببینید.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCvt94558 ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?c846154b\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvt94558'},
    '153944': {   'pluginName': 'Cisco TelePresence Collaboration Endpoint DoS (cisco-sa-tpce-rmos-mem-dos-rck56tT)',
                  'cve': 'CVE-2021-34758',
                  'description': 'طبق نسخه خودگزارش\u200cشده، Cisco TelePresence Collaboration Endpoint تحت تأثیر '
                                 'آسیب\u200cپذیری انکار سرویس (DoS) در مدیریت حافظه است. این امکان را به یک مهاجم محلی '
                                 'احراز هویت\u200cشده می\u200cدهد تا یک بخش حافظه مشترک را خراب کند و باعث شرایط انکار '
                                 'سرویس شود. این آسیب\u200cپذیری به دلیل کنترل\u200cهای دسترسی ناکافی به یک منبع حافظه '
                                 'مشترک است. یک مهاجم می\u200cتواند با خراب کردن یک بخش حافظه مشترک روی دستگاه تحت '
                                 'تأثیر از این آسیب\u200cپذیری بهره\u200cبرداری کند. بهره\u200cبرداری موفق '
                                 'می\u200cتواند به مهاجم اجازه دهد دستگاه را مجبور به بارگذاری مجدد کند. دستگاه پس از '
                                 'راه\u200cاندازی مجدد از خرابی بهبود می\u200cیابد. توجه داشته باشید که Nessus این '
                                 'مشکل را تست نکرده و تنها به شماره نسخه خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCvy60378 ارتقا دهید.',
                  'severity': '1',
                  'see_also': 'http://www.nessus.org/u?0c77f501\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvy60378'},
    '87673': {   'pluginName': 'VMware ESX / ESXi Multiple DoS (VMSA-2014-0001)',
                 'cve': 'CVE-2014-1207, CVE-2014-1208',
                 'description': 'هاست راه دور VMware ESX / ESXi تحت تأثیر چندین آسیب\u200cپذیری انکار سرویس است: یک '
                                'آسیب\u200cپذیری انکار سرویس به دلیل نقص ارجاع اشاره\u200cگر NULL هنگام مدیریت ترافیک '
                                'Network File Copy (NFC) وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با '
                                'رهگیری و تغییر ترافیک بین هاست ESX / ESXi و کلاینت از این بهره\u200cبرداری کند '
                                '(CVE-2014-1207). یک نقص به دلیل مدیریت نادرست پورت\u200cهای نامعتبر وجود دارد. یک '
                                'مهاجم بدون احراز هویت در شبکه مجاور می\u200cتواند از این برای ایجاد خرابی در پردازش '
                                'VMX استفاده کند و منجر به انکار سرویس جزئی شود (CVE-2014-1208).',
                 'solution': 'وصله مناسب را طبق مشاوره فروشنده\u200cای که به نسخه\u200cهای ESX 4.0 / 4.1 و ESXi 4.0 / '
                             '4.1 / 5.0 / 5.1 مربوط است، اعمال کنید.',
                 'severity': '2',
                 'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0001\n'
                             'http://lists.vmware.com/pipermail/lists/2014/000231.html'},
    '87674': {   'pluginName': 'VMware ESX / ESXi Multiple Vulnerabilities (VMSA-2014-0002)',
                 'cve': 'CVE-2013-4332, CVE-2013-5211',
                 'description': 'هاست راه دور VMware ESX / ESXi تحت تأثیر چند آسیب\u200cپذیری است: شرایط سرریز عدد '
                                'صحیح چندگانه در بسته glibc در فایل malloc/malloc.c وجود دارد. یک مهاجم راه دور بدون '
                                'احراز هویت می\u200cتواند با انتقال مقادیر بزرگ به توابع pvalloc()، valloc()، '
                                'posix_memalign()، memalign()، یا aligned_alloc()، از این\u200cها برای خرابی حافظه '
                                'پشته استفاده کند و باعث انکار سرویس شود (CVE-2013-4332). یک آسیب\u200cپذیری انکار '
                                'سرویس توزیع\u200cشده (DDoS) در دیمون NTP به دلیل مدیریت ناکافی دستور «monlist» وجود '
                                'دارد. یک مهاجم راه دور می\u200cتواند با استفاده از یک درخواست دستکاری\u200cشده به یک '
                                'سرور NTP تحت تأثیر، پاسخ تقویت\u200cشده\u200cای را به هدف موردنظر حمله DDoS ایجاد کند '
                                '(CVE-2013-5211).',
                 'solution': 'وصله مناسب را طبق مشاوره فروشنده\u200cای که به نسخه\u200cهای ESX 4.0 / 4.1 و ESXi 4.0 / '
                             '4.1 / 5.0 / 5.1 / 5.5 مربوط است، اعمال کنید.',
                 'severity': '2',
                 'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0002\n'
                             'http://lists.vmware.com/pipermail/lists/2014/000281.html'},
    '87679': {   'pluginName': 'VMware ESXi Multiple DoS (VMSA-2014-0008)',
                 'cve': 'CVE-2013-0242, CVE-2013-1914',
                 'description': 'هاست ESXi راه دور تحت تأثیر چند آسیب\u200cپذیری انکار سرویس در کتابخانه glibc است: یک '
                                'شرایط سرریز بافر در تابع extend_buffers() در فایل posix/regexec.c به دلیل عدم '
                                'اعتبارسنجی مناسب ورودی کاربر هنگام مدیریت کاراکترهای چند\u200cبیتی در یک عبارت منظم '
                                'وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با استفاده از یک عبارت منظم '
                                'دستکاری\u200cشده، حافظه را خراب کند و باعث انکار سرویس شود (CVE-2013-0242). یک شرایط '
                                'سرریز بافر مبتنی بر پشته در تابع getaddrinfo() در فایل posix/getaddrinfo.c به دلیل '
                                'عدم اعتبارسنجی مناسب ورودی کاربر هنگام مدیریت نتایج تبدیل دامنه وجود دارد. یک مهاجم '
                                'راه دور بدون احراز هویت می\u200cتواند با استفاده از یک نام هاست یا آدرس IP '
                                'دستکاری\u200cشده که تعداد زیادی نتایج تبدیل دامنه را فعال می\u200cکند، باعث انکار '
                                'سرویس شود (CVE-2013-1914).',
                 'solution': 'وصله مناسب را طبق مشاوره پیشنهادی که به نسخه\u200cهای ESXi 5.0 / 5.1 / 5.5 مربوط است، '
                             'اعمال کنید.',
                 'severity': '2',
                 'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0008\n'
                             'http://lists.vmware.com/pipermail/lists/2014/000282.html'},
    '87677': {   'pluginName': 'VMware ESXi Tools Guest OS Privilege Escalation (VMSA-2014-0005)',
                 'cve': 'CVE-2014-3793',
                 'description': 'هاست VMware ESXi راه دور تحت تأثیر یک آسیب\u200cپذیری ارتقا امتیاز است که به دلیل نقص '
                                'ارجاع اشاره\u200cگر NULL در VMware Tools در حال اجرا روی ویندوز 8.1 است. یک مهاجم در '
                                'شبکه مجاور می\u200cتواند از این مشکل برای کسب امتیازات ارتقا یافته در سیستم\u200cعامل '
                                'مهمان یا ایجاد خرابی در سیستم\u200cعامل مهمان بهره\u200cبرداری کند.',
                 'solution': 'وصله مناسب را طبق مشاوره پیشنهادی که به نسخه\u200cهای ESXi 5.0 / 5.5 / 5.1 مربوط است، '
                             'اعمال کنید.',
                 'severity': '2',
                 'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0005\n'
                             'http://lists.vmware.com/pipermail/lists/2014/000247.html'},
    '87678': {   'pluginName': 'VMware ESXi Multiple OpenSSL Vulnerabilities (VMSA-2014-0006)',
                 'cve': 'CVE-2010-5298, CVE-2014-0198, CVE-2014-0224, CVE-2014-3470',
                 'description': 'هاست VMware ESXi را دور تحت تأثیر چند آسیب\u200cپذیری در کتابخانه شخص ثالث OpenSSL '
                                'است: یک خطای استفاده پس از آزاد در تابع ssl3_read_bytes() در فایل ssl/s3_pkt.c وجود '
                                'دارد که هنگام انجام خواندن دوم توسط چندین thread وقتی SSL_MODE_RELEASE_BUFFERS فعال '
                                'است، رخ می\u200cدهد. یک مهاجم مردمی-میانی می\u200cتواند از این برای ارجاع به حافظه '
                                'آزاد شده و تزریق داده\u200cهای دلخواه به جریان SSL بهره\u200cبرداری کند '
                                '(CVE-2010-5298). یک نقص ارجاع اشاره\u200cگر NULL در تابع do_ssl3_write() در فایل '
                                'ssl/s3_pkt.c به دلیل عدم مدیریت صحیح اشاره\u200cگر بافر در برخی فراخوانی\u200cهای '
                                'بازگشتی وقتی SSL_MODE_RELEASE_BUFFERS فعال است، وجود دارد. یک مهاجم راه دور '
                                'می\u200cتواند با ایجاد شرایط هشدار، باعث انکار سرویس شود (CVE-2014-0198). یک نقص به '
                                'دلیل عدم محدودیت مناسب در پردازش پیام\u200cهای ChangeCipherSpec وجود دارد. یک مهاجم '
                                'مردمی-میانی می\u200cتواند از طریق یک دست\u200cدهی TLS دستکاری\u200cشده، استفاده از '
                                'کلید اصلی با طول صفر را در ارتباطات OpenSSL-to-OpenSSL اجبار کند و منجر به ربودن جلسه '
                                'و افشای اطلاعات حساس شود (CVE-2014-0224). یک نقص ارجاع اشاره\u200cگر NULL در تابع '
                                'ssl3_send_client_key_exchange() در فایل s3_clnt.c هنگام استفاده از مجموعه رمزنگاری '
                                'ECDH ناشناس، به یک مهاجم راه دور اجازه می\u200cدهد باعث انکار سرویس شود '
                                '(CVE-2014-3470).',
                 'solution': 'وصله مناسب را طبق مشاوره پیشنهادی که به نسخه\u200cهای ESXi 5.0 / 5.1 / 5.5 مربوط است، '
                             'اعمال کنید.',
                 'severity': '2',
                 'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0006\n'
                             'http://lists.vmware.com/pipermail/lists/2014/000276.html'},
    '87681': {   'pluginName': 'VMware ESXi Multiple Vulnerabilities (VMSA-2014-0012)',
                 'cve': 'CVE-2013-1752, CVE-2013-2877, CVE-2013-4238, CVE-2014-0015, CVE-2014-0138, CVE-2014-0191',
                 'description': 'هاست VMware ESXi راه دور تحت تأثیر چند آسیب\u200cپذیری است: چند آسیب\u200cپذیری انکار '
                                'سرویس در تابع _read_status() پایتون در کتابخانه httplib و تابع readline() در '
                                'کتابخانه\u200cهای smtplib، ftplib، nntplib، imaplib و poplib وجود دارد. یک مهاجم راه '
                                'دور می\u200cتواند از این آسیب\u200cپذیری\u200cها برای خرابی ماژول بهره\u200cبرداری '
                                'کند (CVE-2013-1752). یک خطای خواندن خارج از محدوده در فایل parser.c در کتابخانه '
                                'libxml2 به دلیل عدم بررسی صحیح حالت XML_PARSER_EOF وجود دارد. یک مهاجم راه دور بدون '
                                'احراز هویت می\u200cتواند از طریق یک سند دستکاری\u200cشده که به\u200cطور ناگهانی پایان '
                                'می\u200cیابد، باعث انکار سرویس شود (CVE-2013-2877). یک آسیب\u200cپذیری جاسازی در '
                                'ماژول SSL پایتون در تابع ssl.match_hostname() به دلیل مدیریت ناکافی کاراکتر NULL '
                                "('0') در نام دامنه در فیلد Subject Alternative Name یک گواهی X.509 وجود دارد. یک "
                                'مهاجم مردمی-میانی می\u200cتواند از طریق یک گواهی دستکاری\u200cشده صادر شده توسط یک '
                                'مرجع معتبر، سرورهای SSL دلخواه را جاسازی کند (CVE-2013-4238). cURL و libcurl تحت '
                                'تأثیر نقص مرتبط با استفاده مجدد از اتصالات NTLM هنگامی که بیش از یک روش احراز هویت '
                                'فعال است، قرار دارند. یک مهاجم راه دور بدون احراز هویت می\u200cتواند از طریق یک '
                                'درخواست دستکاری\u200cشده، اتصال برقرار کند و هویت کاربران دیگر را جعل کند '
                                '(CVE-2014-0015). پیکربندی پیش\u200cفرض در cURL و libcurl اتصالات SCP، SFTP، POP3، '
                                'POP3S، IMAP، IMAPS، SMTP، SMTPS، LDAP و LDAPS را بازاستفاده می\u200cکند. یک مهاجم راه '
                                'دور می\u200cتواند از طریق یک درخواست دستکاری\u200cشده، اتصال برقرار کند و هویت '
                                'کاربران دیگر را جعل کند (CVE-2014-0138). یک نقص در تابع xmlParserHandlePEReference() '
                                'در فایل parser.c در libxml2 به دلیل بارگذاری موجودیت\u200cهای خارجی صرف\u200cنظر از '
                                'فعال بودن جایگزینی یا اعتبارسنجی موجودیت، منجر به مصرف منابع و انکار سرویس '
                                'می\u200cشود (CVE-2014-0191).',
                 'solution': 'وصله مناسب را طبق مشاوره پیشنهادی که به نسخه\u200cهای ESXi 5.0 / 5.۱ / 5.۵ مربوط است، '
                             'اعمال کنید.',
                 'severity': '2',
                 'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0012\n'
                             'http://lists.vmware.com/pipermail/lists/2014/000287.html'},
    '92949': {   'pluginName': 'ESXi 5.0 / 5.1 / 5.0 / 6.0 Multiple Vulnerabilities (VMSA-2016-0010) (remote check)',
                 'cve': 'CVE-2016-5330, CVE-2016-5331',
                 'description': 'هاست VMware ESXi نسخه 5.0، 5.۱، 5.۵ یا 6.0 است و فاقد وصله امنیتی است. بنابراین، تحت '
                                'تأثیر چند آسیب\u200cپذیری است: یک آسیب\u200cپذیری اجرای کد دلخواه در ویژگی '
                                'اشتراک\u200cهای مشترک (HGFS) به دلیل بارگذاری نادرست فایل\u200cهای کتابخانه دینامیک '
                                '(DLL) از مسیرهای ناامن، از جمله دایرکتوری کاری فعلی که ممکن است تحت کنترل کاربر '
                                'نباشد، وجود دارد. یک مهاجم می\u200cتواند با قرار دادن یک DLL مخرب در مسیر یا باقانع '
                                'کردن کاربر به باز کردن فایل روی اشتراک شبکه، کد دلخواه را در زمینه کاربر فعلی تزریق و '
                                'اجرا کند (CVE-2016-5330). یک آسیب\u200cپذیری تزریق هدر HTTP به دلیل تطهیر نامناسب '
                                'ورودی ارائه\u200cشده توسط کاربر وجود دارد. یک مهاجم می\u200cتواند از این برای تزریق '
                                'هدرهای HTTP دلخواه و انجام حملات تقسیم پاسخ HTTP بهره\u200cبرداری کند '
                                '(CVE-2016-5331).',
                 'solution': 'وصله مناسب را طبق مشاوره ذکر شده اعمال کنید. توجه داشته باشید که VMware Tools روی '
                             'مهمان\u200cهای مبتنی بر ویندوز که از ویژگی اشتراک\u200cهای مشترک (HGFS) استفاده '
                             'می\u200cکنند، نیز باید به\u200cروزرسانی شود تا CVE-2016-5330 را به\u200cطور کامل برطرف '
                             'کند.',
                 'severity': '3',
                 'see_also': 'http://www.vmware.com/security/advisories/VMSA-2016-0010.html\n'
                             'http://kb.vmware.com/kb/2142193\n'
                             'http://kb.vmware.com/kb/2143976\n'
                             'http://kb.vmware.com/kb/2141429\n'
                             'http://kb.vmware.com/kb/2144359'},
    '70886': {   'pluginName': 'ESXi 5.1 < Build 1063671 آسیب\u200cپذیری\u200cهای متعدد (بررسی از راه دور)',
                 'cve': 'CVE-2009-5029, CVE-2009-5064, CVE-2010-0830, CVE-2011-1089, CVE-2011-1202, CVE-2011-3102, '
                        'CVE-2011-3970, CVE-2011-4609, CVE-2012-0864, CVE-2012-2807, CVE-2012-2825, CVE-2012-2870, '
                        'CVE-2012-2871, CVE-2012-3404, CVE-2012-3405, CVE-2012-3406, CVE-2012-3480, CVE-2012-5134, '
                        'CVE-2013-5973',
                 'description': 'هاست VMware ESXi 5.1 راه دور تحت تأثیر آسیب\u200cپذیری\u200cهای امنیتی زیر است:\n'
                                '\n'
                                '- یک شرایط سرریز عدد صحیح در کتابخانه glibc در تابع __tzfile_read() وجود دارد که '
                                'امکان انکار سرویس یا اجرای کد دلخواه را فراهم می\u200cکند (CVE-2009-5029).\n'
                                '\n'
                                '- خطایی در کتابخانه glibc مرتبط با لودرهای تغییر یافته و بررسی\u200cهای '
                                "'LD_TRACE_LOADED_OBJECTS' وجود دارد که امکان اجرای کد دلخواه را فراهم می\u200cکند. "
                                'این موضوع توسط خالقان glibc مورد مناقشه است (CVE-2009-5064).\n'
                                '\n'
                                '- خطای نشانه\u200cگذاری عدد صحیح در تابع elf_get_dynamic_info() در فایل '
                                'elf/dynamic-link.h وجود دارد که امکان اجرای کد دلخواه را فراهم می\u200cکند '
                                '(CVE-2010-0830).\n'
                                '\n'
                                '- خطایی در کتابخانه glibc در تابع addmntent() وجود دارد که امکان خرابی فایل '
                                "'/etc/mtab' را فراهم می\u200cکند (CVE-2011-1089).\n"
                                '\n'
                                '- خطایی در کتابخانه libxslt در تابع xsltGenerateIdFunction() وجود دارد که امکان افشای '
                                'اطلاعات حساس را فراهم می\u200cکند (CVE-2011-1202).\n'
                                '\n'
                                '- یک شرایط سرریز یک\u200cبایتی در تابع xmlXPtrEvalXPtrPart() به دلیل اعتبارسنجی '
                                'نادرست ورودی ارائه\u200cشده توسط کاربر وجود دارد. یک مهاجم راه دور بدون احراز هویت '
                                'می\u200cتواند از این طریق، با استفاده از یک فایل XML دستکاری\u200cشده، باعث شرایط '
                                'انکار سرویس یا اجرای کد دلخواه شود (CVE-2011-3102).\n'
                                '\n'
                                '- خطای خواندن خارج از محدوده در کتابخانه libxslt در تابع xsltCompilePatternInternal() '
                                'وجود دارد که امکان انکار سرویس را فراهم می\u200cکند (CVE-2011-3970).\n'
                                '\n'
                                '- خطایی در کتابخانه glibc در تابع svc_run() وجود دارد که امکان انکار سرویس را فراهم '
                                'می\u200cکند (CVE-2011-4609).\n'
                                '\n'
                                "- خطای سرریز در کتابخانه glibc در تابع printf() مرتبط با تجزیه 'nargs' وجود دارد که "
                                'امکان اجرای کد دلخواه را فراهم می\u200cکند (CVE-2012-0864).\n'
                                '\n'
                                '- شرایط سرریز عدد صحیح متعدد به دلیل اعتبارسنجی نادرست ورودی ارائه\u200cشده توسط '
                                'کاربر هنگام مدیریت رشته\u200cهای بیش از حد طولانی وجود دارد. یک مهاجم راه دور بدون '
                                'احراز هویت می\u200cتواند از این طریق، با استفاده از یک فایل XML دستکاری\u200cشده، '
                                'باعث شرایط انکار سرویس یا اجرای کد دلخواه شود (CVE-2012-2807).\n'
                                '\n'
                                "- خطاهای سردرگمی نوع متعدد در ماکرو 'IS_XSLT_ELEM' و تابع xsltApplyTemplates() وجود "
                                'دارد که امکان انکار سرویس یا افشای اطلاعات حساس را فراهم می\u200cکند (CVE-2012-2825, '
                                'CVE-2012-2871).\n'
                                '\n'
                                '- خطای استفاده پس از آزاد در کتابخانه libxslt در تابع xsltGenerateIdFunction() وجود '
                                'دارد که امکان انکار سرویس یا اجرای کد دلخواه را فراهم می\u200cکند (CVE-2012-2870).\n'
                                '\n'
                                '- خطاهای قالب رشته\u200cای متعدد در glibc وجود دارد که امکان اجرای کد دلخواه را فراهم '
                                'می\u200cکند (CVE-2012-3404, CVE-2012-3405, CVE-2012-3406).\n'
                                '\n'
                                '- خطاهای سرریز متعدد در توابع glibc شامل strtod()، strtof()، strtold() و strtod_l() '
                                'وجود دارد که امکان اجرای کد دلخواه را فراهم می\u200cکند (CVE-2012-3480).\n'
                                '\n'
                                '- یک شرایط زیرجریان مبتنی بر پشته در کتابخانه libxml2 به دلیل تجزیه نادرست '
                                'رشته\u200cهایی که حاوی فضای مورد انتظار نیستند، وجود دارد. یک مهاجم راه دور '
                                'می\u200cتواند از این طریق، با استفاده از یک سند XML دستکاری\u200cشده، باعث شرایط '
                                'انکار سرویس یا اجرای کد دلخواه شود (CVE-2012-5134).\n'
                                '\n'
                                '- آسیب\u200cپذیری تغییر فایل دلخواه به دلیل مدیریت نادرست برخی توصیف\u200cگرهای فایل '
                                'ماشین مجازی. یک مهاجم محلی می\u200cتواند از این برای خواندن یا تغییر فایل\u200cهای '
                                'دلخواه بهره\u200cبرداری کند (CVE-2013-5973).',
                 'solution': 'وصله ESXi510-201304101-SG را اعمال کنید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?cdcb8713\n'
                             'https://www.vmware.com/security/advisories/VMSA-2012-0018.html\n'
                             'https://www.vmware.com/security/advisories/VMSA-2013-0014.html\n'
                             'https://www.vmware.com/security/advisories/VMSA-2013-0004.html\n'
                             'https://www.vmware.com/security/advisories/VMSA-2013-0001.html'},
    '71773': {   'pluginName': 'ESXi 5.1 < Build 1312873 ارتقا امتیاز توصیف\u200cگرهای فایل (بررسی از راه دور)',
                 'cve': 'CVE-2013-5973',
                 'description': 'هاست VMware ESXi 5.1 راه دور تحت تأثیر خطایی در مدیریت برخی توصیف\u200cگرهای فایل '
                                "ماشین مجازی است. این می\u200cتواند به یک کاربر بدون امتیاز با دسترسی 'Add Existing "
                                "Disk' اجازه دهد دسترسی خواندن و نوشتن به فایل\u200cهای دلخواه را به دست آورد، که ممکن "
                                'است پس از راه\u200cاندازی مجدد هاست منجر به اجرای کد دلخواه شود.',
                 'solution': 'وصله ESXi510-201310101-SG را اعمال کنید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?a0c81b42'},
    '72037': {   'pluginName': 'ESXi 5.1 < Build 1483097 آسیب\u200cپذیری\u200cهای متعدد (بررسی از راه دور)',
                 'cve': 'CVE-2013-0166, CVE-2013-0169, CVE-2013-0338, CVE-2014-1207, CVE-2014-1208',
                 'description': 'هاست VMware ESXi 5.1 راه دور تحت تأثیر آسیب\u200cپذیری\u200cهای زیر است:\n'
                                '\n'
                                '- آسیب\u200cپذیری انکار سرویس در کتابخانه OpenSSL همراه هنگام مدیریت تأیید پاسخ OCSP '
                                'وجود دارد. یک مهاجم راه دور می\u200cتواند از این برای خرابی برنامه بهره\u200cبرداری '
                                'کند (CVE-2013-0166).\n'
                                '\n'
                                '- خطایی مرتبط با پروتکل\u200cهای SSL/TLS/DTLS، رمزنگاری حالت CBC و زمان پاسخ وجود '
                                'دارد. یک مهاجم می\u200cتواند از طریق حملات زمانی محتوای متن ساده ترافیک '
                                'رمزنگاری\u200cشده را به دست آورد (CVE-2013-0169).\n'
                                '\n'
                                '- خطایی در کتابخانه libxml2 مرتبط با گسترش موجودیت\u200cهای داخلی XML وجود دارد که '
                                'می\u200cتواند حملات انکار سرویس را امکان\u200cپذیر کند (CVE-2013-0338).\n'
                                '\n'
                                '- نقص ارجاع اشاره\u200cگر NULL در مدیریت ترافیک Network File Copy (NFC) وجود دارد. یک '
                                'مهاجم می\u200cتواند با رهگیری و تغییر ترافیک NFC، باعث شرایط انکار سرویس شود '
                                '(CVE-2014-1207).\n'
                                '\n'
                                '- آسیب\u200cپذیری انکار سرویس در مدیریت پورت\u200cهای نامعتبر وجود دارد که '
                                'می\u200cتواند به یک کاربر مهمان اجازه دهد فرآیند VMX را خراب کند (CVE-2014-1208).',
                 'solution': 'وصله ESXi510-201401101-SG را اعمال کنید.',
                 'severity': '1',
                 'see_also': 'http://www.nessus.org/u?a47445a3\n'
                             'https://www.vmware.com/security/advisories/VMSA-2013-0009.html\n'
                             'https://www.vmware.com/security/advisories/VMSA-2014-0001.html'},
    '81084': {   'pluginName': 'ESXi 5.1 < Build 1743201 آسیب\u200cپذیری\u200cهای متعدد (بررسی از راه دور)',
                 'cve': 'CVE-2013-5211, CVE-2014-8370, CVE-2015-1044',
                 'description': 'هاست VMware ESXi راه دور نسخه 5.1 قبل از بیلد 1743201 است. بنابراین، تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای متعدد است:\n'
                                '\n'
                                '- نقصی در ویژگی monlist در NTP وجود دارد. یک مهاجم راه دور می\u200cتواند با استفاده '
                                'از یک بسته دستکاری\u200cشده برای بارگذاری تابع پرس\u200cوجو در monlist، حمله انکار '
                                'سرویس توزیع\u200cشده را انجام دهد (CVE-2013-5211).\n'
                                '\n'
                                '- آسیب\u200cپذیری ارتقا امتیاز نامشخص وجود دارد که به مهاجم اجازه می\u200cدهد '
                                'امتیازات سیستم\u200cعامل هاست را به دست آورد یا با تغییر یک فایل پیکربندی، باعث شرایط '
                                'انکار سرویس شود (CVE-2014-8370).\n'
                                '\n'
                                '- نقصی در فرآیند احراز هویت VMware (vmware-authd) به دلیل اعتبارسنجی نادرست ورودی '
                                'ارائه\u200cشده توسط کاربر وجود دارد. یک مهاجم راه دور می\u200cتواند از این برای ایجاد '
                                'شرایط انکار سرویس بهره\u200cبرداری کند (CVE-2015-1044).',
                 'solution': 'وصله ESXi510-201404001 را برای ESXi 5.1 اعمال کنید.',
                 'severity': '2',
                 'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0002.html\n'
                             'https://www.vmware.com/security/advisories/VMSA-2015-0001.html\n'
                             'http://www.nessus.org/u?857fe9d2'},
    '76203': {   'pluginName': 'ESXi 5.1 < Build 1900470 آسیب\u200cپذیری\u200cهای متعدد کتابخانه OpenSSL (بررسی از راه '
                               'دور)',
                 'cve': 'CVE-2010-5298, CVE-2014-0198, CVE-2014-0224, CVE-2014-3470',
                 'description': 'هاست VMware ESXi راه دور نسخه 5.1 قبل از بیلد 1900470 است. بنابراین، تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای زیر در کتابخانه OpenSSL است:\n'
                                '\n'
                                "- خطایی در تابع 'ssl3_read_bytes' وجود دارد که می\u200cتواند امکان تزریق داده به "
                                'جلسات دیگر یا حملات انکار سرویس را فراهم کند. این مشکل تنها در صورتی قابل '
                                "بهره\u200cبرداری است که 'SSL_MODE_RELEASE_BUFFERS' فعال باشد (CVE-2010-5298).\n"
                                '\n'
                                "- خطایی در تابع 'do_ssl3_write' وجود دارد که می\u200cتواند منجر به ارجاع "
                                'اشاره\u200cگر NULL و حملات انکار سرویس شود. این مشکل تنها در صورتی قابل '
                                "بهره\u200cبرداری است که 'SSL_MODE_RELEASE_BUFFERS' فعال باشد (CVE-2014-0198).\n"
                                '\n'
                                '- خطای نامشخصی وجود دارد که می\u200cتواند به مهاجم اجازه دهد استفاده از مواد کلیدی '
                                'ضعیف را ایجاد کند و منجر به حملات مردمی-میانی ساده\u200cتر شود (CVE-2014-0224).\n'
                                '\n'
                                '- خطای نامشخصی مرتبط با مجموعه\u200cهای رمزنگاری ECDH ناشناس وجود دارد که '
                                'می\u200cتواند حملات انکار سرویس را امکان\u200cپذیر کند. این مشکل تنها کلاینت\u200cهای '
                                'TLS OpenSSL را تحت تأثیر قرار می\u200cدهد (CVE-2014-3470).',
                 'solution': 'وصله ESXi510-201406401-SG را برای ESXi 5.1 اعمال کنید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?c3440b63\nhttps://www.openssl.org/news/secadv/20140605.txt'},
    '80037': {   'pluginName': 'ESXi 5.1 < Build 2323231 آسیب\u200cپذیری\u200cهای متعدد کتابخانه glibc (بررسی از راه '
                               'دور)',
                 'cve': 'CVE-2013-0242, CVE-2013-1914',
                 'description': 'هاست VMware ESXi راه دور نسخه 5.1 قبل از بیلد 2323231 است. بنابراین، تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای زیر در کتابخانه glibc است:\n'
                                '\n'
                                "- نقص سرریز بافر در تابع 'extend_buffers' در فایل 'posix/regexec.c' به دلیل "
                                'اعتبارسنجی نادرست ورودی کاربر وجود دارد. یک مهاجم راه دور با استفاده از یک عبارت '
                                'دستکاری\u200cشده می\u200cتواند باعث انکار سرویس شود (CVE-2013-0242).\n'
                                '\n'
                                "- نقص سرریز بافر در تابع 'getaddrinfo' در فایل '/sysdeps/posix/getaddrinfo.c' به دلیل "
                                'اعتبارسنجی نادرست ورودی کاربر وجود دارد. یک مهاجم راه دور می\u200cتواند با ایجاد '
                                'تعداد زیادی تبدیل دامنه، باعث انکار سرویس شود (CVE-2013-1914).',
                 'solution': 'وصله ESXi510-201412101-SG را برای ESXi 5.1 اعمال کنید.',
                 'severity': '2',
                 'see_also': 'https://www.vmware.com/security/advisories/VMSA-2014-0008.html'},
    '79862': {   'pluginName': 'ESXi 5.1 < Build 2323236 آسیب\u200cپذیری\u200cهای متعدد کتابخانه\u200cهای شخص ثالث '
                               '(بررسی از راه دور) (BEAST)',
                 'cve': 'CVE-2011-3389, CVE-2012-0845, CVE-2012-0876, CVE-2012-1150, CVE-2013-0242, CVE-2013-1752, '
                        'CVE-2013-1914, CVE-2013-2877, CVE-2013-4238, CVE-2013-4332, CVE-2014-0015, CVE-2014-0138, '
                        'CVE-2014-0191',
                 'description': 'هاست VMware ESXi راه دور نسخه 5.1 قبل از بیلد 2323236 است. بنابراین، تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای زیر در کتابخانه\u200cهای شخص ثالث همراه است:\n'
                                '\n'
                                '- آسیب\u200cپذیری\u200cهای متعدد در کتابخانه پایتون همراه (CVE-2011-3389, '
                                'CVE-2012-0845, CVE-2012-0876, CVE-2012-1150, CVE-2013-1752, CVE-2013-4238).\n'
                                '\n'
                                '- آسیب\u200cپذیری\u200cهای متعدد در کتابخانه GNU C (glibc) همراه (CVE-2013-0242, '
                                'CVE-2013-1914, CVE-2013-4332).\n'
                                '\n'
                                '- آسیب\u200cپذیری\u200cهای متعدد در کتابخانه تجزیه XML (libxml2) همراه '
                                '(CVE-2013-2877, CVE-2014-0191).\n'
                                '\n'
                                '- آسیب\u200cپذیری\u200cهای متعدد در کتابخانه cURL (libcurl) همراه (CVE-2014-0015, '
                                'CVE-2014-0138).',
                 'solution': 'وصله ESXi510-201412101-SG را برای ESXi 5.1 اعمال کنید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?5994bfcf\n'
                             'https://www.vmware.com/security/advisories/VMSA-2014-0008.html\n'
                             'https://www.vmware.com/security/advisories/VMSA-2014-0012.html'},
    '86946': {   'pluginName': 'VMware ESXi 5.1 < Build 3021178 اجرای کد از راه دور OpenSLP (VMSA-2015-0007)',
                 'cve': 'CVE-2015-1047, CVE-2015-2342, CVE-2015-5177',
                 'description': 'هاست VMware ESXi راه دور نسخه 5.1 قبل از بیلد 3021178 است. بنابراین، تحت تأثیر '
                                'آسیب\u200cپذیری اجرای کد از راه دور به دلیل خطای آزاد-دوبله در تابع '
                                'SLPDProcessMessage() در OpenSLP است. یک مهاجم راه دور بدون احراز هویت می\u200cتواند '
                                'از این طریق، با یک بسته دستکاری\u200cشده، کد دلخواه را اجرا کند یا باعث شرایط انکار '
                                'سرویس شود.',
                 'solution': 'وصله ESXi510-201510101-SG را برای ESXi 5.1 اعمال کنید.',
                 'severity': '3',
                 'see_also': 'https://www.vmware.com/security/advisories/VMSA-2015-0007.html\n'
                             'https://www.zerodayinitiative.com/advisories/ZDI-15-455/'},
    '70887': {   'pluginName': 'ESXi 5.1 < Build 1142907 انکار سرویس ترافیک NFC (بررسی از راه دور)',
                 'cve': 'CVE-2013-1661',
                 'description': 'هاست VMware ESXi 5.1 راه دور تحت تأثیر خطای نامشخص مرتبط با مدیریت ترافیک Network '
                                'File Copy (NFC) است که می\u200cتواند حملات انکار سرویس را امکان\u200cپذیر کند.',
                 'solution': 'وصله ESXi510-201307101-SG را اعمال کنید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?ae86d75d\n'
                             'https://www.vmware.com/security/advisories/VMSA-2013-0011.html'},
    '87941': {   'pluginName': 'ESXi 5.1 < Build 3070626 ارتقا امتیاز عابر در اشتراک\u200cهای مشترک (HGFS) '
                               '(VMSA-2016-0001) (بررسی از راه دور)',
                 'cve': 'CVE-2015-6933',
                 'description': 'هاست VMware ESXi 5.1 راه دور قبل از بیلد 3070626 است. بنابراین، تحت تأثیر '
                                'آسیب\u200cپذیری ارتقا امتیاز عابر در ویژگی اشتراک\u200cهای مشترک (HGFS) به دلیل '
                                'اعتبارسنجی نادرست ورودی ارائه\u200cشده توسط کاربر است. یک مهاجم محلی می\u200cتواند از '
                                'این برای خرابی حافظه بهره\u200cبرداری کند و منجر به ارتقا امتیازات شود.',
                 'solution': 'وصله ESXi510-201510102-SG را طبق نظر فروشنده اعمال کنید.\n'
                             '\n'
                             'توجه داشته باشید که VMware Tools در هر گونه مهمان مبتنی بر ویندوز که از ویژگی '
                             'اشتراک\u200cهای مشترک (HGFS) استفاده می\u200cکنند، نیز باید به\u200cروزرسانی شود تا '
                             'آسیب\u200cپذیری را به\u200cطور کامل برطرف کند.',
                 'severity': '2',
                 'see_also': 'http://www.vmware.com/security/advisories/VMSA-2016-0001.html\n'
                             'http://www.nessus.org/u?c276b94f\n'
                             'http://www.nessus.org/u?4cf0502f'},
    '70888': {   'pluginName': 'ESXi 5.1 < Build 911593 آسیب\u200cپذیری\u200cهای متعدد (بررسی از راه دور)',
                 'cve': 'CVE-2011-3048, CVE-2013-1406, CVE-2013-1659',
                 'description': 'هاست VMware ESXi 5.1 راه دور تحت تأثیر آسیب\u200cپذیری\u200cهای امنیتی زیر است:\n'
                                '\n'
                                "- خطای اعتبارسنجی ورودی در تابع 'png_set_text_2' در کتابخانه libpng وجود دارد که "
                                'می\u200cتواند منجر به خرابی حافظه و اجرای کد دلخواه شود (CVE-2011-3048).\n'
                                '\n'
                                '- آسیب\u200cپذیری ارتقا امتیاز در رابط ارتباطی ماشین مجازی (VMCI) وجود دارد. یک مهاجم '
                                'محلی می\u200cتواند از این طریق، با استفاده از کد کنترل، حافظه تخصیص\u200cیافته را '
                                'تغییر دهد و منجر به ارتقا امتیازات شود (CVE-2013-1406).\n'
                                '\n'
                                '- خطایی مرتبط با مدیریت Network File Copy (NFC) وجود دارد که می\u200cتواند حملات '
                                'انکار سرویس یا اجرای کد دلخواه را امکان\u200cپذیر کند (CVE-2013-1659).',
                 'solution': 'وصله ESXi510-201212001-SG را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?7be12280\n'
                             'http://www.vmware.com/security/advisories/VMSA-2013-0002.html\n'
                             'https://www.vmware.com/security/advisories/VMSA-2013-0003.html'},
    '161363': {   'pluginName': 'نرم\u200cافزار Cisco IOS خدمات وب انکار سرویس (cisco-sa-http-dos-svOdkdBS)',
                  'cve': 'CVE-2022-20697',
                  'description': 'طبق نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری انکار سرویس به دلیل '
                                 'مدیریت نادرست منابع در کد سرور HTTP است. یک مهاجم راه دور احراز هویت\u200cشده '
                                 'می\u200cتواند با ارسال تعداد زیادی درخواست HTTP به دستگاه تحت تأثیر، باعث بارگذاری '
                                 'مجدد دستگاه و شرایط انکار سرویس شود.\n'
                                 '\n'
                                 'برای اطلاعات بیشتر، شناسه باگ سیسکو و مشاوره امنیتی سیسکو را ببینید.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCvx42406 ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?1a1d2a6d\n'
                              'https://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74561\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvx42406'},
    '155733': {   'pluginName': 'نرم\u200cافزار Cisco IOS ویژگی AutoReconnect IKEv2 انکار سرویس '
                                '(cisco-sa-ikev2-ebFrwMPr)',
                  'cve': 'CVE-2021-1620',
                  'description': 'طبق نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر آسیب\u200cپذیری انکار سرویس (DoS) در '
                                 'ویژگی AutoReconnect خود است. یک مهاجم راه دور احراز هویت\u200cشده می\u200cتواند با '
                                 'تخلیه آدرس\u200cهای IP آزاد از استخر محلی تخصیص\u200cیافته، باعث شرایط انکار سرویس '
                                 'شود.\n'
                                 '\n'
                                 'برای اطلاعات بیشتر، شناسه\u200cهای Cisco BID و مشاوره امنیتی سیسکو را ببینید.\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCvw25564 ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?0ab6fc3e\n'
                              'http://tools.cisco.com/security/center/viewErp.x?alertId=ERP-74581\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvw25564'},
    '207787': {   'pluginName': 'نرم\u200cافزار Cisco IOS رابط کاربری وب XSRF (cisco-sa-ios-webui-HfwnRgk)',
                  'cve': 'CVE-2024-20414',
                  'description': 'طبق نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر یک آسیب\u200cپذیری است.\n'
                                 '\n'
                                 '- آسیب\u200cپذیری در ویژگی رابط کاربری وب نرم\u200cافزار Cisco IOS و Cisco IOS XE '
                                 'می\u200cتواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد حمله جعل درخواست '
                                 'بین\u200cسایتی (CSRF) را از طریق رابط کاربری وب انجام دهد. این آسیب\u200cپذیری به '
                                 'دلیل پذیرش نادرست تغییرات پیکربندی از طریق روش HTTP GET است. یک مهاجم می\u200cتواند '
                                 'با فریب یک مدیر احراز هویت\u200cشده برای دنبال کردن یک لینک دستکاری\u200cشده، از این '
                                 'آسیب\u200cپذیری بهره\u200cبرداری کند. بهره\u200cبرداری موفق می\u200cتواند به مهاجم '
                                 'اجازه دهد پیکربندی دستگاه تحت تأثیر را تغییر دهد (CVE-2024-20414).\n'
                                 '\n'
                                 'برای اطلاعات بیشتر، شناسه\u200cهای Cisco BID و مشاوره امنیتی سیسکو را ببینید.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه\u200cهای باگ سیسکو CSCwi59624 و CSCwi59625 '
                              'ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?15ee0ec4\n'
                              'http://www.nessus.org/u?e0341eea\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwi59624\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwi59625'},
    '193269': {   'pluginName': 'نرم\u200cافزار Cisco IOS پروتکل جداسازی شناسه مکان انکار سرویس '
                                '(cisco-sa-lisp-3gYXs3qP)',
                  'cve': 'CVE-2024-20311',
                  'description': 'طبق نسخه خودگزارش\u200cشده، Cisco IOS تحت تأثیر یک آسیب\u200cپذیری است.\n'
                                 '\n'
                                 '- آسیب\u200cپذیری در ویژگی پروتکل جداسازی شناسه مکان (LISP) نرم\u200cافزار Cisco IOS '
                                 'و Cisco IOS XE می\u200cتواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد دستگاه '
                                 'تحت تأثیر را مجبور به بارگذاری مجدد کند. این آسیب\u200cپذیری به دلیل مدیریت نادرست '
                                 'بسته\u200cهای LISP است. یک مهاجم می\u200cتواند با ارسال یک بسته LISP '
                                 'دستکاری\u200cشده به دستگاه تحت تأثیر، از این آسیب\u200cپذیری بهره\u200cبرداری کند. '
                                 'بهره\u200cبرداری موفق می\u200cتواند به مهاجم اجازه دهد دستگاه را مجبور به بارگذاری '
                                 'مجدد کند و باعث شرایط انکار سرویس (DoS) شود. توجه: این آسیب\u200cپذیری می\u200cتواند '
                                 'از طریق انتقال IPv4 یا IPv6 بهره\u200cبرداری شود (CVE-2024-20311).\n'
                                 '\n'
                                 'برای اطلاعات بیشتر، شناسه\u200cهای Cisco BID و مشاوره امنیتی سیسکو را ببینید.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCwf36266 ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?a1b2c681\n'
                              'http://www.nessus.org/u?a1da659d\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCwf36266'},
    '49022': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری انکار سرویس زیرساخت انتقال MPLS - سیسکو',
                 'cve': 'CVE-2008-3804',
                 'description': 'نرم\u200cافزار Cisco IOS زیرساخت انتقال چندپروتکله\u200cای برچسب\u200cگذاری (MPLS) '
                                '(MFI) در برابر حمله انکار سرویس (DoS) از بسته\u200cهای دستکاری\u200cشده خاص '
                                'آسیب\u200cپذیر است. تنها MFI تحت تأثیر این آسیب\u200cپذیری قرار دارد. پیاده\u200cسازی '
                                'قدیمی پایگاه اطلاعات انتقال برچسب (LFIB)، که توسط MFI جایگزین شده، تحت تأثیر نیست.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20080924-mfi را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?d19523c4\nhttp://www.nessus.org/u?24c66685'},
    '49030': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری سوکت\u200cهای IP در چندین ویژگی',
                 'cve': 'CVE-2009-0630',
                 'description': 'آسیب\u200cپذیری در مدیریت سوکت\u200cهای IP می\u200cتواند دستگاه\u200cها را در برابر '
                                'حمله انکار سرویس آسیب\u200cپذیر کند، زمانی که هر یک از چندین ویژگی نرم\u200cافزار '
                                'Cisco IOS فعال باشد. دنباله\u200cای از بسته\u200cهای TCP/IP دستکاری\u200cشده خاص '
                                'می\u200cتواند نتایج مختلفی ایجاد کند.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند.\n'
                                '\n'
                                'چندین استراتژی کاهش تأثیر در بخش "راه\u200cحل\u200cهای موقت" این مشاوره ذکر شده است.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20090325-ip را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?e1948082\nhttp://www.nessus.org/u?feed421a'},
    '49034': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری دنباله TCP دستکاری\u200cشده در چندین ویژگی - '
                               'سیسکو',
                 'cve': 'CVE-2009-0629',
                 'description': 'نرم\u200cافزار Cisco IOS حاوی آسیب\u200cپذیری در چندین ویژگی است که می\u200cتواند به '
                                'مهاجم اجازه دهد شرایط انکار سرویس (DoS) را در دستگاه تحت تأثیر ایجاد کند. '
                                'دنباله\u200cای از بسته\u200cهای TCP دستکاری\u200cشده می\u200cتواند دستگاه '
                                'آسیب\u200cپذیر را مجبور به بارگذاری مجدد کند.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند.\n'
                                '\n'
                                'چندین استراتژی کاهش تأثیر در بخش راه\u200cحل\u200cهای موقت این مشاوره ذکر شده است.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20090325-tcp را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?eaad7e63\nhttp://www.nessus.org/u?b8d7201c'},
    '49038': {   'pluginName': 'آسیب\u200cپذیری\u200cهای انکار سرویس دستکاری حالت TCP در چندین محصول سیسکو - سیسکو',
                 'cve': 'CVE-2008-4609, CVE-2009-0627',
                 'description': 'چندین محصول سیسکو تحت تأثیر آسیب\u200cپذیری\u200cهای انکار سرویس (DoS) هستند که حالت '
                                'اتصالات پروتکل کنترل انتقال (TCP) را دستکاری می\u200cکنند. با دستکاری حالت یک اتصال '
                                'TCP، یک مهاجم می\u200cتواند اتصال TCP را مجبور به باقی ماندن در حالت طولانی\u200cمدت، '
                                'احتمالاً به\u200cصورت نامحدود کند. اگر تعداد کافی اتصالات TCP به حالت طولانی\u200cمدت '
                                'یا نامحدود مجبور شوند، منابع سیستم تحت حمله ممکن است مصرف شود و از پذیرش اتصالات TCP '
                                'جدید جلوگیری شود. در برخی موارد، راه\u200cاندازی مجدد سیستم ممکن است برای بازیابی '
                                'عملکرد عادی سیستم لازم باشد. برای بهره\u200cبرداری از این آسیب\u200cپذیری\u200cها، '
                                'مهاجم باید بتواند دست\u200cدهی سه\u200cگانه TCP را با یک سیستم آسیب\u200cپذیر کامل '
                                'کند.\n'
                                '\n'
                                'علاوه بر این آسیب\u200cپذیری\u200cها، دستگاه\u200cهای Cisco Nexus 5000 حاوی '
                                'آسیب\u200cپذیری انکار سرویس TCP هستند که ممکن است منجر به خرابی سیستم شود. این '
                                'آسیب\u200cپذیری اضافی در نتیجه آزمایش آسیب\u200cپذیری\u200cهای دستکاری حالت TCP کشف '
                                'شد.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان برای دانلود از وب\u200cسایت '
                                'سیسکو منتشر کرده که این آسیب\u200cپذیری\u200cها را برطرف می\u200cکند. '
                                'راه\u200cحل\u200cهای موقتی که این آسیب\u200cپذیری\u200cها را کاهش می\u200cدهند در '
                                'دسترس هستند.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20090908-tcp24 را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'https://www.cert.fi/haavoittuvuudet/2008/tcp-vulnerabilities.html\n'
                             'http://www.nessus.org/u?8112f767\n'
                             'http://www.nessus.org/u?50df1ea3'},
    '49035': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری بسته UDP دستکاری\u200cشده در چندین ویژگی - '
                               'سیسکو',
                 'cve': 'CVE-2009-0631',
                 'description': 'چندین ویژگی در نرم\u200cافزار Cisco IOS تحت تأثیر آسیب\u200cپذیری بسته UDP '
                                'دستکاری\u200cشده قرار دارند. اگر هر یک از ویژگی\u200cهای تحت تأثیر فعال باشد، حمله '
                                'موفق منجر به مسدود شدن صف ورودی در رابط ورودی خواهد شد. تنها بسته\u200cهای UDP '
                                'دستکاری\u200cشده که به دستگاه مقصد هستند می\u200cتوانند رابط را مسدود کنند. ترافیک '
                                'عبوری رابط را مسدود نخواهد کرد.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند و راه\u200cحل\u200cهای موقتی که این '
                                'آسیب\u200cپذیری را کاهش می\u200cدهند در دسترس هستند.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20090325-udp را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?da6b0147\nhttp://www.nessus.org/u?36197025'},
    '49040': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری پروکسی احراز هویت - سیسکو',
                 'cve': 'CVE-2009-2863',
                 'description': 'نرم\u200cافزار Cisco IOS که با پروکسی احراز هویت برای HTTP(S)، احراز هویت وب یا ویژگی '
                                'رضایت پیکربندی شده است، حاوی آسیب\u200cپذیری است که ممکن است به یک جلسه بدون احراز '
                                'هویت اجازه دهد سرور پروکسی احراز هویت یا صفحه وب رضایت را دور بزند.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند.\n'
                                '\n'
                                'هیچ راه\u200cحل موقتی برای کاهش این آسیب\u200cپذیری وجود ندارد.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20090923-auth-proxy را اعمال '
                             'کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?8dd0851e\nhttp://www.nessus.org/u?5b837e9f'},
    '49048': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری تونل\u200cها - سیسکو',
                 'cve': 'CVE-2009-2872, CVE-2009-2873',
                 'description': 'دستگاه\u200cهای سیسکو که نسخه\u200cهای تحت تأثیر نرم\u200cافزار Cisco IOS را اجرا '
                                'می\u200cکنند، در صورت پیکربندی برای تونل\u200cهای IP و Cisco Express Forwarding، در '
                                'برابر حمله انکار سرویس (DoS) آسیب\u200cپذیر هستند.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20090923-tunnels را اعمال '
                             'کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?e98e0949\nhttp://www.nessus.org/u?b5e695a6'},
    '49052': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری بسته برچسب\u200cگذاری چندپروتکله\u200cای '
                               '(cisco-sa-20100324-ldp)',
                 'cve': 'CVE-2010-0576',
                 'description': 'دستگاهی که نرم\u200cافزار Cisco IOS، Cisco IOS XE یا Cisco IOS XR را اجرا '
                                'می\u200cکند، در صورت پیکربندی برای برچسب\u200cگذاری چندپروتکله\u200cای (MPLS) و '
                                'پشتیبانی از پروتکل توزیع برچسب (LDP)، در برابر شرایط انکار سرویس (DoS) از راه دور '
                                'آسیب\u200cپذیر است. یک بسته UDP LDP دستکاری\u200cشده می\u200cتواند باعث بارگذاری مجدد '
                                'دستگاهی شود که نرم\u200cافزار Cisco IOS یا Cisco IOS XE را اجرا می\u200cکند. در '
                                'دستگاه\u200cهایی که نسخه\u200cهای تحت تأثیر نرم\u200cافزار Cisco IOS XR را اجرا '
                                'می\u200cکنند، چنین بسته\u200cهایی می\u200cتوانند فرآیند mpls_ldp را مجدداً '
                                'راه\u200cاندازی کنند. سیستمی که با پروتکل LDP یا پروتکل توزیع برچسب (TDP) پیکربندی '
                                'شده باشد، آسیب\u200cپذیر است.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند. راه\u200cحل\u200cهای موقتی که این '
                                'آسیب\u200cپذیری را کاهش می\u200cدهند در دسترس هستند.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20100324-ldp را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?1d8fad9b'},
    '58570': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری دور زدن امنیت دستور (cisco-sa-20120328-pai)',
                 'cve': 'CVE-2012-0384',
                 'description': 'طبق نسخه خودگزارش\u200cشده و پیکربندی، نرم\u200cافزار Cisco IOS که روی دستگاه راه دور '
                                'اجرا می\u200cشود، تحت تأثیر آسیب\u200cپذیری دور زدن امنیت در ویژگی احراز هویت، مجوز و '
                                'حسابداری (AAA) است. یک مهاجم راه دور احراز هویت\u200cشده می\u200cتواند از طریق یک '
                                'جلسه HTTP یا HTTPS، با دور زدن محدودیت\u200cهای دسترسی، هر دستور IOS '
                                'پیکربندی\u200cشده برای سطح مجوز را اجرا کند. این آسیب\u200cپذیری نیازمند فعال بودن '
                                'سرور HTTP یا HTTPS روی دستگاه Cisco IOS است.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20120328-pai را اعمال کنید. '
                             'به\u200cطور جایگزین، سرور HTTP می\u200cتواند به\u200cعنوان راه\u200cحل موقت غیرفعال شود.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?1e254f1e'},
    '58568': {   'pluginName': 'نرم\u200cافزار Cisco IOS پروتکل کشف منبع چندپخشی انکار سرویس (cisco-sa-20120328-msdp)',
                 'cve': 'CVE-2012-0382',
                 'description': 'طبق شماره نسخه خودگزارش\u200cشده، دستگاه Cisco IOS راه دور تحت تأثیر آسیب\u200cپذیری '
                                'انکار سرویس در پیاده\u200cسازی پروتکل کشف منبع چندپخشی (MSDP) است. یک مهاجم راه دور '
                                'بدون احراز هویت می\u200cتواند با استفاده از یک بسته MSDP حاوی داده\u200cهای IGMP '
                                'کپسوله\u200cشده، باعث بارگذاری مجدد دستگاه شود.',
                 'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20120328-msdp ارتقا '
                             'دهید. به\u200cطور جایگزین، راه\u200cحل\u200cهای موقتی شرح داده شده در مشاوره فروشنده را '
                             'اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?aa7a7e3b'},
    '62372': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری انکار سرویس DHCP (cisco-sa-20120926-dhcp)',
                 'cve': 'CVE-2012-4621',
                 'description': 'نرم\u200cافزار Cisco IOS حاوی آسیب\u200cپذیری است که می\u200cتواند به یک مهاجم راه '
                                'دور بدون احراز هویت اجازه دهد شرایط انکار سرویس (DoS) ایجاد کند. یک مهاجم '
                                'می\u200cتواند با ارسال یک بسته DHCP به یا از طریق دستگاه تحت تأثیر، باعث بارگذاری '
                                'مجدد دستگاه شود.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند. راه\u200cحل موقتی که این آسیب\u200cپذیری را '
                                'کاهش می\u200cدهد در دسترس است.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20120926-dhcp را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?b82ce841'},
    '62373': {   'pluginName': 'نرم\u200cافزار Cisco IOS سرور نسخه 6 DHCP آسیب\u200cپذیری انکار سرویس '
                               '(cisco-sa-20120926-dhcpv6)',
                 'cve': 'CVE-2012-4623',
                 'description': 'نرم\u200cافزار Cisco IOS و Cisco IOS XE حاوی آسیب\u200cپذیری هستند که می\u200cتواند '
                                'به یک مهاجم راه دور بدون احراز هویت اجازه دهد شرایط انکار سرویس (DoS) ایجاد کند. یک '
                                'مهاجم می\u200cتواند با ارسال یک درخواست دستکاری\u200cشده به دستگاه تحت تأثیر که ویژگی '
                                'سرور نسخه 6 DHCP (DHCPv6) را فعال کرده است، باعث بارگذاری مجدد شود.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20120926-dhcpv6 را اعمال '
                             'کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?df25907c'},
    '69377': {   'pluginName': 'آسیب\u200cپذیری دستکاری LSA OSPF در Cisco IOS (cisco-sa-20130801-lsaospf)',
                 'cve': 'CVE-2013-0149',
                 'description': 'دستگاه Cisco IOS راه دور تحت تأثیر آسیب\u200cپذیری\u200cای است که شامل پایگاه داده '
                                'تبلیغات حالت لینک پروتکل مسیریابی کوتاه\u200cترین مسیر باز (OSPF) می\u200cشود. این '
                                'آسیب\u200cپذیری می\u200cتواند با تزریق بسته\u200cهای OSPF دستکاری\u200cشده '
                                'بهره\u200cبرداری شود. بهره\u200cبرداری موفق می\u200cتواند به یک مهاجم بدون احراز هویت '
                                'اجازه دهد جریان ترافیک شبکه را از طریق دستگاه دستکاری یا مختل کند.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20130801-lsaospf را اعمال '
                             'کنید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?8a643e96'},
    '70316': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری انکار سرویس DHCP (cisco-sa-20130925-dhcp)',
                 'cve': 'CVE-2013-5475',
                 'description': 'آسیب\u200cپذیری در پیاده\u200cسازی DHCP نرم\u200cافزار Cisco IOS وجود دارد که '
                                'می\u200cتواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد شرایط انکار سرویس (DoS) '
                                'ایجاد کند. این آسیب\u200cپذیری در هنگام تجزیه بسته\u200cهای DHCP دستکاری\u200cشده رخ '
                                'می\u200cدهد. یک مهاجم می\u200cتواند با ارسال بسته\u200cهای DHCP دستکاری\u200cشده به '
                                'دستگاه تحت تأثیر که ویژگی سرور DHCP یا رله DHCP را فعال کرده است، از این '
                                'آسیب\u200cپذیری بهره\u200cبرداری کند. بهره\u200cبرداری می\u200cتواند باعث بارگذاری '
                                'مجدد دستگاه تحت تأثیر شود.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند. هیچ راه\u200cحل موقتی برای این آسیب\u200cپذیری '
                                'وجود ندارد.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20130925-dhcp را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?6378bd7b'},
    '70322': {   'pluginName': 'نرم\u200cافزار Cisco IOS پروتکل زمان شبکه چندپخشی آسیب\u200cپذیری انکار سرویس '
                               '(cisco-sa-20130925-ntp)',
                 'cve': 'CVE-2013-5472',
                 'description': 'آسیب\u200cپذیری در پیاده\u200cسازی ویژگی پروتکل زمان شبکه (NTP) در نرم\u200cافزار '
                                'Cisco IOS می\u200cتواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد دستگاه تحت '
                                'تأثیر را مجبور به بارگذاری مجدد کند و باعث شرایط انکار سرویس (DoS) شود. این '
                                'آسیب\u200cپذیری به دلیل مدیریت نادرست بسته\u200cهای NTP چندپخشی است که در پیام فعال '
                                'منبع (SA) پروتکل کشف منبع چندپخشی (MSDP) از یک همتای MSDP پیکربندی\u200cشده به دستگاه '
                                'تحت تأثیر ارسال می\u200cشوند. یک مهاجم می\u200cتواند با ارسال بسته\u200cهای NTP '
                                'چندپخشی به دستگاه تحت تأثیر، از این آسیب\u200cپذیری بهره\u200cبرداری کند. '
                                'بهره\u200cبرداری مکرر می\u200cتواند منجر به شرایط انکار سرویس پایدار شود.\n'
                                '\n'
                                'سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که این '
                                'آسیب\u200cپذیری را برطرف می\u200cکند. راه\u200cحل موقتی برای کاهش این آسیب\u200cپذیری '
                                'در دسترس است.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20130925-ntp را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?0c1eb72e'},
    '73345': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری\u200cهای متعدد انکار سرویس ترجمه آدرس شبکه '
                               '(NAT) (cisco-sa-20140326-nat)',
                 'cve': 'CVE-2014-2109, CVE-2014-2111',
                 'description': 'طبق نسخه خودگزارش\u200cشده، نسخه نرم\u200cافزار Cisco IOS که روی هاست راه دور اجرا '
                                'می\u200cشود، تحت تأثیر آسیب\u200cپذیری\u200cهای متعدد انکار سرویس در پیاده\u200cسازی '
                                'ترجمه آدرس شبکه (NAT) است:\n'
                                '\n'
                                '- مشکلی در ماژول ورودی TCP به دلیل مدیریت نادرست دنباله\u200cهای خاصی از '
                                'بسته\u200cهای TCP وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با ارسال '
                                'دنباله خاصی از بسته\u200cهای TCP IPv4، از این مشکل بهره\u200cبرداری کند و باعث شرایط '
                                'انکار سرویس شود (CVE-2014-2109).\n'
                                '\n'
                                '- مشکلی در ماژول دروازه لایه برنامه (ALG) به دلیل مدیریت نادرست بسته\u200cهای DNS '
                                'ناقص در طی فرآیند NAT وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با '
                                'ارسال بسته\u200cهای DNS IPv4 ناقص، از این مشکل بهره\u200cبرداری کند و باعث شرایط '
                                'انکار سرویس شود (CVE-2014-2111).\n'
                                '\n'
                                'توجه داشته باشید که بسته\u200cهای IPv6 نمی\u200cتوانند برای بهره\u200cبرداری از این '
                                'مشکلات استفاده شوند.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20140326-nat را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?4ce7ec1b\n'
                             'https://tools.cisco.com/security/center/viewAlert.x?alertId=33347\n'
                             'https://tools.cisco.com/security/center/viewAlert.x?alertId=33349'},
    '108954': {   'pluginName': 'نرم\u200cافزار Cisco IOS آسیب\u200cپذیری\u200cهای متعدد در ntpd '
                                '(cisco-sa-20150408-ntpd)',
                  'cve': 'CVE-2015-1798, CVE-2015-1799',
                  'description': 'طبق نسخه خودگزارش\u200cشده، IOS تحت تأثیر یک یا چند آسیب\u200cپذیری است. برای '
                                 'اطلاعات بیشتر، شناسه\u200cهای Cisco BID و مشاوره امنیتی سیسکو را ببینید.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCut77619 ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?7aaf9b51\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCut77619'},
    '90358': {   'pluginName': 'نرم\u200cافزار Cisco IOS مدیریت پارامتر لیست تصویر بسته Smart Install انکار سرویس '
                               '(cisco-sa-20160323-smi)',
                 'cve': 'CVE-2016-1349',
                 'description': 'طبق نسخه خودگزارش\u200cشده، نرم\u200cافزار Cisco IOS که روی دستگاه راه دور اجرا '
                                'می\u200cشود، تحت تأثیر آسیب\u200cپذیری انکار سرویس در ویژگی Smart Install به دلیل '
                                'مدیریت نادرست پارامترهای لیست تصویر است. یک مهاجم راه دور بدون احراز هویت '
                                'می\u200cتواند با استفاده از بسته\u200cهای Smart Install دستکاری\u200cشده، باعث '
                                'بارگذاری مجدد دستگاه شود.',
                 'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCuv45410 ارتقا دهید. به\u200cطور '
                             'جایگزین، ویژگی Smart Install را طبق مشاوره فروشنده غیرفعال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?14b003f9\nhttps://www.tenable.com/security/research/tra-2016-04'},
    '17790': {   'pluginName': 'نرم\u200cافزار Cisco IOS پردازش عبارت منظم انکار سرویس',
                 'cve': 'CVE-2007-4430',
                 'description': 'در 19 سپتامبر 2007، سیسکو پاسخ امنیتی برای آسیب\u200cپذیری انکار سرویس در پردازش '
                                'عبارت منظم در IOS منتشر کرد. بهره\u200cبرداری از این آسیب\u200cپذیری می\u200cتواند '
                                'منجر به خرابی و بارگذاری مجدد انکار سرویس شود. این پلاگین بررسی می\u200cکند که آیا '
                                'وصله مناسب برای مشاوره نصب شده است.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sr-20070912-regexp را اعمال '
                             'کنید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?c48e7e3f\n'
                             'https://puck.nether.net/pipermail/cisco-nsp/2007-August/043010.html'},
    '78035': {   'pluginName': 'نرم\u200cافزار Cisco IOS RSVP انکار سرویس (cisco-sa-20140924-rsvp)',
                 'cve': 'CVE-2014-3354',
                 'description': 'طبق نسخه خودگزارش\u200cشده، نسخه نرم\u200cافزار Cisco IOS که روی هاست راه دور اجرا '
                                'می\u200cشود، تحت تأثیر آسیب\u200cپذیری انکار سرویس در پیاده\u200cسازی پروتکل رزرو '
                                'منابع (RSVP) به دلیل مدیریت نادرست بسته\u200cهای RSVP است. یک مهاجم راه دور '
                                'می\u200cتواند با ارسال بسته\u200cهای RSVP دستکاری\u200cشده، باعث بارگذاری مجدد دستگاه '
                                'شود.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20140924-rsvp را اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?39016c7b\n'
                             'https://tools.cisco.com/security/center/viewAlert.x?alertId=35621\n'
                             'https://tools.cisco.com/bugsearch/bug/CSCui11547'},
    '94252': {   'pluginName': 'نرم\u200cافزار Cisco IOS درخواست CIP انکار سرویس (cisco-sa-20160928-cip)',
                 'cve': 'CVE-2016-6391',
                 'description': 'طبق نسخه خودگزارش\u200cشده و پیکربندی، نرم\u200cافزار Cisco IOS که روی دستگاه راه دور '
                                'اجرا می\u200cشود، تحت تأثیر آسیب\u200cپذیری انکار سرویس در ویژگی پروتکل صنعتی مشترک '
                                '(CIP) به دلیل پردازش نادرست درخواست\u200cهای CIP غیرعادی اما معتبر است. یک مهاجم راه '
                                'دور بدون احراز هویت می\u200cتواند با استفاده از درخواست\u200cهای CIP '
                                'دستکاری\u200cشده، باعث توقف پردازش ترافیک سوئیچ شود و نیاز به راه\u200cاندازی مجدد '
                                'دستگاه برای بازیابی عملکرد داشته باشد.',
                 'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCur69036 ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?ce256c81'},
    '99028': {   'pluginName': 'نرم\u200cافزار Cisco IOS تجزیه L2TP انکار سرویس (cisco-sa-20170322-l2tp)',
                 'cve': 'CVE-2017-3857',
                 'description': 'طبق نسخه خودگزارش\u200cشده، نرم\u200cافزار Cisco IOS که روی دستگاه راه دور اجرا '
                                'می\u200cشود، تحت تأثیر آسیب\u200cپذیری انکار سرویس در تابع تجزیه پروتکل '
                                'تونل\u200cسازی لایه 2 (L2TP) به دلیل اعتبارسنجی ناکافی بسته\u200cهای L2TP است. یک '
                                'مهاجم راه دور بدون احراز هویت می\u200cتواند با استفاده از یک بسته L2TP '
                                'دستکاری\u200cشده، باعث بارگذاری مجدد دستگاه شود.\n'
                                '\n'
                                'توجه داشته باشید که این مشکل تنها در صورتی دستگاه\u200cها را تحت تأثیر قرار '
                                'می\u200cدهد که ویژگی L2TP فعال باشد و دستگاه به\u200cعنوان نقطه پایانی L2TP نسخه 2 '
                                '(L2TPv2) یا L2TP نسخه 3 (L2TPv3) پیکربندی شده باشد. به\u200cصورت پیش\u200cفرض، ویژگی '
                                'L2TP فعال نیست.',
                 'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCuy82078 ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?d4fc7ea8\n'
                             'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCuy82078'},
    '137407': {   'pluginName': 'نرم\u200cافزار Cisco IOS Tcl انکار سرویس (cisco-sa-tcl-dos-MAZQUnMF)',
                  'cve': 'CVE-2020-3201',
                  'description': 'طبق نسخه خودگزارش\u200cشده، IOS تحت تأثیر آسیب\u200cپذیری در مفسر خط فرمان ابزار '
                                 '(Tcl) به دلیل اعتبارسنجی ناکافی داده\u200cهای ارسالی به مفسر Tcl است. یک مهاجم محلی '
                                 'احراز هویت\u200cشده و بدون امتیاز می\u200cتواند با اجرای آرگومان\u200cهای Tcl '
                                 'دستکاری\u200cشده روی دستگاه تحت تأثیر، باعث شرایط انکار سرویس (DoS) در سیستم تحت '
                                 'تأثیر شود.\n'
                                 '\n'
                                 'برای اطلاعات بیشتر، شناسه\u200cهای Cisco BID و مشاوره امنیتی سیسکو را ببینید.',
                  'solution': 'به نسخه ثابت مربوطه ارجاع\u200cشده در شناسه باگ سیسکو CSCvq28110 ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'http://www.nessus.org/u?2ba71b51\n'
                              'https://bst.cloudapps.cisco.com/bugsearch/bug/CSCvq28110'},
    '58572': {   'pluginName': 'Cisco IOS Software Smart Install Denial of Service Vulnerability '
                               '(cisco-sa-20120328-smartinstall)',
                 'cve': 'CVE-2012-0385',
                 'description': 'نرم\u200cافزار Cisco IOS حاوی آسیب\u200cپذیری در ویژگی Smart Install است که '
                                'می\u200cتواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد در صورتی که ویژگی Smart '
                                'Install فعال باشد، باعث بارگذاری مجدد دستگاه تحت تأثیر شود. این آسیب\u200cپذیری زمانی '
                                'ایجاد می\u200cشود که دستگاه تحت تأثیر یک پیام Smart Install نادرست را روی پورت TCP '
                                '4786 پردازش کند. سیسکو به\u200cروزرسانی\u200cهای نرم\u200cافزاری رایگان منتشر کرده که '
                                'این آسیب\u200cپذیری را برطرف می\u200cکند. در برخی نسخه\u200cهای Cisco IOS Software، '
                                'اگر ویژگی Smart Install مورد نیاز نباشد، راه\u200cحل موقتی ممکن است در دسترس باشد.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20120328-smartinstall را '
                             'اعمال کنید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?c603908e'},
    '65891': {   'pluginName': 'Cisco IOS Software Smart Install Denial of Service Vulnerability '
                               '(cisco-sa-20130327-smartinstall)',
                 'cve': 'CVE-2013-1146',
                 'description': 'ویژگی Smart Install client در نرم\u200cافزار Cisco IOS حاوی آسیب\u200cپذیری است که '
                                'می\u200cتواند به یک مهاجم راه دور بدون احراز هویت اجازه دهد شرایط انکار سرویس (DoS) '
                                'را در دستگاه تحت تأثیر ایجاد کند. دستگاه\u200cهایی که به\u200cعنوان کلاینت Smart '
                                'Install پیکربندی شده\u200cاند، آسیب\u200cپذیر هستند. سیسکو به\u200cروزرسانی\u200cهای '
                                'نرم\u200cافزاری رایگان منتشر کرده که این آسیب\u200cپذیری را برطرف می\u200cکند. هیچ '
                                'راه\u200cحل موقتی برای دستگاه\u200cهایی که ویژگی کلاینت Smart Install فعال دارند، '
                                'وجود ندارد.',
                 'solution': 'وصله مربوطه ارجاع\u200cشده در مشاوره امنیتی سیسکو cisco-sa-20130327-smartinstall را '
                             'اعمال کنید.',
                 'severity': '3',
                 'see_also': 'https://www.tenable.com/security/research/tra-2013-03\nhttp://www.nessus.org/u?74d7638e'},
    '138475': {   'pluginName': 'ESXi 6.5 / 6.7 XSS (VMSA-2020-0008)',
                  'cve': 'CVE-2020-3955',
                  'description': 'هاست VMware ESXi راه دور با نسخه 6.5 یا 6.7 تحت تأثیر آسیب\u200cپذیری '
                                 'اسکریپت\u200cنویسی بین\u200cسایتی (XSS) در ویژگی\u200cهای ماشین مجازی به دلیل '
                                 'اعتبارسنجی ناکافی ورودی ارائه\u200cشده توسط کاربر قبل از بازگشت به کاربران است. یک '
                                 'مهاجم راه دور احراز هویت\u200cشده با دسترسی به تغییر ویژگی\u200cهای سیستمی ماشین '
                                 'مجازی از داخل سیستم\u200cعامل مهمان می\u200cتواند با درج کد HTML مرتبط با اسکریپت در '
                                 'ویژگی\u200cهای سیستمی و مشاهده این ویژگی\u200cها توسط کاربر از طریق ESXi Host '
                                 'Client، از این آسیب\u200cپذیری بهره\u200cبرداری کند تا کد اسکریپت دلخواه را در جلسه '
                                 'ESXi Host Client کاربر اجرا کند.\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'وصله مناسب ارجاع\u200cشده در مشاوره فروشنده را اعمال کنید.',
                  'severity': '4',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2020-0008.html'},
    '140039': {   'pluginName': 'ESXi 6.5 / 6.7 / 7.0 DoS (VMSA-2020-0018)',
                  'cve': 'CVE-2020-3976',
                  'description': 'هاست VMware ESXi راه دور با نسخه 6.5، 6.7 یا 7.0 تحت تأثیر آسیب\u200cپذیری انکار '
                                 'سرویس (DoS) در سرویس احراز هویت است. یک مهاجم راه دور بدون احراز هویت می\u200cتواند '
                                 'با تخلیه منابع حافظه، باعث کاهش عملکرد در طول حمله مداوم شود.\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'وصله مناسب ارجاع\u200cشده در مشاوره فروشنده را اعمال کنید.',
                  'severity': '2',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2020-0018.html'},
    '60108': {   'pluginName': 'SSL Certificate Chain Contains Weak RSA Keys',
                 'cve': '',
                 'description': 'حداقل یکی از گواهی\u200cهای X.509 ارسال\u200cشده توسط هاست راه دور دارای کلیدی با طول '
                                'کمتر از 1024 بیت است. چنین کلیدهایی به دلیل پیشرفت در قدرت محاسباتی موجود که زمان '
                                'مورد نیاز برای فاکتور کردن کلیدهای رمزنگاری را کاهش می\u200cدهد، ضعیف تلقی '
                                'می\u200cشوند.\n'
                                '\n'
                                'برخی پیاده\u200cسازی\u200cهای SSL، به\u200cویژه مایکروسافت، ممکن است این زنجیره SSL '
                                'را به دلیل طول یکی یا چند کلید RSA موجود در آن نامعتبر بدانند.',
                 'solution': 'گواهی در زنجیره با کلید RSA ضعیف را با یک کلید قوی\u200cتر جایگزین کنید و هر گواهی امضا '
                             'شده توسط آن را دوباره صادر کنید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?0095f43e\nhttp://www.nessus.org/u?e1a5bacc'},
    '81606': {   'pluginName': 'SSL/TLS EXPORT_RSA <= 512-bit Cipher Suites Supported (FREAK)',
                 'cve': 'CVE-2015-0204',
                 'description': 'هاست راه دور از مجموعه\u200cهای رمزنگاری EXPORT_RSA با کلیدهای کمتر یا برابر با 512 '
                                'بیت پشتیبانی می\u200cکند. یک مهاجم می\u200cتواند یک مدول RSA 512 بیتی را در مدت زمان '
                                'کوتاهی فاکتور کند.\n'
                                '\n'
                                'یک مهاجم در موقعیت مرد میانی ممکن است بتواند جلسه را به استفاده از مجموعه\u200cهای '
                                'رمزنگاری EXPORT_RSA کاهش دهد (به عنوان مثال CVE-2015-0204). بنابراین، توصیه '
                                'می\u200cشود پشتیبانی از مجموعه\u200cهای رمزنگاری ضعیف حذف شود.',
                 'solution': 'سرویس را برای حذف پشتیبانی از مجموعه\u200cهای رمزنگاری EXPORT_RSA پیکربندی مجدد کنید.',
                 'severity': '2',
                 'see_also': 'https://www.smacktls.com/#freak\n'
                             'https://www.openssl.org/news/secadv/20150108.txt\n'
                             'http://www.nessus.org/u?b78da2c4'},
    '72959': {   'pluginName': 'HP System Management Homepage < 7.3 Multiple Vulnerabilities',
                 'cve': 'CVE-2013-4846, CVE-2013-6188',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی سرور '
                                'وب راه دور ممکن است تحت تأثیر آسیب\u200cپذیری\u200cهای زیر باشد:\n'
                                '\n'
                                '- نسخه\u200cهای پیش از 7.3 تحت تأثیر یک آسیب\u200cپذیری افشای اطلاعات نامشخص قرار '
                                'دارند. (CVE-2013-4846)\n'
                                '\n'
                                '- نسخه\u200cهای 7.1 تا 7.2.2 تحت تأثیر یک آسیب\u200cپذیری جعل درخواست بین\u200cسایتی '
                                '(CSRF) نامشخص هستند. (CVE-2013-6188)',
                 'solution': 'به HP System Management Homepage نسخه 7.3 یا بالاتر ارتقا دهید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?2d45fc52\n'
                             'https://www.securityfocus.com/archive/1/531406/30/0/threaded'},
    '76345': {   'pluginName': 'HP System Management Homepage < 7.2.4.1 / 7.3.3.1 OpenSSL Multiple Vulnerabilities',
                 'cve': 'CVE-2010-5298, CVE-2014-0076, CVE-2014-0195, CVE-2014-0198, CVE-2014-0221, CVE-2014-0224, '
                        'CVE-2014-3470',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی سرور '
                                'وب راه دور دارای پیاده\u200cسازی کتابخانه OpenSSL است که تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای زیر قرار دارد:\n'
                                '\n'
                                '- خطایی در تابع ssl3_read_bytes() وجود دارد که امکان تزریق داده\u200cها به جلسات دیگر '
                                'را فراهم می\u200cکند. توجه داشته باشید که این مشکل تنها در صورتی قابل '
                                "بهره\u200cبرداری است که 'SSL_MODE_RELEASE_BUFFERS' فعال باشد. (CVE-2010-5298)\n"
                                '\n'
                                '- خطایی در پیاده\u200cسازی الگوریتم امضای دیجیتال منحنی بیضوی (ECDSA) وجود دارد که '
                                "امکان افشای nonce از طریق حمله کانال جانبی کش 'FLUSH+RELOAD' را فراهم می\u200cکند. "
                                '(CVE-2014-0076)\n'
                                '\n'
                                '- شرایط سرریز بافر به دلیل مدیریت نادرست قطعات DTLS نامعتبر وجود دارد که '
                                'می\u200cتواند منجر به اجرای کد دلخواه شود. توجه داشته باشید که این مشکل تنها OpenSSL '
                                'را در حالت کلاینت یا سرور DTLS تحت تأثیر قرار می\u200cدهد. (CVE-2014-0195)\n'
                                '\n'
                                '- خطایی در تابع do_ssl3_write() وجود دارد که امکان ارجاع به اشاره\u200cگر NULL را '
                                'فراهم می\u200cکند و منجر به شرایط انکار سرویس می\u200cشود. توجه داشته باشید که این '
                                "مشکل تنها در صورتی قابل بهره\u200cبرداری است که 'SSL_MODE_RELEASE_BUFFERS' فعال باشد. "
                                '(CVE-2014-0198)\n'
                                '\n'
                                '- خطایی در مدیریت دست\u200cدهی DTLS وجود دارد که می\u200cتواند منجر به حملات انکار '
                                'سرویس شود. توجه داشته باشید که این مشکل تنها OpenSSL را در حالت کلاینت DTLS تحت تأثیر '
                                'قرار می\u200cدهد. (CVE-2014-0221)\n'
                                '\n'
                                '- خطای نامشخصی وجود دارد که به مهاجم اجازه می\u200cدهد از مواد کلیدی ضعیف استفاده کند '
                                'و حملات مرد میانی را ساده\u200cتر کند. (CVE-2014-0224)\n'
                                '\n'
                                '- خطای نامشخصی در رابطه با مجموعه\u200cهای رمزنگاری ECDH ناشناس وجود دارد که حملات '
                                'انکار سرویس را امکان\u200cپذیر می\u200cکند. توجه داشته باشید که این مشکل تنها '
                                'کلاینت\u200cهای TLS OpenSSL را تحت تأثیر قرار می\u200cدهد. (CVE-2014-3470)',
                 'solution': 'به HP System Management Homepage نسخه 7.2.4.1 (ویندوز 2003) یا 7.3.3.1 (لینوکس یا '
                             'ویندوز) یا بالاتر ارتقا دهید.\n'
                             '\n'
                             'توجه داشته باشید که نسخه 7.3.3.1 برای لینوکس x86 همچنان شامل OpenSSL v1.0.0d است.\n'
                             '\n'
                             'اطمینان حاصل کنید که هر محصولی که ممکن است با چنین نصبی ارتباط برقرار کند، به آخرین '
                             'نسخه\u200cها به\u200cروزرسانی شده باشد تا از آسیب\u200cپذیری CVE-2014-0224 تحت تأثیر '
                             'قرار نگیرد.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?f7990895\n'
                             'https://www.securityfocus.com/archive/1/532538/30/0/threaded\n'
                             'https://www.securityfocus.com/archive/1/532642/30/0/threaded\n'
                             'http://www.openssl.org/news/vulnerabilities.html#CVE-2010-5298\n'
                             'https://www.openssl.org/news/vulnerabilities.html#2014-0076\n'
                             'http://www.openssl.org/news/vulnerabilities.html#CVE-2014-0198\n'
                             'https://www.openssl.org/news/vulnerabilities.html#CVE-2014-0221\n'
                             'http://www.openssl.org/news/vulnerabilities.html#CVE-2014-0224\n'
                             'http://www.openssl.org/news/vulnerabilities.html#CVE-2014-3470\n'
                             'https://www.openssl.org/news/secadv/20140605.txt'},
    '85181': {   'pluginName': 'HP System Management Homepage < 7.2.5 / 7.4.1 Multiple Vulnerabilities (POODLE)',
                 'cve': 'CVE-2014-3508, CVE-2014-3509, CVE-2014-3511, CVE-2014-3513, CVE-2014-3566, CVE-2014-3567, '
                        'CVE-2014-3568, CVE-2014-5139, CVE-2015-2133',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی سرور '
                                'وب راه دور پیش از 7.2.5 یا 7.4.1 است و بنابراین تحت تأثیر آسیب\u200cپذیری\u200cهای '
                                'زیر قرار دارد:\n'
                                '\n'
                                '- آسیب\u200cپذیری افشای اطلاعات در OpenSSL به دلیل نشت اطلاعات از پشته توسط توابع چاپ '
                                'زیبا وجود دارد. یک مهاجم راه دور می\u200cتواند از این طریق اطلاعات حساس را که از '
                                'خروجی چاپ زیبا بازتاب داده می\u200cشود، افشا کند. (CVE-2014-3508)\n'
                                '\n'
                                '- شرایط مسابقه\u200cای در OpenSSL هنگام مدیریت داده\u200cهای فرمت نقطه منحنی بیضوی '
                                '(EC) در یک جلسه ازسرگرفته\u200cشده ایجاد می\u200cشود. یک مهاجم راه دور می\u200cتواند '
                                'از این طریق حافظه را خراب کند و منجر به شرایط انکار سرویس یا اجرای کد دلخواه شود. '
                                '(CVE-2014-3509)\n'
                                '\n'
                                "- نقصی در OpenSSL در رابطه با مدیریت پیام\u200cهای 'ClientHello' "
                                'قطعه\u200cقطعه\u200cشده وجود دارد که به یک مهاجم مرد میانی اجازه می\u200cدهد استفاده '
                                'از TLS 1.0 را تحمیل کند، حتی اگر پروتکل\u200cهای بالاتر توسط سرور و کلاینت پشتیبانی '
                                'شوند. (CVE-2014-3511)\n'
                                '\n'
                                '- آسیب\u200cپذیری انکار سرویس در کد تجزیه افزونه DTLS SRTP در OpenSSL به دلیل مدیریت '
                                'نادرست پیام\u200cهای دست\u200cدهی وجود دارد. یک مهاجم راه دور می\u200cتواند با پیام '
                                'دست\u200cدهی دستکاری\u200cشده، نشت حافظه ایجاد کند و منجر به شرایط انکار سرویس شود. '
                                '(CVE-2014-3513)\n'
                                '\n'
                                '- آسیب\u200cپذیری افشای اطلاعات مرد میانی (MitM)، معروف به POODLE، به دلیل نحوه '
                                'مدیریت بایت\u200cهای پرکننده توسط SSL 3.0 هنگام رمزگشایی پیام\u200cهای '
                                'رمزگذاری\u200cشده با رمزهای بلوکی در حالت زنجیره بلوک رمز (CBC) وجود دارد. یک مهاجم '
                                'MitM می\u200cتواند با 256 تلاش، یک بایت انتخاب\u200cشده از متن رمز را رمزگشایی کند، '
                                'اگر بتواند برنامه قربانی را مجبور به ارسال مکرر داده\u200cهای یکسان از طریق اتصالات '
                                'SSL 3.0 جدید کند. (CVE-2014-3566)\n'
                                '\n'
                                '- آسیب\u200cپذیری انکار سرویس در OpenSSL به دلیل عدم تأیید صحیح یکپارچگی '
                                'بلیط\u200cهای جلسه وجود دارد. یک مهاجم راه دور می\u200cتواند با تعداد زیادی بلیط جلسه '
                                'نامعتبر، نشت حافظه ایجاد کند و منجر به شرایط انکار سرویس شود. (CVE-2014-3567)\n'
                                '\n'
                                "- خطایی در OpenSSL در فرآیند پیکربندی ساخت و گزینه ساخت 'no-ssl3' وجود دارد که به "
                                'سرورها و کلاینت\u200cها اجازه می\u200cدهد پیام\u200cهای دست\u200cدهی SSL 3.0 ناامن را '
                                'پردازش کنند. (CVE-2014-3568)\n'
                                '\n'
                                '- نقص ارجاع به اشاره\u200cگر NULL در OpenSSL هنگام مشخص شدن یک مجموعه رمز SRP بدون '
                                'مذاکره صحیح با کلاینت وجود دارد. یک مهاجم راه دور که سرور مخربی را کنترل می\u200cکند، '
                                'می\u200cتواند از این طریق کلاینت OpenSSL را خراب کند. (CVE-2014-3569)\n'
                                '\n'
                                '- آسیب\u200cپذیری اجرای کد از راه دور به دلیل شرایط سرریز بافر در ماژول ورود یکپارچه '
                                '(SSO) وجود دارد. یک مهاجم راه دور با استفاده از پارامتر طولانی می\u200cتواند از این '
                                'طریق کد دلخواه را در زمینه SYSTEM اجرا کند. (CVE-2015-2133)\n'
                                '\n'
                                'توجه داشته باشید که این آسیب\u200cپذیری\u200cها تنها نمونه\u200cهای SMH اجرا شده روی '
                                'هاست\u200cهای ویندوز و لینوکس را تحت تأثیر قرار می\u200cدهند.',
                 'solution': 'به HP System Management Homepage (SMH) نسخه 7.2.5 یا 7.4.1 یا بالاتر ارتقا دهید.',
                 'severity': '1',
                 'see_also': 'http://www.nessus.org/u?8b982cec\n'
                             'http://www.nessus.org/u?1f36637e\n'
                             'https://www.zerodayinitiative.com/advisories/ZDI-15-262/\n'
                             'https://www.imperialviolet.org/2014/10/14/poodle.html\n'
                             'https://www.openssl.org/~bodo/ssl-poodle.pdf\n'
                             'https://tools.ietf.org/html/draft-ietf-tls-downgrade-scsv-00'},
    '94654': {   'pluginName': 'HP System Management Homepage < 7.6 Multiple Vulnerabilities (HPSBMU03653) (httpoxy)',
                 'cve': 'CVE-2016-2105, CVE-2016-2106, CVE-2016-2107, CVE-2016-2109, CVE-2016-3739, CVE-2016-4070, '
                        'CVE-2016-4071, CVE-2016-4072, CVE-2016-4342, CVE-2016-4343, CVE-2016-4393, CVE-2016-4394, '
                        'CVE-2016-4395, CVE-2016-4396, CVE-2016-4537, CVE-2016-4538, CVE-2016-4539, CVE-2016-4540, '
                        'CVE-2016-4541, CVE-2016-4542, CVE-2016-4543, CVE-2016-5385, CVE-2016-5387, CVE-2016-5388',
                 'description': 'طبق بنر آن، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی سرور وب راه '
                                'دور پیش از 7.6 است و بنابراین تحت تأثیر آسیب\u200cپذیری\u200cهای زیر قرار دارد:\n'
                                '\n'
                                '- شرایط سرریز بافر هیپ در OpenSSL در تابع EVP_EncodeUpdate() در فایل '
                                'crypto/evp/encode.c هنگام مدیریت حجم زیادی از داده\u200cهای ورودی وجود دارد. یک مهاجم '
                                'راه دور بدون احراز هویت می\u200cتواند از این طریق شرایط انکار سرویس ایجاد کند. '
                                '(CVE-2016-2105)\n'
                                '\n'
                                '- شرایط سرریز بافر هیپ در OpenSSL در تابع EVP_EncryptUpdate() در فایل '
                                'crypto/evp/evp_enc.c هنگام مدیریت حجم زیادی از داده\u200cهای ورودی پس از فراخوانی '
                                'قبلی با یک بلوک ناقص وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند از این '
                                'طریق شرایط انکار سرویس ایجاد کند. (CVE-2016-2106)\n'
                                '\n'
                                '- چندین نقص در OpenSSL در توابع aesni_cbc_hmac_sha1_cipher() و '
                                'aesni_cbc_hmac_sha256_cipher() در فایل\u200cهای crypto/evp/e_aes_cbc_hmac_sha1.c و '
                                'crypto/evp/e_aes_cbc_hmac_sha256.c وجود دارد که زمانی که اتصال از رمز AES-CBC استفاده '
                                'می\u200cکند و AES-NI توسط سرور پشتیبانی می\u200cشود، ایجاد می\u200cشود. یک مهاجم مرد '
                                'میانی می\u200cتواند از این طریق حمله پدینگ اوراکل انجام دهد و ترافیک شبکه را رمزگشایی '
                                'کند. (CVE-2016-2107)\n'
                                '\n'
                                '- چندین نقص نامشخص در OpenSSL در توابع d2i BIO هنگام خواندن داده\u200cهای ASN.1 از '
                                'BIO به دلیل کدگذاری نامعتبر که تخصیص حافظه زیادی را ایجاد می\u200cکند، وجود دارد. یک '
                                'مهاجم راه دور بدون احراز هویت می\u200cتواند از این طریق با تخلیه منابع، شرایط انکار '
                                'سرویس ایجاد کند. (CVE-2016-2109)\n'
                                '\n'
                                '- آسیب\u200cپذیری دور زدن اعتبارسنجی گواهی در cURL و libcurl به دلیل اعتبارسنجی '
                                'نادرست گواهی\u200cهای TLS وجود دارد. یک مهاجم مرد میانی می\u200cتواند با استفاده از '
                                'گواهی جعلی که معتبر به نظر می\u200cرسد، داده\u200cهای ارسالی را افشا یا دستکاری کند. '
                                '(CVE-2016-3739)\n'
                                '\n'
                                '- شرایط سرریز عدد صحیح در PHP در تابع php_raw_url_encode() در فایل ext/standard/url.c '
                                'به دلیل اعتبارسنجی نادرست ورودی ارائه\u200cشده توسط کاربر وجود دارد. یک مهاجم راه دور '
                                'بدون احراز هویت می\u200cتواند از این طریق تأثیر نامشخصی ایجاد کند. (CVE-2016-4070)\n'
                                '\n'
                                '- نقصی در PHP در تابع php_snmp_error() در فایل ext/snmp/snmp.c هنگام مدیریت '
                                'مشخص\u200cکننده\u200cهای رشته قالب وجود دارد. یک مهاجم راه دور بدون احراز هویت '
                                'می\u200cتواند با یک شیء SNMP دستکاری\u200cشده، شرایط انکار سرویس یا اجرای کد دلخواه '
                                'ایجاد کند. (CVE-2016-4071)\n'
                                '\n'
                                '- خطای نوشتن حافظه نامعتبر در PHP هنگام مدیریت مسیر نام فایل\u200cهای phar وجود دارد '
                                'که به مهاجم اجازه می\u200cدهد تأثیر نامشخصی ایجاد کند. (CVE-2016-4072)\n'
                                '\n'
                                '- آسیب\u200cپذیری اجرای کد از راه دور در PHP در phar_object.c به دلیل مدیریت نادرست '
                                'داده\u200cهای فشرده\u200cنشده با طول صفر وجود دارد. یک مهاجم راه دور بدون احراز هویت '
                                'می\u200cتواند با فایل TAR، ZIP یا PHAR دستکاری\u200cشده، شرایط انکار سرویس یا اجرای '
                                'کد دلخواه ایجاد کند. (CVE-2016-4342)\n'
                                '\n'
                                '- آسیب\u200cپذیری اجرای کد از راه دور در PHP در تابع phar_make_dirstream() در فایل '
                                'ext/phar/dirstream.c به دلیل مدیریت نادرست فایل\u200cهای ././@LongLink وجود دارد. یک '
                                'مهاجم راه دور بدون احراز هویت می\u200cتواند با فایل TAR دستکاری\u200cشده، شرایط انکار '
                                'سرویس یا اجرای کد دلخواه ایجاد کند. (CVE-2016-4343)\n'
                                '\n'
                                '- آسیب\u200cپذیری اسکریپت\u200cنویسی بین\u200cسایتی (XSS) به دلیل اعتبارسنجی نادرست '
                                'ورودی ارائه\u200cشده توسط کاربر وجود دارد. یک مهاجم راه دور بدون احراز هویت '
                                'می\u200cتواند با درخواست دستکاری\u200cشده، کد اسکریپت دلخواه را در جلسه مرورگر کاربر '
                                'اجرا کند. (CVE-2016-4393)\n'
                                '\n'
                                '- آسیب\u200cپذیری دور زدن امنیت انتقال سخت\u200cگیرانه HTTP (HSTS) نامشخص وجود دارد '
                                'که به مهاجمان احراز هویت\u200cشده راه دور اجازه می\u200cدهد اطلاعات حساس را افشا '
                                'کنند. (CVE-2016-4394)\n'
                                '\n'
                                '- آسیب\u200cپذیری اجرای کد از راه دور به دلیل شرایط سرریز در کتابخانه '
                                'mod_smh_config.so ناشی از اعتبارسنجی نادرست ورودی ارائه\u200cشده توسط کاربر هنگام '
                                'تجزیه پارامتر admin-group ارائه\u200cشده به نقطه پایانی /proxy/SetSMHData وجود دارد. '
                                'یک مهاجم راه دور بدون احراز هویت می\u200cتواند با درخواست دستکاری\u200cشده، شرایط '
                                'انکار سرویس یا اجرای کد دلخواه ایجاد کند. (CVE-2016-4395)\n'
                                '\n'
                                '- آسیب\u200cپذیری اجرای کد از راه دور به دلیل شرایط سرریز در کتابخانه '
                                'mod_smh_config.so ناشی از اعتبارسنجی نادرست ورودی ارائه\u200cشده توسط کاربر هنگام '
                                'تجزیه پارامتر TKN ارائه\u200cشده به نقطه پایانی /Proxy/SSO وجود دارد. یک مهاجم راه '
                                'دور بدون احراز هویت می\u200cتواند با درخواست دستکاری\u200cشده، شرایط انکار سرویس یا '
                                'اجرای کد دلخواه ایجاد کند. (CVE-2016-4396)\n'
                                '\n'
                                '- خطای خواندن خارج از محدوده در PHP در تابع php_str2num() در bcmath.c هنگام مدیریت '
                                'مقیاس\u200cهای منفی وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با '
                                'فراخوانی دستکاری\u200cشده، شرایط انکار سرویس یا افشای محتوای حافظه ایجاد کند. '
                                '(CVE-2016-4537)\n'
                                '\n'
                                '- نقصی در PHP در تابع bcpowmod() در bcmath.c به دلیل اصلاح ساختارهای داده بدون در نظر '
                                'گرفتن اینکه آیا کپی\u200cهای متغیرهای جهانی _zero_، _one_ یا _two_ هستند، وجود دارد. '
                                'یک مهاجم راه دور بدون احراز هویت می\u200cتواند با فراخوانی دستکاری\u200cشده، شرایط '
                                'انکار سرویس ایجاد کند. (CVE-2016-4538)\n'
                                '\n'
                                '- نقصی در PHP در تابع xml_parse_into_struct() در xml.c هنگام مدیریت محتوای XML '
                                'دستکاری\u200cشده وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند از این '
                                'طریق شرایط انکار سرویس ایجاد کند. (CVE-2016-4539)\n'
                                '\n'
                                '- چندین خطای خواندن خارج از محدوده در PHP در فایل ext/intl/grapheme/grapheme_string.c '
                                'هنگام مدیریت افست\u200cهای منفی در توابع zif_grapheme_stripos() و '
                                'zif_grapheme_strpos() وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند از '
                                'این طریق شرایط انکار سرویس یا افشای محتوای حافظه ایجاد کند. (CVE-2016-4540، '
                                'CVE-2016-4541)\n'
                                '\n'
                                '- نقصی در PHP در تابع exif_process_IFD_TAG() در exif.c به دلیل ساختار نادرست '
                                'آرگومان\u200cهای spprintf وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند '
                                'با داده\u200cهای هدر دستکاری\u200cشده، خطای خواندن خارج از محدوده ایجاد کند و منجر به '
                                'شرایط انکار سرویس یا افشای محتوای حافظه شود. (CVE-2016-4542)\n'
                                '\n'
                                '- نقصی در PHP در تابع exif_process_IFD_in_JPEG() در exif.c به دلیل اعتبارسنجی نادرست '
                                'اندازه\u200cهای IFD وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با '
                                'داده\u200cهای هدر دستکاری\u200cشده، خطای خواندن خارج از محدوده ایجاد کند و منجر به '
                                'شرایط انکار سرویس یا افشای محتوای حافظه شود. (CVE-2016-4543)\n'
                                '\n'
                                "- آسیب\u200cپذیری مرد میانی، معروف به 'httpoxy'، در اجزای Apache Tomcat، Apache HTTP "
                                'Server و PHP به دلیل عدم حل صحیح تعارضات فضای نام مطابق با بخش 4.1.18 RFC 3875 وجود '
                                'دارد. متغیر محیطی HTTP_PROXY بر اساس داده\u200cهای غیرقابل اعتماد کاربر در هدر '
                                "'Proxy' درخواست\u200cهای HTTP تنظیم می\u200cشود. متغیر محیطی HTTP_PROXY توسط برخی "
                                'کتابخانه\u200cهای کلاینت وب برای مشخص کردن سرور پراکسی راه دور استفاده می\u200cشود. '
                                "یک مهاجم راه دور می\u200cتواند با هدر 'Proxy' دستکاری\u200cشده در درخواست HTTP، "
                                'ترافیک HTTP داخلی برنامه را به سرور پراکسی دلخواه هدایت کند، جایی که ممکن است مشاهده '
                                'یا دستکاری شود. (CVE-2016-5385، CVE-2016-5387، CVE-2016-5388)\n'
                                '\n'
                                'توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه '
                                'خودگزارش\u200cشده برنامه وابسته است.',
                 'solution': 'به HP System Management Homepage (SMH) نسخه 7.6 یا بالاتر ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?b7e1b347\n'
                             'https://httpoxy.org\n'
                             'https://www.tenable.com/security/research/tra-2016-32\n'
                             'https://www.zerodayinitiative.com/advisories/ZDI-16-587/'},
    '91222': {   'pluginName': 'HP System Management Homepage Multiple Vulnerabilities (HPSBMU03593)',
                 'cve': 'CVE-2007-6750, CVE-2011-4969, CVE-2015-3194, CVE-2015-3195, CVE-2015-3237, CVE-2015-7995, '
                        'CVE-2015-8035, CVE-2016-0705, CVE-2016-0799, CVE-2016-2015, CVE-2016-2842',
                 'description': 'طبق بنر آن، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی سرور وب راه '
                                'دور تحت تأثیر آسیب\u200cپذیری\u200cهای زیر قرار دارد:\n'
                                '\n'
                                '- آسیب\u200cپذیری انکار سرویس در سرور HTTP آپاچی به دلیل عدم وجود ماژول '
                                'mod_reqtimeout وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با اشباع '
                                'درخواست\u200cهای HTTP ناقص، خرابی دیمون را ایجاد کند. (CVE-2007-6750)\n'
                                '\n'
                                '- آسیب\u200cپذیری اسکریپت\u200cنویسی بین\u200cسایتی (XSS) در jQuery هنگام استفاده از '
                                'location.hash برای انتخاب عناصر وجود دارد. یک مهاجم راه دور بدون احراز هویت '
                                'می\u200cتواند با تگ دستکاری\u200cشده، کد اسکریپت یا HTML دلخواه را در جلسه مرورگر '
                                'کاربر تزریق کند. (CVE-2011-4969)\n'
                                '\n'
                                '- نقص ارجاع به اشاره\u200cگر NULL در فایل rsa_ameth.c به دلیل مدیریت نادرست امضاهای '
                                'ASN.1 که پارامتر PSS را ندارند، وجود دارد. یک مهاجم راه دور می\u200cتواند از این طریق '
                                'روال تأیید امضا را خراب کند و شرایط انکار سرویس ایجاد کند. (CVE-2015-3194)\n'
                                '\n'
                                '- نقصی در پیاده\u200cسازی ASN1_TFLG_COMBINE در فایل tasn_dec.c در رابطه با مدیریت '
                                'ساختارهای X509_ATTRIBUTE نادرست وجود دارد. یک مهاجم راه دور می\u200cتواند با ایجاد '
                                'خرابی در رمزگشایی در برنامه PKCS#7 یا CMS، نشت حافظه ایجاد کند و شرایط انکار سرویس را '
                                'به وجود آورد. (CVE-2015-3195)\n'
                                '\n'
                                '- خطای خواندن خارج از محدوده در cURL و libcurl در تابع smb_request_state() به دلیل '
                                'بررسی نادرست محدوده\u200cها وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند '
                                'با سرور SMB مخرب و مقادیر طول و افست دستکاری\u200cشده، اطلاعات حافظه حساس را افشا کند '
                                'یا شرایط انکار سرویس ایجاد کند. (CVE-2015-3237)\n'
                                '\n'
                                '- نقصی در libxslt در تابع xsltStylePreCompute() در فایل preproc.c به دلیل عدم بررسی '
                                'اینکه گره والد یک عنصر است، وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند '
                                'با فایل XML دستکاری\u200cشده، شرایط انکار سرویس ایجاد کند. (CVE-2015-7995)\n'
                                '\n'
                                '- شرایط حلقه بی\u200cنهایت در تابع xz_decomp() در فایل xzlib.c هنگام مدیریت محتوای '
                                'XML فشرده\u200cشده xz به دلیل عدم تشخیص خطاهای فشرده\u200cسازی وجود دارد. یک مهاجم '
                                'راه دور بدون احراز هویت می\u200cتواند با داده\u200cهای XML دستکاری\u200cشده، شرایط '
                                'انکار سرویس ایجاد کند. (CVE-2015-8035)\n'
                                '\n'
                                '- خطای آزادسازی دوگانه به دلیل اعتبارسنجی نادرست ورودی ارائه\u200cشده توسط کاربر '
                                'هنگام تجزیه کلیدهای خصوصی DSA نادرست وجود دارد. یک مهاجم راه دور می\u200cتواند از این '
                                'طریق حافظه را خراب کند و منجر به شرایط انکار سرویس یا اجرای کد دلخواه شود. '
                                '(CVE-2016-0705)\n'
                                '\n'
                                '- خطای خواندن خارج از محدوده در تابع fmtstr() در فایل crypto/bio/b_print.c هنگام چاپ '
                                'رشته\u200cهای بسیار طولانی به دلیل محاسبه نادرست طول رشته\u200cها وجود دارد. یک مهاجم '
                                'راه دور بدون احراز هویت می\u200cتواند با رشته طولانی، شرایط انکار سرویس ایجاد کند، '
                                'همان\u200cطور که با مقدار زیادی داده ASN.1 نشان داده شده است. (CVE-2016-0799)\n'
                                '\n'
                                '- نقص نامشخصی وجود دارد که به مهاجم محلی اجازه می\u200cدهد بر محرمانگی و یکپارچگی '
                                'سیستم تأثیر بگذارد. جزئیات دیگری در دسترس نیست. (CVE-2016-2015)\n'
                                '\n'
                                '- نقصی در تابع doapr_outch() در فایل crypto/bio/b_print.c به دلیل عدم تأیید موفقیت '
                                'تخصیص حافظه خاص وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با رشته '
                                'طولانی، شرایط انکار سرویس ایجاد کند، همان\u200cطور که با مقدار زیادی داده ASN.1 نشان '
                                'داده شده است. (CVE-2016-2842)',
                 'solution': 'به HP System Management Homepage نسخه 7.5.5 یا بالاتر ارتقا دهید.',
                 'severity': '4',
                 'see_also': 'http://www.nessus.org/u?8d21af70'},
    '90150': {   'pluginName': 'HP System Management Homepage < 7.5.4 Multiple Vulnerabilities (Logjam)',
                 'cve': 'CVE-2015-1788, CVE-2015-1789, CVE-2015-1790, CVE-2015-1791, CVE-2015-1792, CVE-2015-1793, '
                        'CVE-2015-3143, CVE-2015-3145, CVE-2015-3148, CVE-2015-4000, CVE-2015-4024, CVE-2016-1993, '
                        'CVE-2016-1994, CVE-2016-1995, CVE-2016-1996',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی سرور '
                                'وب راه دور پیش از 7.5.4 است و بنابراین تحت تأثیر آسیب\u200cپذیری\u200cهای زیر قرار '
                                'دارد:\n'
                                '\n'
                                '- آسیب\u200cپذیری انکار سرویس هنگام پردازش ساختار ECParameters به دلیل حلقه '
                                'بی\u200cنهایت که هنگام مشخص شدن منحنی روی یک میدان باینری چندجمله\u200cای نادرست رخ '
                                'می\u200cدهد، وجود دارد. یک مهاجم راه دور می\u200cتواند از این طریق برای هر سیستمی که '
                                'کلیدهای عمومی، درخواست\u200cهای گواهی یا گواهی\u200cها را پردازش می\u200cکند، از جمله '
                                'کلاینت\u200cهای TLS و سرورهای TLS با احراز هویت کلاینت فعال، انکار سرویس ایجاد کند. '
                                '(CVE-2015-1788)\n'
                                '\n'
                                '- آسیب\u200cپذیری انکار سرویس به دلیل اعتبارسنجی نادرست محتوا و طول رشته ASN1_TIME '
                                'توسط تابع X509_cmp_time() وجود دارد. یک مهاجم راه دور می\u200cتواند با گواهی و CRLهای '
                                'نادرست با اندازه\u200cهای مختلف، خطای تقسیم\u200cبندی ایجاد کند و شرایط انکار سرویس '
                                'را به وجود آورد. کلاینت\u200cهای TLS که CRLها را تأیید می\u200cکنند تحت تأثیر قرار '
                                'می\u200cگیرند. کلاینت\u200cها و سرورهای TLS با احراز هویت کلاینت فعال ممکن است در '
                                'صورت استفاده از فراخوان\u200cهای تأیید سفارشی تحت تأثیر قرار گیرند. (CVE-2015-1789)\n'
                                '\n'
                                '- نقص ارجاع به اشاره\u200cگر NULL در کد تجزیه PKCS#7 به دلیل مدیریت نادرست محتوای '
                                "داخلی 'EncryptedContent' مفقود وجود دارد. این امکان را به مهاجم راه دور می\u200cدهد "
                                'که با لوب\u200cهای PKCS#7 کدشده ASN.1 دستکاری\u200cشده با محتوای مفقود، شرایط انکار '
                                'سرویس یا تأثیرات نامشخص دیگر ایجاد کند. (CVE-2015-1790)\n'
                                '\n'
                                '- خطای آزادسازی دوجانبه به دلیل شرایط نژاد (race condition) هنگام دریافت '
                                'NewSessionTicket توسط کلاینت چندنخطی هنگام تلاش برای استفاده مجدد از بلیط قبلی رخ '
                                'می\u200cدهد. (CVE-2015-1791)\n'
                                '\n'
                                '- آسیب\u200cپذیری انکار سرویس در کد CMS به دلیل حلقه بی\u200cنهایت هنگام تأیید پیام '
                                'signedData وجود دارد. یک مهاجم راه دور می\u200cتواند از این طریق شرایط انکار سرویس '
                                'ایجاد کند. (CVE-2015-1792)\n'
                                '\n'
                                '- آسیب\u200cپذیری دور زدن تأیید گواهی در زیرساختار Security:Encryption به دلیل نقص در '
                                'تابع X509_verify_cert() در x509_vfy.c هنگام ایجاد زنجیره\u200cهای گواهی جایگزین پس از '
                                'شکست اولین تلاش برای ساخت چنین زنجیره\u200cای وجود دارد. یک مهاجم راه دور '
                                'می\u200cتواند با استفاده از گواهی برگ معتبر به\u200cعنوان مرجع گواهی (CA)، '
                                'گواهی\u200cهای نامعتبر صادر کند که تأیید را دور می\u200cزنند. (CVE-2015-1793)\n'
                                '\n'
                                '- آسیب\u200cپذیری دور زدن احراز هویت متقابل در libcurl به دلیل استفاده از اتصال احراز '
                                'هویت\u200cشده موجود هنگام انجام درخواست HTTP NTLM بدون احراز هویت بعدی وجود دارد. یک '
                                'مهاجم می\u200cتواند از این طریق مکانیزم\u200cهای احراز هویت را دور بزند. '
                                '(CVE-2015-3143)\n'
                                '\n'
                                '- آسیب\u200cپذیری انکار سرویس در libcurl به دلیل نقص در تابع sanitize_cookie_path() '
                                'هنگام مدیریت عنصر مسیر کوکی که از یک نقل قول دوتایی تشکیل شده است، وجود دارد. یک '
                                'مهاجم می\u200cتواند از این طریق برنامه را خراب کند. (CVE-2015-3145)\n'
                                '\n'
                                '- آسیب\u200cپذیری دور زدن احراز هویت متقابل در libcurl به دلیل نقص هنگام احراز هویت '
                                "درخواست با 'Negotiate' وجود دارد که می\u200cتواند باعث شود برنامه کل اتصال را "
                                'به\u200cعنوان احراز هویت\u200cشده در نظر بگیرد، نه فقط آن درخواست خاص. یک مهاجم '
                                'می\u200cتواند از این طریق مکانیزم\u200cهای احراز هویت را برای درخواست\u200cهای بعدی '
                                'دور بزند. (CVE-2015-3148)\n'
                                '\n'
                                '- آسیب\u200cپذیری مرد میانی، معروف به Logjam، به دلیل نقص در پروتکل SSL/TLS وجود '
                                'دارد. یک مهاجم راه دور می\u200cتواند از این نقص برای کاهش ارتباطات با استفاده از '
                                'تبادل کلید Diffie-Hellman موقتی به رمزنگاری صادراتی 512 بیتی استفاده کند. '
                                '(CVE-2015-4000)\n'
                                '\n'
                                '- نقصی در تابع multipart_buffer_headers() در rfc1867.c به دلیل مدیریت نادرست '
                                'multipart/form-data در درخواست\u200cهای HTTP وجود دارد. یک مهاجم راه دور '
                                'می\u200cتواند از این نقص برای مصرف منابع CPU استفاده کند و شرایط انکار سرویس ایجاد '
                                'کند. (CVE-2015-4024)\n'
                                '\n'
                                '- نقص نامشخصی وجود دارد که به مهاجم احراز هویت\u200cشده راه دور اجازه می\u200cدهد بر '
                                'محافظت و یکپارچگی تأثیر بگذارد. (CVE-2016-1993)\n'
                                '\n'
                                '- آسیب\u200cپذیری افشای اطلاعات نامشخصی وجود دارد که به مهاجم احراز هویت\u200cشده راه '
                                'دور اجازه می\u200cدهد به اطلاعات غیرمجاز دسترسی پیدا کند. (CVE-2016-1994)\n'
                                '\n'
                                '- آسیب\u200cپذیری اجرای کد از راه دور نامشخصی وجود دارد که به مهاجم راه دور بدون '
                                'احراز هویت اجازه می\u200cدهد کنترل کامل سیستم را به دست آورد. (CVE-2016-1995)\n'
                                '\n'
                                '- نقص نامشخصی وجود دارد که به مهاجم محلی اجازه می\u200cدهد بر محافظت و یکپارچگی تأثیر '
                                'بگذارد. (CVE-2016-1996)',
                 'solution': 'به HP System Management Homepage (SMH) نسخه 7.5.4 یا بالاتر ارتقا دهید.',
                 'severity': '4',
                 'see_also': 'http://www.nessus.org/u?d91095a9\nhttps://weakdh.org/'},
    '70118': {   'pluginName': 'HP System Management Homepage ginkgosnmp.inc Command Injection',
                 'cve': 'CVE-2013-3576',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی سرور '
                                'وب راه دور پیش از 7.2.2 است و بنابراین گزارش شده است که تحت تأثیر آسیب\u200cپذیری '
                                'تزریق دستور قرار دارد.\n'
                                '\n'
                                "خطای اعتبارسنجی ورودی در فایل 'ginkgosnmp.inc' در رابطه با آخرین بخش در مسیر URL "
                                "درخواست\u200cشده وجود دارد. این ورودی بعداً در فراخوانی 'exec' استفاده می\u200cشود و "
                                'می\u200cتواند به مهاجم احراز هویت\u200cشده اجازه دهد دستورات دلخواه را اجرا کند.',
                 'solution': 'به HP System Management Homepage نسخه 7.2.2 یا بالاتر ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?3dbce491\n'
                             'https://www.securityfocus.com/archive/1/528713/30/0/threaded'},
    '34477': {   'pluginName': 'MS08-067: Microsoft Windows Server Service Crafted RPC Request Handling Remote Code '
                               'Execution (958644) (ECLIPSEDWING) (uncredentialed check)',
                 'cve': 'CVE-2008-4250',
                 'description': "هاست ویندوز راه دور تحت تأثیر آسیب\u200cپذیری اجرای کد از راه دور در سرویس 'Server' "
                                'به دلیل مدیریت نادرست درخواست\u200cهای RPC قرار دارد. یک مهاجم راه دور بدون احراز '
                                'هویت می\u200cتواند با استفاده از یک درخواست RPC دستکاری\u200cشده، کد دلخواه را با '
                                "امتیازات 'System' اجرا کند.\n"
                                '\n'
                                'ECLIPSEDWING یکی از چندین آسیب\u200cپذیری و اکسپلویت گروه Equation است که در تاریخ '
                                '14/04/2017 توسط گروهی به نام Shadow Brokers افشا شد.',
                 'solution': 'مایکروسافت مجموعه\u200cای از وصله\u200cها را برای ویندوز 2000، XP، 2003، ویستا و 2008 '
                             'منتشر کرده است.',
                 'severity': '4',
                 'see_also': 'https://www.nessus.org/u?adf86aac'},
    '58811': {   'pluginName': 'HP System Management Homepage < 7.0 Multiple Vulnerabilities',
                 'cve': 'CVE-2009-0037, CVE-2010-0734, CVE-2010-1452, CVE-2010-1623, CVE-2010-2068, CVE-2010-2791, '
                        'CVE-2010-3436, CVE-2010-4409, CVE-2010-4645, CVE-2011-0014, CVE-2011-0195, CVE-2011-0419, '
                        'CVE-2011-1148, CVE-2011-1153, CVE-2011-1464, CVE-2011-1467, CVE-2011-1468, CVE-2011-1470, '
                        'CVE-2011-1471, CVE-2011-1928, CVE-2011-1938, CVE-2011-1945, CVE-2011-2192, CVE-2011-2202, '
                        'CVE-2011-2483, CVE-2011-3182, CVE-2011-3189, CVE-2011-3192, CVE-2011-3207, CVE-2011-3210, '
                        'CVE-2011-3267, CVE-2011-3268, CVE-2011-3348, CVE-2011-3368, CVE-2011-3639, CVE-2011-3846, '
                        'CVE-2012-0135, CVE-2012-1993',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی هاست '
                                'راه دور پیش از 7.0 است و بنابراین گزارش شده است که تحت تأثیر آسیب\u200cپذیری\u200cهای '
                                'زیر قرار دارد:\n'
                                '\n'
                                "- خطایی در تابع 'generate-id' در کتابخانه libxslt همراه وجود دارد که می\u200cتواند "
                                'افشای آدرس\u200cهای حافظه هیپ را امکان\u200cپذیر کند. (CVE-2011-0195)\n'
                                '\n'
                                '- خطای اعتبارسنجی ورودی نامشخص وجود دارد که می\u200cتواند حملات جعل درخواست '
                                'بین\u200cسایتی را امکان\u200cپذیر کند. (CVE-2011-3846)\n'
                                '\n'
                                '- خطاهای نامشخص می\u200cتوانند به مهاجمان اجازه دهند حملات انکار سرویس را از طریق '
                                'بردارهای نامشخص انجام دهند. (CVE-2012-0135، CVE-2012-1993)\n'
                                '\n'
                                '- نسخه همراه PHP شامل چندین آسیب\u200cپذیری است. (CVE-2010-3436، CVE-2010-4409، '
                                'CVE-2010-4645، CVE-2011-1148، CVE-2011-1153، CVE-2011-1464، CVE-2011-1467، '
                                'CVE-2011-1468، CVE-2011-1470، CVE-2011-1471، CVE-2011-1938، CVE-2011-2202، '
                                'CVE-2011-2483، CVE-2011-3182، CVE-2011-3189، CVE-2011-3267، CVE-2011-3268)\n'
                                '\n'
                                '- نسخه همراه آپاچی شامل چندین آسیب\u200cپذیری است. (CVE-2010-1452، CVE-2010-1623، '
                                'CVE-2010-2068، CVE-2010-2791، CVE-2011-0419، CVE-2011-1928، CVE-2011-3192، '
                                'CVE-2011-3348، CVE-2011-3368، CVE-2011-3639)\n'
                                '\n'
                                '- کتابخانه\u200cهای OpenSSL در چندین مؤلفه همراه شامل چندین آسیب\u200cپذیری هستند. '
                                '(CVE-2011-0014، CVE-2011-1468، CVE-2011-1945، CVE-2011-3207، CVE-2011-3210)\n'
                                '\n'
                                '- کتابخانه\u200cهای Curl در چندین مؤلفه همراه شامل چندین آسیب\u200cپذیری هستند. '
                                '(CVE-2009-0037، CVE-2010-0734، CVE-2011-2192)',
                 'solution': 'به HP System Management Homepage نسخه 7.0 یا بالاتر ارتقا دهید.',
                 'severity': '4',
                 'see_also': 'http://www.nessus.org/u?106ec533'},
    '66541': {   'pluginName': 'HP System Management Homepage < 7.2.0.14 iprange Parameter Code Execution',
                 'cve': '',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی سرور '
                                'وب راه دور پیش از 7.2.0.14 است و بنابراین گزارش شده است که تحت تأثیر آسیب\u200cپذیری '
                                "اجرای کد مرتبط با پارامتر 'iprange' در درخواست\u200cهای ارسالی به "
                                "'/proxy/DataValidation' قرار دارد.\n"
                                '\n'
                                'توجه داشته باشید که بهره\u200cبرداری موفقیت\u200cآمیز نیازمند فعال بودن دسترسی ناشناس '
                                'است.',
                 'solution': 'به HP System Management Homepage نسخه 7.2.0.14 یا بالاتر ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?f2db75ce'},
    '59851': {   'pluginName': 'HP System Management Homepage < 7.1.1 Multiple Vulnerabilities',
                 'cve': 'CVE-2011-1944, CVE-2011-2821, CVE-2011-2834, CVE-2011-3379, CVE-2011-3607, CVE-2011-4078, '
                        'CVE-2011-4108, CVE-2011-4153, CVE-2011-4317, CVE-2011-4415, CVE-2011-4576, CVE-2011-4577, '
                        'CVE-2011-4619, CVE-2011-4885, CVE-2012-0021, CVE-2012-0027, CVE-2012-0031, CVE-2012-0036, '
                        'CVE-2012-0053, CVE-2012-0057, CVE-2012-0830, CVE-2012-1165, CVE-2012-1823, CVE-2012-2012, '
                        'CVE-2012-2013, CVE-2012-2014, CVE-2012-2015, CVE-2012-2016',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی هاست '
                                'راه دور پیش از 7.1.1 است و بنابراین گزارش شده است که تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای زیر قرار دارد:\n'
                                '\n'
                                '- نسخه همراه کتابخانه libxml2 شامل چندین آسیب\u200cپذیری است. (CVE-2011-1944، '
                                'CVE-2011-2821، CVE-2011-2834)\n'
                                '\n'
                                '- نسخه همراه PHP شامل چندین آسیب\u200cپذیری است. (CVE-2011-3379، CVE-2011-4153، '
                                'CVE-2011-4885، CVE-2012-1823، CVE-2012-0057، CVE-2012-0830)\n'
                                '\n'
                                '- نسخه همراه سرور HTTP آپاچی شامل چندین آسیب\u200cپذیری است. (CVE-2011-3607، '
                                'CVE-2011-4317، CVE-2011-4415، CVE-2012-0021، CVE-2012-0031، CVE-2012-0053)\n'
                                '\n'
                                "- مشکلی در اسکریپت 'include/iniset.php' در نسخه وب\u200cمیل RoundCube تعبیه\u200cشده "
                                'وجود دارد که می\u200cتواند منجر به انکار سرویس شود. (CVE-2011-4078)\n'
                                '\n'
                                '- نسخه همراه OpenSSL شامل چندین آسیب\u200cپذیری است. (CVE-2011-4108، CVE-2011-4576، '
                                'CVE-2011-4577، CVE-2011-4619، CVE-2012-0027، CVE-2012-1165)\n'
                                '\n'
                                '- نسخه همراه curl و libcurl کاراکترهای ویژه را هنگام استخراج مسیر از URL به درستی در '
                                'نظر نمی\u200cگیرد. (CVE-2012-0036)\n'
                                '\n'
                                '- عدم وجود ویژگی autocomplete خاموش برای فیلدهای فرم نامشخص، دسترسی مهاجمان راه دور '
                                'را با بهره\u200cبرداری از ایستگاه کاری بدون نظارت آسان\u200cتر می\u200cکند. '
                                '(CVE-2012-2012)\n'
                                '\n'
                                '- آسیب\u200cپذیری نامشخصی وجود دارد که می\u200cتواند به مهاجم راه دور اجازه دهد شرایط '
                                'انکار سرویس ایجاد کند یا احتمالاً اطلاعات حساس را به دست آورد یا داده\u200cها را '
                                'تغییر دهد. (CVE-2012-2013)\n'
                                '\n'
                                '- آسیب\u200cپذیری نامشخصی مرتبط با اعتبارسنجی نادرست ورودی وجود دارد. '
                                '(CVE-2012-2014)\n'
                                '\n'
                                '- آسیب\u200cپذیری نامشخصی به کاربران راه دور بدون احراز هویت اجازه می\u200cدهد '
                                'امتیازات کسب کنند و اطلاعات حساس را به دست آورند. (CVE-2012-2015)\n'
                                '\n'
                                '- آسیب\u200cپذیری نامشخصی به کاربران محلی اجازه می\u200cدهد از طریق بردارهای ناشناخته '
                                'اطلاعات حساس را به دست آورند. (CVE-2012-2016)',
                 'solution': 'به HP System Management Homepage نسخه 7.1.1 یا بالاتر ارتقا دهید.',
                 'severity': '4',
                 'see_also': 'http://www.nessus.org/u?d07467b6\n'
                             'https://www.securityfocus.com/archive/1/523320/30/0/threaded'},
    '90251': {   'pluginName': 'HP System Management Homepage < 7.2.6 Multiple Vulnerabilities (FREAK)',
                 'cve': 'CVE-2014-0015, CVE-2014-0138, CVE-2014-0139, CVE-2014-2522, CVE-2014-2641, CVE-2014-3569, '
                        'CVE-2014-3570, CVE-2014-3571, CVE-2014-3572, CVE-2014-8275, CVE-2015-0204, CVE-2015-0205, '
                        'CVE-2015-0206, CVE-2015-0207, CVE-2015-0208, CVE-2015-0209, CVE-2015-0285, CVE-2015-0286, '
                        'CVE-2015-0287, CVE-2015-0288, CVE-2015-0289, CVE-2015-0290, CVE-2015-0291, CVE-2015-0292, '
                        'CVE-2015-0293, CVE-2015-1788, CVE-2015-1790, CVE-2015-1791, CVE-2015-1792, CVE-2015-3143, '
                        'CVE-2015-3145, CVE-2015-3148',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی سرور '
                                'وب راه دور پیش از 7.2.6 است. بنابراین، تحت تأثیر چندین آسیب\u200cپذیری، از جمله '
                                'آسیب\u200cپذیری\u200cهای اجرای کد از راه دور، در چندین مؤلفه و کتابخانه\u200cهای شخص '
                                'ثالث قرار دارد:\n'
                                '\n'
                                '- HP SMH (XSRF)\n'
                                '- libcurl\n'
                                '- OpenSSL',
                 'solution': 'به HP System Management Homepage (SMH) نسخه 7.2.6 یا بالاتر ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'http://www.nessus.org/u?5bc0a4e1\n'
                             'https://www.openssl.org/news/secadv/20150108.txt\n'
                             'https://www.smacktls.com/#freak\n'
                             'https://www.openssl.org/news/secadv/20150319.txt'},
    '69020': {   'pluginName': 'HP System Management Homepage < 7.2.1.0 Multiple Vulnerabilities (BEAST)',
                 'cve': 'CVE-2011-3389, CVE-2012-0883, CVE-2012-2110, CVE-2012-2311, CVE-2012-2329, CVE-2012-2335, '
                        'CVE-2012-2336, CVE-2012-5217, CVE-2013-2355, CVE-2013-2356, CVE-2013-2357, CVE-2013-2358, '
                        'CVE-2013-2359, CVE-2013-2360, CVE-2013-2361, CVE-2013-2362, CVE-2013-2363, CVE-2013-2364, '
                        'CVE-2013-4821',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی سرور '
                                'وب راه دور پیش از 7.2.1.0 است. بنابراین، تحت تأثیر آسیب\u200cپذیری\u200cهای زیر قرار '
                                'دارد:\n'
                                '\n'
                                '- آسیب\u200cپذیری افشای اطلاعات، معروف به BEAST، در پروتکل\u200cهای SSL 3.0 و TLS 1.0 '
                                'به دلیل نقص در نحوه انتخاب بردار اولیه (IV) هنگام کار در حالت\u200cهای زنجیره بلوک '
                                'رمز (CBC) وجود دارد. یک مهاجم مرد میانی می\u200cتواند با استفاده از حمله انتخاب مرزی '
                                'بلوکی (BCBA) در جلسه HTTPS، همراه با کد جاوااسکریپت که از API WebSocket HTML5، API '
                                'Java URLConnection یا API Silverlight WebClient استفاده می\u200cکند، داده\u200cهای '
                                'هدر HTTP متنی را به دست آورد. (CVE-2011-3389)\n'
                                '\n'
                                "- ابزار 'apachectl' می\u200cتواند نام دایرکتوری با طول صفر را در LD_LIBRARY_PATH از "
                                "طریق فایل 'envvars' دریافت کند. یک مهاجم محلی با دسترسی به این ابزار می\u200cتواند از "
                                'این طریق یک شیء مشترک پویا (DSO) مخرب را بارگذاری کند و منجر به اجرای کد دلخواه شود. '
                                '(CVE-2012-0883)\n'
                                '\n'
                                '- خطاهای نامشخص متعدد می\u200cتوانند حملات انکار سرویس از راه دور را امکان\u200cپذیر '
                                'کنند. (CVE-2012-2110، CVE-2012-2329، CVE-2012-2336، CVE-2013-2357، CVE-2013-2358، '
                                'CVE-2013-2359، CVE-2013-2360)\n'
                                '\n'
                                '- اصلاح برای CVE-2012-1823 مشکل پارامتر پرس\u200cوجو CGI را به\u200cطور کامل برطرف '
                                'نمی\u200cکند. افشای کد منبع PHP و اجرای کد همچنان ممکن است. توجه داشته باشید که این '
                                'آسیب\u200cپذیری تنها زمانی قابل بهره\u200cبرداری است که PHP در پیکربندی\u200cهای '
                                "مبتنی بر CGI استفاده شود. آپاچی با 'mod_php' پیکربندی قابل بهره\u200cبرداری نیست. "
                                '(CVE-2012-2311، CVE-2012-2335)\n'
                                '\n'
                                '- خطاهای نامشخص وجود دارند که می\u200cتوانند دسترسی غیرمجاز را امکان\u200cپذیر کنند. '
                                '(CVE-2012-5217، CVE-2013-2355)\n'
                                '\n'
                                '- خطاهای نامشخص وجود دارند که می\u200cتوانند افشای اطلاعات حساس را امکان\u200cپذیر '
                                'کنند. (CVE-2013-2356، CVE-2013-2363)\n'
                                '\n'
                                '- خطای نامشخصی وجود دارد که می\u200cتواند حملات اسکریپت\u200cنویسی بین\u200cسایتی را '
                                'امکان\u200cپذیر کند. (CVE-2013-2361)\n'
                                '\n'
                                '- خطاهای نامشخص وجود دارند که می\u200cتوانند به مهاجم محلی اجازه دهند شرایط انکار '
                                'سرویس ایجاد کند. (CVE-2013-2362، CVE-2013-2364)\n'
                                '\n'
                                '- آسیب\u200cپذیری هنوز مشخص\u200cنشده\u200cای وجود دارد که می\u200cتواند شرایط انکار '
                                'سرویس ایجاد کند. (CVE-2013-4821)',
                 'solution': 'به HP System Management Homepage نسخه 7.2.1.0 یا بالاتر ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'https://www.zerodayinitiative.com/advisories/ZDI-13-204/\n'
                             'http://www.nessus.org/u?2031110c\n'
                             'https://www.securityfocus.com/archive/1/528723/30/0/threaded\n'
                             'https://www.imperialviolet.org/2011/09/23/chromeandbeast.html\n'
                             'https://www.openssl.org/~bodo/tls-cbc.txt'},
    '35362': {   'pluginName': 'MS09-001: Microsoft Windows SMB Vulnerabilities Remote Code Execution (958687) '
                               '(uncredentialed check)',
                 'cve': 'CVE-2008-4834, CVE-2008-4835, CVE-2008-4114',
                 'description': 'هاست راه دور تحت تأثیر آسیب\u200cپذیری خرابی حافظه در SMB قرار دارد که ممکن است به '
                                'مهاجم اجازه دهد کد دلخواه را اجرا کند یا انکار سرویس را علیه هاست راه دور انجام دهد.',
                 'solution': 'مایکروسافت مجموعه\u200cای از وصله\u200cها را برای ویندوز 2000، XP، 2003، ویستا و 2008 '
                             'منتشر کرده است.',
                 'severity': '4',
                 'see_also': 'http://www.microsoft.com/technet/security/bulletin/ms09-001.mspx'},
    '73182': {   'pluginName': 'Microsoft Windows XP Unsupported Installation Detection',
                 'cve': '',
                 'description': 'هاست راه دور در حال اجرای مایکروسافت ویندوز XP است. پشتیبانی از این سیستم\u200cعامل '
                                'توسط مایکروسافت در تاریخ 8 آوریل 2014 پایان یافت.\n'
                                '\n'
                                'عدم پشتیبانی به این معناست که هیچ وصله امنیتی جدیدی برای محصول توسط فروشنده منتشر '
                                'نخواهد شد. در نتیجه، به احتمال زیاد حاوی آسیب\u200cپذیری\u200cهای امنیتی است. علاوه '
                                'بر این، مایکروسافت به احتمال زیاد گزارش\u200cهای آسیب\u200cپذیری\u200cها را بررسی یا '
                                'تأیید نخواهد کرد.',
                 'solution': 'به نسخه\u200cای از ویندوز که در حال حاضر پشتیبانی می\u200cشود ارتقا دهید.',
                 'severity': '4',
                 'see_also': 'http://www.nessus.org/u?2f80aef2\n'
                             'http://www.nessus.org/u?321523eb\n'
                             'https://blogs.technet.microsoft.com/filecab/2016/09/16/stop-using-smb1/\n'
                             'http://www.nessus.org/u?8dcab5e4'},
    '184810': {   'pluginName': 'QNAP QTS Command Injection (QSA-23-35)',
                  'cve': 'CVE-2023-23369',
                  'description': 'نسخه QNAP QTS نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری ارجاع\u200cشده '
                                 'در مشاوره QSA-23-35 قرار دارد.\n'
                                 '\n'
                                 '- آسیب\u200cپذیری تزریق دستور سیستم\u200cعامل گزارش شده است که چندین نسخه '
                                 'سیستم\u200cعامل QNAP را تحت تأثیر قرار می\u200cدهد. در صورت بهره\u200cبرداری، این '
                                 'آسیب\u200cپذیری می\u200cتواند به کاربران اجازه دهد دستورات را از طریق شبکه اجرا '
                                 'کنند. ما این آسیب\u200cپذیری را در نسخه\u200cهای زیر برطرف کرده\u200cایم: Multimedia '
                                 'Console 2.1.2 (04/05/2023) و بالاتر، Multimedia Console 1.4.8 (05/05/2023) و بالاتر، '
                                 'QTS 5.1.0.2399 ساخت 20230515 و بالاتر، QTS 4.3.6.2441 ساخت 20230621 و بالاتر، QTS '
                                 '4.3.4.2451 ساخت 20230621 و بالاتر، QTS 4.3.3.2420 ساخت 20230621 و بالاتر، QTS 4.2.6 '
                                 'ساخت 20230621 و بالاتر، افزونه Media Streaming 500.1.1.2 (12/06/2023) و بالاتر، '
                                 'افزونه Media Streaming 500.0.0.11 (16/06/2023) و بالاتر (CVE-2023-23369)\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-35 را اعمال کنید.',
                  'severity': '4',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-35'},
    '161596': {   'pluginName': 'QNAP QTS Multiple Vulnerabilities in File Station (QSA-20-01)',
                  'cve': 'CVE-2018-19943, CVE-2018-19949, CVE-2018-19953',
                  'description': 'نسخه QNAP QTS نصب\u200cشده روی هاست راه دور تحت تأثیر چندین آسیب\u200cپذیری قرار '
                                 'دارد، به شرح زیر:\n'
                                 '\n'
                                 '- آسیب\u200cپذیری که به مهاجمان راه دور اجازه می\u200cدهد دستورات دلخواه را اجرا '
                                 'کنند. (CVE-2018-19949)\n'
                                 '\n'
                                 '- دو آسیب\u200cپذیری اسکریپت\u200cنویسی بین\u200cسایتی (XSS) که به مهاجمان راه دور '
                                 'اجازه می\u200cدهند کد مخرب تزریق کنند. (CVE-2018-19943، CVE-2018-19953)\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این بررسی را انجام نداده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به نسخه ثابت\u200cشده ارجاع\u200cشده در مشاوره QSA-20-01 ارتقا دهید.',
                  'severity': '4',
                  'see_also': 'https://www.qnap.com/en/security/advisory/qsa-20-01'},
    '159895': {   'pluginName': 'QNAP QTS / QuTS hero Command Injection (QSA-21-05)',
                  'cve': 'CVE-2020-2509',
                  'description': 'نسخه QNAP QTS یا QuTS hero روی هاست راه دور تحت تأثیر آسیب\u200cپذیری تزریق دستور '
                                 'است. در صورت بهره\u200cبرداری، این آسیب\u200cپذیری به مهاجمان اجازه می\u200cدهد '
                                 'دستورات دلخواه را در برنامه\u200cای به خطر افتاده اجرا کنند.\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این بررسی را نداشته و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راهکار را اعمال کرده و به نسخه ثابت\u200cشده ارجاع\u200cشده در مشاوره QSA-21-05 ارتقا '
                              'دهید.',
                  'severity': '4',
                  'see_also': 'https://www.qnap.com/en/security-advisory/qsa-21-05'},
    '99130': {   'pluginName': 'ESXi 6.0 U1 < Build 5251621 / 6.0 U2 < Build 5251623 / 6.0 U3 < Build 5224934 Multiple '
                               'Vulnerabilities (VMSA-2017-0006) (remote check)',
                 'cve': 'CVE-2017-4903, CVE-2017-4904, CVE-2017-4905',
                 'description': 'نسخه هاست VMware ESXi 6.۰ راه دور، نسخه ۶.۰ U1 پیش از ساخت ۵۲۵۱۶۲۱، ۶.۰ U2 پیش از '
                                'ساخت ۵۲۵۱۶۲۳، یا ۶.۰ U3 پیش از ساخت ۵۲۲۴۹۳۴ است. بنابراین، تحت تأثیر چندین '
                                'آسیب\u200cپذیری قرار دارد:\n'
                                '\n'
                                '- نقص در مقداردهی اولیه حافظه پشته وجود دارد که به مهاجم روی مهمان اجازه می\u200cدهد '
                                'کد دلخواه را روی هاست اجرا کند. (CVE-۲۰۱۷-۴۹۰۳)\n'
                                '\n'
                                '- نقص نامشخصی در مقداردهی اولیه حافظه وجود دارد که به مهاجم روی مهمان اجازه '
                                'می\u200cدهد کد دلخواه را روی هاست اجرا کند. (CVE-۲۰۱۷-۴۹۰۴)\n'
                                '\n'
                                '- نقص نامشخصی در مقداردهی اولیه حافظه وجود دارد که افشای اطلاعات حساس را '
                                'امکان\u200cپذیر می\u200cکند. (CVE-۲۰۱۷-۴۹۰۵)',
                 'solution': 'وصله ESXi600-201703401-SG، ESXi600-201703002 یا ESXi600-207003 را طبق مشاوره فروشنده '
                             'اعمال کنید.',
                 'severity': '3',
                 'see_also': 'https://www.vmware.com/security/advisories/VMSA-2017-0006.html\n'
                             'http://www.nessus.org/u?29e8975b\n'
                             'http://www.nessus.org/u?0ac633b1'},
    '102698': {   'pluginName': 'ESXi 6.0 < Build 5485776\nMultiple Vulnerabilities (VMSA-2017-0015)\n(remote check)',
                  'cve': 'CVE-2016-2183, CVE-2016-7055, CVE-2016-1000110, CVE-2017-3730, CVE-2017-3731, CVE-2017-3732, '
                         'CVE-2017-4925',
                  'description': 'نسخه هاست VMware ESXi 6.۰ راه دور پیش از ساخت ۵۲۲۴۵۲۹ است. بنابراین، تحت تأثیر چندین '
                                 'آسیب\u200cپذیری در ابزارهای VMware و بسته\u200cهای همراه شده OpenSSL و Python، و '
                                 'همچنین آسیب\u200cپذیری ارجاع به نوی اشاره\u200cگر NULL مرتبط با مدیریت '
                                 'درخواست\u200cهای RPC قرار دارد که می\u200cتواند به مهاجم اجازه دهد یک ماشین مجازی را '
                                 'خراب کند.',
                  'solution': 'وصله ESXi600-201706101-SG را طبق مشاوره فروشنده اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2017-0015.html\n'
                              'http://www.nessus.org/u?e03fa029'},
    '111759': {   'pluginName': 'ESXi 5.5 / 6.0 / 6.5 / 6.7 Speculative Execution Side Channel Vulnerability '
                                '(Foreshadow) (VMSA-2018-0020) (remote check)',
                  'cve': 'CVE-2018-3646',
                  'description': 'هاست VMware ESXi راه دور نسخه ۵.۵، ۶.۰، ۶.۵ یا ۶.۷ است و فاقد یک وصله امنیتی است. '
                                 'بنابراین، آسیب\u200cپذیر در برابر حمله کانال جانبی اجرای فرضی، معروف به L1 Terminal '
                                 'Fault (L1TF است. مهاجمی که با موفقیت از L1TF بهره\u200cبرداری کند، ممکن است بتواند '
                                 'داده\u200cهای ممتاز را در مرزهای اعتماد بخواند.',
                  'solution': 'وصله مناسب را طبق ارجاع در مشاوره فروشنده اعمال کنید.',
                  'severity': '2',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2018-0020.html\n'
                              'https://foreshadowattack.eu/'},
    '118466': {   'pluginName': 'ESXi 6.0 / 6.۱ / 7.0 Out-of-Bounds Read Vulnerability (VMSA-2018-0026)\n'
                                '(Remote Check)',
                  'cve': 'CVE-2018-6974',
                  'description': 'هاست VMware ESXi راه دور نسخه ۶.۰، ۶.۵ یا ۶.۰ است و فاقد یک وصله امنیتی است. '
                                 'بنابراین، تحت تأثیر آسیب\u200cپذیری خواندن خارج از محدوده در دستگاه\u200cهای SVGA '
                                 'قرار دارد. مهاجمی با دسترسی به سیستم مهمان ممکن است با بهره\u200cگیری از این '
                                 'آسیب\u200cپذیری، بتواند کد را روی هاست اجرا کند.',
                  'severity': '3',
                  'solution': 'وصله مناسب را طبق ارجاع در مشاوره فروشنده اعمال کنید.',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2018-0026.html'},
    '105486': {   'pluginName': 'ESXi 5.5 / 6.0 / 0.6.5 / 6.7 Multiple Vulnerabilities (VMSA-2017-0021) '
                                '(VMSA-2018-0002) (Spectre) (remote check)',
                  'cve': 'CVE-2017-4940, CVE-2017-4941, CVE-2017-5715, CVE-2017-5753',
                  'description': 'هاست VMware ESXi راه دور نسخه ۵.۵، ۶.۰ یا ۵/0 است و فاقد یک وصله امنیتی است. '
                                 'بنابراین، تحت تأثیر چندین آسیب\u200cپذیری قرار دارد که می\u200cتواند اجرای کد را در '
                                 'یک ماشین مجازی از طریق جلسه VNC احراز هویت\u200cشده و همچنین افشای اطلاعات از یک '
                                 'ماشین مجازی به ماشین مجازی دیگر روی همان هاست را امکان\u200cپذیر کند.',
                  'solution': 'وصله مناسب را طبق ارجاع در مشاوره فروشنده اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2017-0021.html\n'
                              'https://www.talosintelligence.com/vulnerability_reports/TALOS-2017-0369\n'
                              'https://www.vmware.com/security/advisories/VMSA-2018-0002.html\n'
                              'https://meltdownattack.com/'},
    '118885': {   'pluginName': 'ESXi 6.0 / 6.5 / 6.7 Multiple Vulnerabilities (VMSA-2018-0027) (Remote Check)',
                  'cve': 'CVE-2018-6981, CVE-2018-6982',
                  'description': 'هاست VMware ESXi راه دور نسخه ۶.۰، ۶.۵ یا ۶.۷ است و فاقد یک وصله امنیتی است. '
                                 'بنابراین، تحت تأثیر چندین آسیب\u200cپذیری قرار دارد. بهره\u200cگیری از '
                                 'شدید\u200cترین این آسیب\u200cپذیری\u200cها می\u200cتواند به مهاجم اجازه دهد کد '
                                 'دلخواه را با سطح دسترسی کاربر غیرممتاز در سیستم مهمان روی هاست اجرا کند.\n'
                                 '\n'
                                 'توجه داشته باشید: CVE-2018-6982 تنها به نصب\u200cهای ESXi 6.۵ و ۶.۷ اعمال '
                                 'می\u200cشود.\n'
                                 ' نصب\u200cهای ESXi 6.6 تحت تأثیر قرار نمی\u200cگیرند.',
                  'solution': 'وصله مناسب را طبق ارجاع در مشاوره فروشنده اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2018-0027.html'},
    '123518': {   'pluginName': 'ESXi 6.0 / 6.5 / 6.7 Multiple Vulnerabilities (VMSA-2019-0005) (Remote Check)',
                  'cve': 'CVE-2019-5518, CVE-2019-5519',
                  'description': 'هاست VMware ESXi راه دور نسخه ۶.۰، ۶.۵ یا ۶.۷ است و فاقد یک وصله امنیتی است. '
                                 'بنابراین، تحت تأثیر چندین آسیب\u200cپذیری قرار دارد، شامل:\n'
                                 '\n'
                                 '- آسیب\u200cپذیری خواندن/نوشتن خارج از محدوده و آسیب\u200cپذیری زمان بررسی زمان '
                                 'استفاده (TOCTOU) در کنترلر USB مجازی ۱.۱ UHCI (Universal Host Controller Interface). '
                                 'بهره\u200cبرداری از این مسائل نیازمند دسترسی مهاجم به یک ماشین مجازی با کنترلر USB '
                                 'مجازی است. این مسائل ممکن است به مهمان اجازه دهد کد را روی هاست اجرا کند. '
                                 '(CVE-2019-5518, CVE-2019-5519)',
                  'solution': 'وصله مناسب را طبق ارجاع در مشاوره فروشنده اعمال کنید.',
                  'severity': '2',
                  'see_also': 'https://www.vmware.com/security/advisories/VMSA-2019-0005.html'},
    '10547': {   'pluginName': 'Microsoft Windows LAN Manager SNMP LanMan Services Disclosure',
                 'cve': 'CVE-1999-0499',
                 'description': 'امکان گرفتن لیست خدمات LanMan روی هاست راه دور با ارسال درخواست\u200cهای SNMP با OID '
                                '10547.1.1 وجود دارد.\n'
                                '\n'
                                'مهاجم ممکن است از این اطلاعات برای کسب دانش بیشتر درباره هاست هدف استفاده کند.',
                 'solution': 'اگر از سرویس SNMP استفاده نمی\u200cکنید، آن را روی هاست راه دور غیرفعال کنید یا '
                             'بسته\u200cهای UDP ورودی به این پورت را فیلتر کنید.',
                 'severity': '1',
                 'see_also': ''},
    '10546': {   'pluginName': 'Microsoft Windows LAN Manager SNMP LanMan Users Disclosure',
                 'cve': 'CVE-1999-0499',
                 'description': 'امکان گرفتن لیست کاربران LanMan روی هاست راه دور با ارسال درخواست\u200cهای SNMP با '
                                'OID 10546-001 وجود دارد.\n'
                                '\n'
                                'مهاجم ممکن است از این اطلاعات برای کسب دانش بیشتر درباره هاست هدف استفاده کند.',
                 'solution': 'اگر از سرویس SNMP استفاده نمی\u200cکنید، آن را روی هاست راه دور غیرفعال کنید یا '
                             'بسته\u200cهای UDP ورودی به این پورت را فیلتر کنید.',
                 'severity': '2',
                 'see_also': ''},
    '10548': {   'pluginName': 'Microsoft Windows LAN Manager SNMP LanMan Shares Disclosure',
                 'cve': 'CVE-1999-0499',
                 'description': 'امکان دریافت لیست اشتراک\u200cهای LanMan روی هاست راه دور با ارسال درخواست\u200cهای '
                                'SNMP با OID 1.3.6.1.4.1.77.1.2.27.1.1 وجود دارد.\n'
                                '\n'
                                'مهاجم ممکن است از این اطلاعات برای کسب دانش بیشتر درباره هاست هدف استفاده کند.',
                 'solution': 'اگر از سرویس SNMP استفاده نمی\u200cکنید، آن را روی هاست راه دور غیرفعال کنید یا '
                             'بسته\u200cهای UDP ورودی به این پورت را فیلتر کنید.',
                 'severity': '2',
                 'see_also': ''},
    '122927': {   'pluginName': 'Windows Deployment Services TFTP Server Remote Code Execution Vulnerability',
                  'cve': 'CVE-2019-0603',
                  'description': 'آسیب\u200cپذیری اجرای کد از راه دور در نحوه مدیریت اشیاء در حافظه توسط سرور TFTP '
                                 'سرویس\u200cهای استقرار ویندوز وجود دارد. یک مهاجم راه دور می\u200cتواند با استفاده '
                                 'از یک درخواست دستکاری\u200cشده، کد دلخواه را با امتیازات بالا روی سیستم هدف اجرا '
                                 'کند.',
                  'solution': 'به\u200cروزرسانی\u200cهای امنیتی مناسب ذکرشده در لینک See Also را نصب کنید.',
                  'severity': '3',
                  'see_also': 'http://www.nessus.org/u?ae99134e'},
    '190681': {   'pluginName': 'QNAP QTS Vulnerability in QTS (QSA-24-01)',
                  'cve': 'CVE-2023-32967',
                  'description': 'نسخه QNAP QTS نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری ارجاع\u200cشده '
                                 'در مشاوره QSA-24-01 قرار دارد.\n'
                                 '\n'
                                 '- آسیب\u200cپذیری احراز هویت نادرست گزارش شده است که چندین نسخه سیستم\u200cعامل QNAP '
                                 'را تحت تأثیر قرار می\u200cدهد. در صورت بهره\u200cبرداری، این آسیب\u200cپذیری '
                                 'می\u200cتواند به کاربران احراز هویت\u200cشده اجازه دهد محدودیت\u200cهای دسترسی مورد '
                                 'نظر را از طریق شبکه دور بزنند.\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-24-01 را اعمال کنید.',
                  'severity': '2',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-24-01'},
    '190550': {   'pluginName': 'QNAP QTS / QuTS hero Vulnerability in QTS, QuTS hero (QSA-23-30)',
                  'cve': 'CVE-2023-39297',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'ارجاع\u200cشده در مشاوره QSA-23-30 قرار دارد.\n'
                                 '\n'
                                 '- آسیب\u200cپذیری تزریق دستور سیستم\u200cعامل گزارش شده است که چندین نسخه '
                                 'سیستم\u200cعامل QNAP را تحت تأثیر قرار می\u200cدهد. در صورت بهره\u200cبرداری، این '
                                 'آسیب\u200cپذیری می\u200cتواند به کاربران احراز هویت\u200cشده اجازه دهد دستورات را از '
                                 'طریق شبکه اجرا کنند.\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-30 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-30'},
    '190552': {   'pluginName': 'QNAP QTS / QuTS hero Vulnerability in QTS, QuTS hero (QSA-23-47)',
                  'cve': 'CVE-2023-45025',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر آسیب\u200cپذیری '
                                 'ارجاع\u200cشده در مشاوره QSA-23-47 قرار دارد.\n'
                                 '\n'
                                 '- آسیب\u200cپذیری تزریق دستور سیستم\u200cعامل گزارش شده است که چندین نسخه '
                                 'سیستم\u200cعامل QNAP را تحت تأثیر قرار می\u200cدهد. در صورت بهره\u200cبرداری، این '
                                 'آسیب\u200cپذیری می\u200cتواند به کاربران اجازه دهد دستورات را از طریق شبکه اجرا '
                                 'کنند.\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکل را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-23-47 را اعمال کنید.',
                  'severity': '4',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-23-47'},
    '190361': {   'pluginName': 'QNAP QTS / QuTS hero Multiple Vulnerabilities in QTS, QuTS hero, and QuTScloud '
                                '(QSA-24-05)',
                  'cve': 'CVE-2023-47567, CVE-2023-47568',
                  'description': 'نسخه QNAP QTS / QuTS hero نصب\u200cشده روی هاست راه دور تحت تأثیر چندین '
                                 'آسیب\u200cپذیری ارجاع\u200cشده در مشاوره QSA-24-05 قرار دارد.\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'راه\u200cحل ارجاع\u200cشده در مشاوره QSA-24-05 را اعمال کنید.',
                  'severity': '3',
                  'see_also': 'https://www.qnap.com/en/security-advisory/QSA-24-05'},
    '142742': {   'pluginName': 'Adobe Connect < 11.0.5 XSS (APSB20-69)',
                  'cve': 'CVE-2020-24442, CVE-2020-24443',
                  'description': 'نسخه Adobe Connect در حال اجرا روی هاست راه دور پیش از 11.0.5 است. بنابراین، تحت '
                                 'تأثیر چندین آسیب\u200cپذیری اسکریپت\u200cنویسی بین\u200cسایتی (XSS) به دلیل '
                                 'اعتبارسنجی نادرست ورودی ارائه\u200cشده توسط کاربر قبل از بازگشت به کاربران قرار '
                                 'دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با متقاعد کردن کاربر به کلیک '
                                 'روی یک URL دستکاری\u200cشده، از این آسیب\u200cپذیری\u200cها بهره\u200cبرداری کند تا '
                                 'کد اسکریپت دلخواه را در جلسه مرورگر کاربر اجرا کند.\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به Adobe Connect نسخه 11.0.5 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'https://helpx.adobe.com/security/products/connect/apsb20-69.html'},
    '147419': {   'pluginName': 'Adobe Connect <= 11.0.5 Multiple Vulnerabilities (APSB21-19)',
                  'cve': 'CVE-2021-21079, CVE-2021-21080, CVE-2021-21081, CVE-2021-21085',
                  'description': 'نسخه Adobe Connect در حال اجرا روی هاست راه دور 11.0.5 یا قدیمی\u200cتر است. '
                                 'بنابراین، تحت تأثیر چندین آسیب\u200cپذیری قرار دارد، از جمله:\n'
                                 '\n'
                                 '- چندین آسیب\u200cپذیری اسکریپت\u200cنویسی بین\u200cسایتی بازتابی به دلیل اعتبارسنجی '
                                 'نادرست ورودی ارائه\u200cشده توسط کاربر قبل از بازگشت به کاربران. یک مهاجم راه دور '
                                 'می\u200cتواند با متقاعد کردن کاربر به کلیک روی یک URL دستکاری\u200cشده، از این '
                                 'آسیب\u200cپذیری\u200cها بهره\u200cبرداری کند تا کد اسکریپت دلخواه را در جلسه مرورگر '
                                 'کاربر اجرا کند. (CVE-2021-21079، CVE-2021-21080، CVE-2021-21081)\n'
                                 '\n'
                                 '- آسیب\u200cپذیری اجرای کد دلخواه به دلیل اعتبارسنجی نادرست ورودی. (CVE-2021-21085)\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به Adobe Connect نسخه 11.2 یا بالاتر ارتقا دهید.',
                  'severity': '3',
                  'see_also': 'https://helpx.adobe.com/security/products/connect/apsb21-19.html'},
    '150440': {   'pluginName': 'Adobe Connect <11.2.2 Privilege Escalation (APSB21-36)',
                  'cve': 'CVE-2021-28579',
                  'description': 'نسخه Adobe Connect در حال اجرا روی هاست راه دور 11.2.1 یا قدیمی\u200cتر است. '
                                 'بنابراین، تحت تأثیر آسیب\u200cپذیری ارتقای امتیاز قرار دارد. این آسیب\u200cپذیری به '
                                 'دلیل محدودیت\u200cهای دسترسی نادرست وجود دارد. یک مهاجم راه دور می\u200cتواند '
                                 'محدودیت\u200cهای امنیتی پیاده\u200cسازی\u200cشده را دور بزند و دسترسی غیرمجاز به '
                                 'برنامه به دست آورد.\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به Adobe Connect نسخه 11.2.2 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'https://helpx.adobe.com/security/products/connect/apsb21-36.html'},
    '152487': {   'pluginName': 'Adobe Connect < 11.2.3 Privilege Escalation (APSB21-66)',
                  'cve': 'CVE-2021-36061, CVE-2021-36062, CVE-2021-36063',
                  'description': 'نسخه Adobe Connect در حال اجرا روی هاست راه دور 11.2.2 یا قدیمی\u200cتر است. '
                                 'بنابراین، تحت تأثیر چندین آسیب\u200cپذیری قرار دارد:\n'
                                 '\n'
                                 '- نقض اصول طراحی امن، منجر به دور زدن ویژگی امنیتی شده است. (CVE-2021-36061)\n'
                                 '\n'
                                 '- اسکریپت\u200cنویسی بین\u200cسایتی (XSS بازتابی)، منجر به اجرای کد دلخواه شده است. '
                                 '(CVE-2021-36062, CVE-2021-36063)\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به Adobe Connect نسخه 11.2.3 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'https://helpx.adobe.com/security/products/connect/apsb21-66.html'},
    '154144': {   'pluginName': 'Adobe Connect < 11.2.3 Multiple Vulnerabilities (APSB21-91)',
                  'cve': 'CVE-2021-40719, CVE-2021-40721',
                  'description': 'نسخه Adobe Connect در حال اجرا روی هاست راه دور 11.2.2 یا قدیمی\u200cتر است. '
                                 'بنابراین، تحت تأثیر چندین آسیب\u200cپذیری قرار دارد:\n'
                                 '\n'
                                 '- آسیب\u200cپذیری ناامن در سریال\u200cسازی در Adobe Connect وجود دارد. یک مهاجم راه '
                                 'دور بدون احراز هویت می\u200cتواند از این آسیب\u200cپذیری برای اجرای کد دلخواه روی '
                                 'هاست هدف بهره\u200cبرداری کند. (CVE-2021-40719)\n'
                                 '\n'
                                 '- آسیب\u200cپذیری اسکریپت\u200cنویسی بین\u200cسایتی (XSS) بازتابی در Adobe Connect '
                                 'به دلیل اعتبارسنجی نادرست ورودی ارائه\u200cشده توسط کاربر قبل از بازگشت به کاربران '
                                 'وجود دارد. یک مهاجم راه دور بدون احراز هویت می\u200cتواند با متقاعد کردن کاربر به '
                                 'کلیک روی یک URL دستکاری\u200cشده، از این آسیب\u200cپذیری بهره\u200cبرداری کند تا کد '
                                 'اسکریپت دلخواه را در جلسه مرورگر کاربر اجرا کند. (CVE-2021-40721)\n'
                                 '\n'
                                 'توجه داشته باشید که Nessus این مشکلات را تست نکرده و تنها به شماره نسخه '
                                 'خودگزارش\u200cشده برنامه وابسته است.',
                  'solution': 'به Adobe Connect نسخه 11.2.3 یا بالاتر ارتقا دهید.',
                  'severity': '2',
                  'see_also': 'https://helpx.adobe.com/security/products/connect/apsb21-91.html'},
    '51892': {   'pluginName': 'OpenSSL SSL_OP_NETSCAPE_REUSE_CIPHER_CHANGE_BUG Session Resume Ciphersuite Downgrade '
                               'Issue',
                 'cve': 'CVE-2010-4180',
                 'description': 'نسخه OpenSSL روی هاست راه دور نشان داده شده است که اجازه از سرگیری جلسه با رمزنگاری '
                                'ضعیف\u200cتر از آنچه در زمان شروع جلسه استفاده شده بود را می\u200cدهد. این بدان '
                                'معناست که یک مهاجم که شروع یک اتصال SSL را مشاهده کند (به عنوان مثال، با جاسوسی)، '
                                'می\u200cتواند حافظه نهان جلسه OpenSSL را دستکاری کند تا از سرگیری\u200cهای بعدی آن '
                                'جلسه از رمزنگاری ضعیف\u200cتر انتخاب\u200cشده توسط مهاجم استفاده کند.\n'
                                '\n'
                                'توجه داشته باشید که سایر پیاده\u200cسازی\u200cهای SSL نیز ممکن است تحت تأثیر این '
                                'آسیب\u200cپذیری قرار گیرند.',
                 'solution': 'به OpenSSL نسخه 0.9.8q / 1.0.0.c یا بالاتر ارتقا دهید یا با فروشنده خود برای دریافت وصله '
                             'تماس بگیرید.',
                 'severity': '2',
                 'see_also': 'https://www.openssl.org/news/secadv/20101202.txt'},
    '89058': {   'pluginName': 'آسیب\u200cپذیری حمله DROWN در SSL (رمزگشایی RSA از طریق SSLv2)',
                 'cve': 'CVE-2016-0800',
                 'description': 'سرور راه دور از پروتکل منسوخ SSLv2 پشتیبانی می\u200cکند یا کلید خصوصی RSA خود را با '
                                'سروری دارای SSLv2 به اشتراک گذاشته است که امکان اجرای حمله DROWN و رمزگشایی ترافیک '
                                'TLS را برای مهاجم فراهم می\u200cکند.',
                 'solution': 'پشتیبانی از SSLv2 را در تمام سرورهایی که از کلید خصوصی یا گواهی\u200cنامه مشترک استفاده '
                             'می\u200cکنند غیرفعال کنید و در صورت لزوم گواهی\u200cها را تعویض نمایید.',
                 'severity': '2',
                 'see_also': 'https://drownattack.com/\nhttps://drownattack.com/drown-attack-paper.pdf'},
    '34694': {   'pluginName': 'HP System Management Homepage < 2.1.15.210 Unspecified XSS',
                 'cve': 'CVE-2008-4411',
                 'description': 'هاست راه دور به نظر می\u200cرسد در حال اجرای HP System Management Homepage (SMH)، یک '
                                'رابط مدیریت مبتنی بر وب برای سرورهای ProLiant و Integrity است.\n'
                                '\n'
                                'نسخه HP SMH نصب\u200cشده روی هاست راه دور در اعتبارسنجی ورودی کاربر به یک پارامتر و '
                                'اسکریپت نامشخص قبل از استفاده از آن برای تولید HTML پویا شکست می\u200cخورد. یک مهاجم '
                                'راه دور ممکن است بتواند از این مشکل برای اجرای کد HTML و اسکریپت دلخواه توسط مرورگر '
                                'کاربر در زمینه وب\u200cسایت تحت تأثیر بهره\u200cبرداری کند.',
                 'solution': 'به HP System Management Homepage نسخه 2.1.15.210 یا بالاتر ارتقا دهید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?ea065b75\nhttps://seclists.org/bugtraq/2008/Oct/68'},
    '38832': {   'pluginName': 'HP System Management Homepage < 3.0.1.73 Multiple Flaws',
                 'cve': 'CVE-2008-5077, CVE-2008-5814, CVE-2009-1418',
                 'description': 'طبق شماره نسخه خودگزارش\u200cشده، نصب HP System Management Homepage روی هاست راه دور '
                                'قدیمی\u200cتر از 3.0.1.73 است. چنین نسخه\u200cهایی گزارش شده است که تحت تأثیر چندین '
                                'نقص قرار دارند:\n'
                                '\n'
                                '- ضعفی در PHP می\u200cتواند برای انجام حملات اسکریپت\u200cنویسی بین\u200cسایتی '
                                "بهره\u200cبرداری شود، به شرطی که دستورالعمل PHP 'display_errors' فعال باشد. "
                                '(CVE-2008-5814)\n'
                                '\n'
                                '- آسیب\u200cپذیری در نسخه\u200cهای OpenSSL پیش از 0.9.8i می\u200cتواند برای دور زدن '
                                'اعتبارسنجی زنجیره گواهی بهره\u200cبرداری شود. (CVE-2008-5077)\n'
                                '\n'
                                '- نسخه\u200cهای ویندوز و لینوکس SMH تحت تأثیر آسیب\u200cپذیری اسکریپت\u200cنویسی '
                                'بین\u200cسایتی قرار دارند. (CVE-2009-1418)',
                 'solution': 'به HP System Management Homepage نسخه 3.0.1.73 یا بالاتر ارتقا دهید.',
                 'severity': '2',
                 'see_also': 'http://www.nessus.org/u?5252a6f9\nhttp://www.nessus.org/u?e2a507a8'},
    '46015': {   'pluginName': 'HP System Management Homepage < 6.0.0.96 / 6.0.0-95 Multiple Vulnerabilities',
                 'cve': 'CVE-2008-1468, CVE-2008-4226, CVE-2008-5557, CVE-2008-5814, CVE-2009-1377, CVE-2009-1378, '
                        'CVE-2009-1379, CVE-2009-1386, CVE-2009-1387, CVE-2009-4185, CVE-2010-1034',
                 'description': 'طبق شماره نسخه خودگزارش\u200cشده، نصب HP System Management Homepage روی هاست راه دور '
                                'قدیمی\u200cتر از 6.0.0.96 / 6.0.0-95 است. چنین نسخه\u200cهایی ممکن است تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای زیر قرار گیرند:\n'
                                '\n'
                                '- آسیب\u200cپذیری اسکریپت\u200cنویسی بین\u200cسایتی (XSS) به دلیل عدم اعتبارسنجی '
                                'ورودی رمزگذاری\u200cشده UTF-7. مرورگرها تنها در صورتی تحت تأثیر قرار می\u200cگیرند که '
                                'رمزگذاری روی انتخاب خودکار تنظیم شده باشد. (CVE-2008-1468)\n'
                                '\n'
                                '- سرریز عدد صحیح در کتابخانه libxml2 که می\u200cتواند منجر به سرریز هیپ شود. '
                                '(CVE-2008-4226)\n'
                                '\n'
                                '- سرریز بافر در افزونه mbstring PHP. (CVE-2008-5557)\n'
                                '\n'
                                "- XSS نامشخص در PHP زمانی که 'display_errors' فعال باشد. (CVE-2008-5814)\n"
                                '\n'
                                '- چندین آسیب\u200cپذیری انکار سرویس در DTLS OpenSSL. (CVE-2009-1377, CVE-2009-1378, '
                                'CVE-2009-1379, CVE-2009-1386, CVE-2009-1387)\n'
                                '\n'
                                '- آسیب\u200cپذیری اسکریپت\u200cنویسی بین\u200cسایتی به دلیل عدم اعتبارسنجی ورودی به '
                                "پارامتر 'servercert' در '/proxy/smhu/getuiinfo'. (CVE-2009-4185)\n"
                                '\n'
                                '- آسیب\u200cپذیری نامشخص که می\u200cتواند به مهاجم اجازه دسترسی به اطلاعات حساس، '
                                'تغییر داده\u200cها یا ایجاد شرایط انکار سرویس را بدهد. (CVE-2010-1034)',
                 'solution': 'به HP System Management Homepage نسخه 6.0.0.96 (ویندوز) / 6.0.0-95 (لینوکس) یا بالاتر '
                             'ارتقا دهید.',
                 'severity': '4',
                 'see_also': 'http://www.nessus.org/u?857eff38\n'
                             'https://seclists.org/bugtraq/2010/Apr/205\n'
                             'https://seclists.org/bugtraq/2010/Feb/47\n'
                             'http://www.nessus.org/u?2eb58026\n'
                             'http://www.nessus.org/u?205d52bb'},
    '46677': {   'pluginName': 'HP System Management Homepage < 6.1.0.102 / 6.1.0-103 Multiple Vulnerabilities',
                 'cve': 'CVE-2009-3555',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) در حال اجرا روی هاست راه '
                                'دور ممکن است تحت تأثیر آسیب\u200cپذیری\u200cهای زیر قرار گیرد:\n'
                                '\n'
                                '- مدیریت نادرست مذاکرات مجدد جلسه، که می\u200cتواند توسط یک حمله مرد میانی برای درج '
                                'متن ساده دلخواه بهره\u200cبرداری شود. (CVE-2009-3555)\n'
                                '\n'
                                '- آسیب\u200cپذیری نامشخص در نسخه 2.0.18 مؤلفه Namazu، که توسط نسخه ویندوز SMH استفاده '
                                'می\u200cشود.',
                 'solution': 'به HP System Management Homepage نسخه 6.1.0.102 (ویندوز) / 6.1.0-103 (لینوکس) یا بالاتر '
                             'ارتقا دهید.',
                 'severity': '2',
                 'see_also': 'https://seclists.org/bugtraq/2010/May/139\nhttp://www.nessus.org/u?4e8707ba'},
    '49272': {   'pluginName': 'HP System Management Homepage < 6.2 Multiple Vulnerabilities',
                 'cve': 'CVE-2009-3555, CVE-2009-4017, CVE-2009-4018, CVE-2009-4143, CVE-2010-1586, CVE-2010-2068, '
                        'CVE-2010-3009, CVE-2010-3011, CVE-2010-3012, CVE-2010-3283, CVE-2010-3284',
                 'description': 'طبق شماره نسخه خودگزارش\u200cشده، نصب HP System Management Homepage روی هاست راه دور '
                                'قدیمی\u200cتر از 6.2 است. چنین نسخه\u200cهایی گزارش شده است که تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای زیر قرار دارند:\n'
                                '\n'
                                '- مدیریت نادرست مذاکرات مجدد جلسه، که می\u200cتواند در حمله مرد میانی برای درج متن '
                                'ساده دلخواه بهره\u200cبرداری شود. (CVE-2009-3555)\n'
                                '\n'
                                "- مهاجم ممکن است بتواند با استفاده از درخواست POST با محتوای 'multipart/form-data' "
                                'فایل\u200cها را آپلود کند، حتی اگر اسکریپت هدف به\u200cطور خاص از آپلود فایل پشتیبانی '
                                'نکند. (CVE-2009-4017)\n'
                                '\n'
                                "- تابع 'proc_open' در PHP می\u200cتواند برای دور زدن دستورات "
                                "'safe_mode_allowed_env_vars' و 'safe_mode_protected_env_vars' مورد سوءاستفاده قرار "
                                'گیرد. (CVE-2009-4018)\n'
                                '\n'
                                "- PHP به\u200cطور مناسب داده\u200cهای جلسه را در رابطه با خرابی وقفه '$_SESSION' و "
                                "دستور 'session.save_path' محافظت نمی\u200cکند. (CVE-2009-4143)\n"
                                '\n'
                                '- برنامه امکان تغییر مسیر URL دلخواه را فراهم می\u200cکند. (CVE-2010-1586 و '
                                'CVE-2010-3283)\n'
                                '\n'
                                '- آسیب\u200cپذیری افشای اطلاعات در mod_proxy_ajp، mod_reqtimeout و mod_proxy_http '
                                'آپاچی در رابطه با شرایط超时 وجود دارد. توجه داشته باشید که این مشکل تنها SMH روی ویندوز '
                                'را تحت تأثیر قرار می\u200cدهد. (CVE-2010-2068)\n'
                                '\n'
                                '- آسیب\u200cپذیری افشای اطلاعات هنوز مشخص\u200cنشده ممکن است به کاربر مجاز اجازه '
                                'دسترسی به اطلاعات حساس را بدهد، که به نوبه خود می\u200cتواند برای کسب دسترسی ریشه در '
                                'نصب\u200cهای لینوکس SMH بهره\u200cبرداری شود. (CVE-2010-3009)\n'
                                '\n'
                                '- مشکل تقسیم پاسخ HTTP هنوز مشخص\u200cنشده وجود دارد. (CVE-2010-3011)\n'
                                '\n'
                                '- مشکل اسکریپت\u200cنویسی بین\u200cسایتی هنوز مشخص\u200cنشده وجود دارد. '
                                '(CVE-2010-3012)\n'
                                '\n'
                                '- آسیب\u200cپذیری هنوز مشخص\u200cنشده می\u200cتواند منجر به افشای اطلاعات حساس از راه '
                                'دور شود. (CVE-2010-3284)',
                 'solution': 'به HP System Management Homepage نسخه 6.2.0 یا بالاتر ارتقا دهید.',
                 'severity': '3',
                 'see_also': 'https://www.securityfocus.com/archive/1/513684/30/0/threaded\n'
                             'https://www.securityfocus.com/archive/1/513771/30/0/threaded\n'
                             'https://www.securityfocus.com/archive/1/513840/30/0/threaded\n'
                             'https://www.securityfocus.com/archive/1/513917/30/0/threaded\n'
                             'https://www.securityfocus.com/archive/1/513918/30/0/threaded\n'
                             'https://www.securityfocus.com/archive/1/513920/30/0/threaded'},
    '53532': {   'pluginName': 'HP System Management Homepage < 6.3 Multiple Vulnerabilities',
                 'cve': 'CVE-2010-1917, CVE-2010-2531, CVE-2010-2939, CVE-2010-2950, CVE-2010-3709, CVE-2010-4008, '
                        'CVE-2010-4156, CVE-2011-1540, CVE-2011-1541',
                 'description': 'طبق بنر سرور وب، نسخه HP System Management Homepage (SMH) میزبانی\u200cشده روی هاست '
                                'راه دور قدیمی\u200cتر از 6.3 است. چنین نسخه\u200cهایی گزارش شده است که تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای زیر قرار دارند:\n'
                                '\n'
                                "- خطایی در تابع 'fnmatch' در نسخه همراه PHP وجود دارد که می\u200cتواند منجر به اتمام "
                                'پشته شود. (CVE-2010-1917)\n'
                                '\n'
                                "- آسیب\u200cپذیری افشای اطلاعات در تابع 'var_export' در نسخه همراه PHP وجود دارد که "
                                'می\u200cتواند هنگام مدیریت شرایط خطای خاص فعال شود. (CVE-2010-2531)\n'
                                '\n'
                                "- آسیب\u200cپذیری آزادسازی دوگانه در تابع 'ssl3_get_key_exchange()' در کتابخانه شخص "
                                'ثالث OpenSSL می\u200cتواند برای خراب کردن برنامه مورد سوءاستفاده قرار گیرد. '
                                '(CVE-2010-2939)\n'
                                '\n'
                                '- آسیب\u200cپذیری رشته فرمت در افزونه phar در نسخه همراه PHP می\u200cتواند منجر به '
                                "افشای محتوای حافظه و احتمالاً اجرای کد دلخواه از طریق URI 'phar://' دستکاری\u200cشده "
                                'شود. (CVE-2010-2950)\n'
                                '\n'
                                "- ارجاع به اشاره\u200cگر NULL در 'ZipArchive::getArchiveComment' در نسخه همراه PHP "
                                'می\u200cتواند برای خراب کردن برنامه مورد سوءاستفاده قرار گیرد. (CVE-2010-3709)\n'
                                '\n'
                                '- نسخه همراه libxml2 ممکن است هنگام پردازش عبارات XPath نادرست از مکان\u200cهای حافظه '
                                'نامعتبر بخواند، که منجر به خرابی برنامه می\u200cشود. (CVE-2010-4008)\n'
                                '\n'
                                "- خطایی در تابع 'mb_strcut()' در نسخه همراه PHP می\u200cتواند با ارسال پارامتر "
                                "'length' بزرگ برای افشای اطلاعات حساس بالقوه از هیپ بهره\u200cبرداری شود. "
                                '(CVE-2010-4156)\n'
                                '\n'
                                '- آسیب\u200cپذیری اجرای کد از راه دور هنوز مشخص\u200cنشده می\u200cتواند به کاربر '
                                'احراز هویت\u200cشده اجازه اجرای کد دلخواه با امتیازات سیستمی را بدهد. '
                                '(CVE-2011-1540)\n'
                                '\n'
                                '- آسیب\u200cپذیری دسترسی غیرمجاز هنوز مشخص\u200cنشده می\u200cتواند منجر به به خطر '
                                'افتادن کامل سیستم شود. (CVE-2011-1541)',
                 'solution': 'به HP System Management Homepage نسخه 6.3 یا بالاتر ارتقا دهید.',
                 'severity': '4',
                 'see_also': 'https://www.securityfocus.com/archive/1/517597/30/0/threaded'},
    '10919': {   'pluginName': 'بازبررسی پورت باز',
                 'description': 'یکی از چندین پورت که قبلاً باز بودند اکنون بسته یا غیرفعال هستند. این موضوع '
                                'می\u200cتواند نشان\u200cدهنده تغییرات در شبکه یا فایروال باشد.',
                 'solution': 'مراحل حل این مشکل شامل افزایش checks_read_timeout و/یا کاهش max_checks است.'},
    '19506': {   'pluginName': 'اطلاعات اسکن Nessus',
                 'description': 'این پلاگین برای هر میزبان تست شده، اطلاعات مربوط به خود اسکن را نمایش می\u200cدهد '
                                'شامل: نسخه Nessus، تاریخ و زمان اسکن، مدت زمان اسکن و سایر تنظیمات اسکن.',
                 'solution': 'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '45590': {   'pluginName': 'شمارش پلتفرم مشترک (CPE)',
                 'description': 'این پلاگین با استفاده از اطلاعات به\u200cدست آمده از اسکن Nessus، گزارش CPE (Common '
                                'Platform Enumeration) را ارائه می\u200cدهد. CPE یک روش استاندارد برای نام\u200cگذاری '
                                'و شناسایی پلتفرم\u200cهای IT، نرم\u200cافزارها و بسته\u200cهاست.',
                 'solution': 'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '54615': {   'pluginName': 'نوع دستگاه',
                 'description': 'بر اساس سیستم\u200cعامل راه دور، امکان تشخیص نوع سیستم راه دور وجود دارد (مانند سرور، '
                                'ایستگاه کاری، روتر، سوئیچ و غیره). این اطلاعات برای درک بهتر زیرساخت شبکه مفید است.',
                 'solution': 'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '11936': {   'pluginName': 'شناسایی سیستم\u200cعامل',
                 'description': 'با استفاده از ترکیبی از پروب\u200cهای راه دور (مانند TCP/IP، SMB، HTTP، NTP، SNMP و '
                                'غیره)، امکان تشخیص سیستم\u200cعامل و نسخه آن روی هاست راه دور وجود دارد. این اطلاعات '
                                'برای ارزیابی امنیتی و مدیریت شبکه حیاتی است.',
                 'solution': 'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '33817': {   'pluginName': 'تخمین بار تست\u200cهای عمومی CGI (همه تست\u200cها)',
                 'description': 'این اسکریپت حداکثر تعداد درخواست\u200cهایی را که توسط تست\u200cهای عمومی وب انجام '
                                'خواهد شد محاسبه می\u200cکند. این اطلاعات برای تنظیم پارامترهای اسکن و جلوگیری از '
                                'اشباع سرور هدف مفید است.',
                 'solution': 'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '86420': {   'pluginName': 'آدرس\u200cهای MAC اترنت',
                 'description': 'این پلاگین آدرس\u200cهای MAC کشف\u200cشده را از طریق پروب\u200cهای راه دور (مانند '
                                'SNMP و NetBIOS) و همچنین از طریق اطلاعات محلی جمع\u200cآوری می\u200cکند. آدرس MAC '
                                'شناسه منحصربه\u200cفرد کارت شبکه است.',
                 'solution': 'این یک پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '50345': {   'pluginName': 'هدر پاسخ HTTP X-Frame-Options گم\u200cشده یا اجازه\u200cدهنده',
                 'description': 'وب\u200cسرور راه دور در برخی پاسخ\u200cها هدر X-Frame-Options مجاز یا نامناسب تنظیم '
                                'کرده یا اصلاً این هدر را تنظیم نکرده است. این موضوع امکان انجام حملات Clickjacking را '
                                'فراهم می\u200cکند که مهاجم می\u200cتواند از آن برای فریب کاربران و انجام اقدامات '
                                'ناخواسته استفاده کند.',
                 'solution': 'تنظیم هدر X-Frame-Options به درستی برای تمام منابع درخواستی. مقدار مناسب DENY یا '
                             'SAMEORIGIN است.'},
    '50344': {   'pluginName': 'هدر پاسخ HTTP Content-Security-Policy frame-ancestors گم\u200cشده یا اجازه\u200cدهنده',
                 'description': 'وب\u200cسرور راه دور در برخی پاسخ\u200cها هدر Content-Security-Policy (CSP) '
                                'frame-ancestors مجاز یا نامناسب تنظیم کرده یا اصلاً این هدر را تنظیم نکرده است. این '
                                'موضوع امکان انجام حملات Clickjacking را فراهم می\u200cکند.',
                 'solution': 'تنظیم هدر Content-Security-Policy frame-ancestors غیرمجاز برای تمام منابع درخواستی. '
                             'مقدار مناسب none است.'},
    '91815': {   'pluginName': 'نقشه سایت برنامه وب',
                 'description': 'The remote web server contains linkable content that can be used to gather '
                                'information about a targe...',
                 'solution': 'n/a...'},
    '91634': {   'pluginName': 'اطلاعات هدایت پروتکل انتقال متن فوق\u200cبرند (HTTP)',
                 'description': 'The remote web server issues an HTTP redirect when requesting the root directory of '
                                'the web server. ...',
                 'solution': 'Analyze the redirect(s) to verify that this is valid operation for your web server '
                             'and/or applicatio...'},
    '24260': {   'pluginName': 'اطلاعات پروتکل انتقال متن فوق\u200cبرند (HTTP)',
                 'description': 'This test gives some information about the remote HTTP protocol - the version used, '
                                'whether HTTP Kee...',
                 'solution': 'n/a...'},
    '40773': {   'pluginName': 'شناسایی پارامترهای CGI بالقوه حساس برنامه وب',
                 'description': 'بر اساس نام\u200cهای آن\u200cها، برخی پارامترهای CGI ممکن است داده\u200cهای حساس را '
                                'کنترل کنند (مانند ID، امتیازات، دستورات). این پارامترها می\u200cتوانند اطلاعات حساس '
                                'را فاش کنند یا امکان دسترسی غیرمجاز را فراهم کنند.',
                 'solution': 'اطمینان حاصل کنید که داده\u200cهای حساس توسط پارامترهای CGI فاش نمی\u200cشوند. علاوه بر '
                             'این، از پارامترهای CGI برای انتقال اطلاعات حساس استفاده نکنید.'},
    '43111': {   'pluginName': 'متدهای HTTP مجاز (برای هر دایرکتوری)',
                 'description': 'با فراخوانی متد OPTIONS، امکان تعیین متدهای HTTP مجاز برای هر دایرکتوری وجود دارد.',
                 'solution': 'در صورت عدم نیاز، متدهای غیرضروری HTTP را غیرفعال کنید.'},
    '10107': {   'pluginName': 'نوع و نسخه سرور HTTP',
                 'description': 'این پلاگین تلاش می\u200cکند نوع و نسخه وب\u200cسرور راه دور را تشخیص دهد.',
                 'solution': 'اطلاعات نسخه سرور را در هدرهای HTTP مخفی کنید.'},
    '10386': {   'pluginName': 'بررسی عدم بازگشت کد خطای 404 وب\u200cسرور',
                 'description': 'وب\u200cسرور راه دور به گونه\u200cای پیکربندی شده که کد خطای 404 Not Found را برای '
                                'منابع موجود نبودن بازنمی\u200cگرداند.',
                 'solution': 'وب\u200cسرور را طوری پیکربندی کنید که کدهای خطای مناسب را بازگرداند.'},
    '10662': {   'pluginName': 'آینه\u200cسازی وب',
                 'description': 'این پلاگین آینه\u200cای از وب\u200cسایت(های) راه دور ایجاد کرده و فهرست CGI هایی که '
                                'استفاده می\u200cشوند را استخراج می\u200cکند.',
                 'solution': 'دسترسی به فایل\u200cهای حساس و اسکریپت\u200cها را محدود کنید.'},
    '11032': {   'pluginName': 'شمارش دایرکتوری وب\u200cسرور',
                 'description': 'این پلاگین تلاش می\u200cکند وجود دایرکتوری\u200cهای معمول مختلف را در وب\u200cسرور '
                                'راه دور تعیین کند.',
                 'solution': 'دسترسی به دایرکتوری\u200cهای غیرضروری را محدود کنید.'},
    '10281': {   'pluginName': 'شناسایی سرور Telnet',
                 'description': 'میزبان راه دور سرور Telnet را اجرا می\u200cکند، یک سرور ترمینال راه دور.',
                 'solution': 'اگر از این سرویس استفاده نمی\u200cکنید، آن را غیرفعال کنید.'},
    '22964': {   'pluginName': 'شناسایی سرویس',
                 'description': 'Nessus توانست سرویس راه دور را از طریق بنر یا پیام خطای آن شناسایی کند.',
                 'solution': 'بنرهای سرویس را طوری پیکربندی کنید که اطلاعات حساس فاش نکنند.'},
    '10287': {   'pluginName': 'اطلاعات Traceroute',
                 'description': 'Traceroute به میزبان راه دور انجام می\u200cدهد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '25220': {   'pluginName': 'پشتیبانی از تایم\u200cاستمپ TCP/IP',
                 'description': 'میزبان راه دور تایم\u200cاستمپ\u200cهای TCP را مطابق RFC1323 پیاده\u200cسازی کرده '
                                'است. یک عارضه جانبی این ویژگی امکان تخمین زمان uptime سیستم است.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '103865': {   'pluginName': 'اطلاعات دستگاه ONVIF',
                  'description': 'Nessus توانست با ارسال درخواست GetDeviceInfo، اطلاعاتی درباره دستگاه فعال ONVIF '
                                 'استخراج کند.',
                  'solution': 'در صورت امکان احراز هویت یا فیلترینگ IP را فعال کنید. اگر از ONVIF استفاده '
                              'نمی\u200cکنید، آن را غیرفعال کنید.'},
    '103868': {   'pluginName': 'دریافت فهرست کاربران دستگاه ONVIF',
                  'description': 'Nessus توانست با ارسال درخواست SOAP GetUsers، فهرست کاربران را از دستگاه فعال ONVIF '
                                 'استخراج کند.',
                  'solution': 'در صورت امکان احراز هویت یا فیلترینگ IP را فعال کنید. اگر از ONVIF استفاده '
                              'نمی\u200cکنید، آن را غیرفعال کنید.'},
    '104275': {   'pluginName': 'URI جریان ONVIF',
                  'description': 'Nessus توانست با ارسال GetProfiles و GetStreamUri، URI(های) جریان ویدیوی دستگاه راه '
                                 'دور را بازیابی کند.',
                  'solution': 'در صورت امکان احراز هویت یا فیلترینگ IP را فعال کنید. اگر از ONVIF استفاده '
                              'نمی\u200cکنید، آن را غیرفعال کنید.'},
    '103866': {   'pluginName': 'سرویس\u200cهای دستگاه ONVIF',
                  'description': 'Nessus توانست با ارسال GetCapabilities، سرویس\u200cهای فعال ONVIF روی دستگاه راه دور '
                                 'را نقشه\u200cبرداری کند.',
                  'solution': 'در صورت امکان فیلترینگ IP را فعال کنید. اگر از ONVIF استفاده نمی\u200cکنید، آن را '
                              'غیرفعال کنید.'},
    '103869': {   'pluginName': 'شناسایی پروتکل Open Network Video Interface Forum (ONVIF)',
                  'description': 'دستگاه راه دور به درخواست NetworkVideoTransmitter WS-Discovery پاسخ داد. بنابراین از '
                                 'ONVIF پشتیبانی می\u200cکند.',
                  'solution': 'در صورت تمایل دسترسی به این پورت را فیلتر کنید.'},
    '10114': {   'pluginName': 'افشای تاریخ راه دور با درخواست ICMP Timestamp',
                 'description': 'میزبان راه دور به درخواست ICMP timestamp پاسخ می\u200cدهد. این به مهاجم اجازه '
                                'می\u200cدهد تاریخ سیستم را بداند.',
                 'solution': 'درخواست\u200cهای ICMP timestamp (13) و پاسخ\u200cهای خروجی ICMP timestamp (14) را فیلتر '
                             'کنید.'},
    '11219': {   'pluginName': 'اسکنر SYN Nessus',
                 'description': 'این پلاگین یک اسکنر پورت SYN نیمه\u200cباز است. حتی در مقابل فایروال نیز باید نسبتاً '
                                'سریع باشد.',
                 'solution': 'هدف خود را با فیلتر IP محافظت کنید.'},
    '35716': {   'pluginName': 'شناسایی سازنده کارت Ethernet',
                 'description': 'Each ethernet MAC address starts with a 24-bit Organizationally Unique Identifier '
                                '(OUI). These OUIs ...',
                 'solution': 'n/a...'},
    '20094': {   'pluginName': 'شناسایی ماشین مجازی VMware',
                 'description': 'According to the MAC address of its network adapter, the remote host is a VMware '
                                'virtual machine....',
                 'solution': 'Since it is physically accessible through the network, ensure that its configuration '
                             'matches your or...'},
    '33139': {   'pluginName': 'شناسایی سرویس WS-Management',
                 'description': 'وب\u200cسرور راه دور از پروتکل Web Services for Management (WS-Management / WinRM) '
                                'برای مدیریت از راه دور پشتیبانی می\u200cکند.',
                 'solution': 'در صورت عدم استفاده سرویس WinRM/WS-Management را غیرفعال کنید؛ در غیر این صورت دسترسی به '
                             'آن را به مدیران مجاز و شبکه امن محدود نمایید.'},
    '117886': {   'pluginName': 'ارزیابی وصله امنیتی سیستم\u200cعامل در دسترس نیست',
                  'description': 'OS Security Patch Assessment is not available on the remote host. This does not '
                                 'necessarily indicate...',
                  'solution': 'n/a...'},
    '110723': {   'pluginName': 'وضعیت اعتبارنامه هدف بر اساس پروتکل احراز هویت (بدون اعتبارنامه)',
                  'description': 'اسکنر Nessus بدون ارائه اعتبارنامه (Credential) به میزبان هدف متصل شده و نتوانسته '
                                 'است بررسی\u200cهای محلی احراز هویت\u200cشده را روی پروتکل\u200cهای موجود انجام دهد.',
                  'solution': 'این پلاگین اطلاعاتی است. برای اسکن عمیق\u200cتر (Credentialed Scan)، اعتبارنامه معتبر و '
                              'محدود با دسترسی لازم در تنظیمات اسکنر تعریف کنید.'},
    '53513': {   'pluginName': 'شناسایی پروتکل LLMNR',
                 'description': 'دستگاه راه دور به درخواست\u200cهای Link-Local Multicast Name Resolution (LLMNR) پاسخ '
                                'می\u200cدهد. فعال بودن LLMNR در شبکه محلی می\u200cتواند میزبان را در معرض حملات '
                                'مسموم\u200cسازی پاسخ (LLMNR Poisoning) و سرقت هش NTLM قرار دهد.',
                 'solution': 'در صورت عدم نیاز، پروتکل LLMNR را از طریق Group Policy در سیستم\u200cهای ویندوز غیرفعال '
                             'نمایید.'},
    '100871': {   'pluginName': 'شناسایی نسخه\u200cهای پشتیبانی\u200cشده SMB در ویندوز',
                  'description': 'Nessus توانست با ارسال درخواست احراز هویت، نسخه\u200cهای پشتیبانی\u200cشده پروتکل '
                                 'SMB (مانند SMBv1، SMBv2 یا SMBv3) روی میزبان راه دور را شناسایی کند.',
                  'solution': 'این پلاگین اطلاعاتی است. توصیه می\u200cشود پشتیبانی از نسخه\u200cهای قدیمی مانند SMBv1 '
                              'غیرفعال شده و تنها SMBv2/SMBv3 با امضای دیجیتال فعال استفاده شود.'},
    '135860': {   'pluginName': 'WMI در دسترس نیست',
                  'description': 'WMI (Windows Management Instrumentation) is not available on the remote host over '
                                 'DCOM. WMI queries ...',
                  'solution': 'n/a...'},
    '43815': {   'pluginName': 'شمارش آدرس\u200cهای IP متعدد NetBIOS',
                 'description': 'با ارسال یک جستجوی ویژه NetBIOS، Nessus توانست استفاده از آدرس\u200cهای IP متعدد را '
                                'شناسایی کند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '10785': {   'pluginName': 'افشای اطلاعات سیستم راه دور Microsoft Windows SMB NativeLanManager',
                 'description': 'Nessus توانست نام و نسخه سیستم\u200cعامل راه دور (Windows و/یا Samba) را به دست آورد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '10150': {   'pluginName': 'افشای اطلاعات میزبان راه دور Windows NetBIOS / SMB',
                 'description': 'میزبان راه دور روی پورت UDP 137 یا پورت TCP 445 گوش می\u200cدهد و به NetBIOS nbtscan '
                                'یا SMB پاسخ می\u200cدهد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '10736': {   'pluginName': 'شمارش سرویس\u200cهای DCE',
                 'description': 'با ارسال درخواست Lookup به portmapper (TCP 135 یا epmapper PIPE) امکان شمارش '
                                'سرویس\u200cها فراهم شد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '11011': {   'pluginName': 'شناسایی سرویس Microsoft Windows SMB',
                 'description': 'سرویس راه دور CIFS (Common Internet File System) یا Server Message Block (SMB) را درک '
                                'می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '106716': {   'pluginName': 'پشتیبانی از دایلکت\u200cهای Microsoft Windows SMB2 و SMB3 (بررسی راه دور)',
                  'description': 'Nessus توانست مجموعه دایلکت\u200cهای SMB2 و SMB3 در حال اجرا روی میزبان راه دور را '
                                 'با ارسال درخواست به دست آورد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '96982': {   'pluginName': 'فعال بودن پروتکل Server Message Block (SMB) نسخه 1 (بررسی بدون اعتبار)',
                 'description': 'میزبان ویندوز راه دور از پروتکل Server Message Block نسخه 1 (SMBv1) پشتیبانی '
                                'می\u200cکند. مایکروسافت توصیه می\u200cکند این پروتکل غیرفعال شود.',
                 'solution': 'SMBv1 را طبق دستورالعمل\u200cهای تامین\u200cکننده در Microsoft KB2696547 غیرفعال کنید. '
                             'همچنین ترافیک SMB را در فایروال مسدود کنید.'},
    '26917': {   'pluginName': 'رجیستری Microsoft Windows SMB : Nessus نمی\u200cتواند به رجیستری ویندوز دسترسی پیدا '
                               'کند',
                 'description': 'امکان اتصال به PIPE\\winreg روی میزبان راه دور وجود نداشت. اگر قصد استفاده از Nessus '
                                'برای بررسی دارید، باید دسترسی مناسب تنظیم شود.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '50350': {   'pluginName': 'شناسایی سیستم\u200cعامل ناموفق',
                 'description': 'با استفاده از ترکیبی از پروب\u200cهای راه دور (TCP/IP، SMB، HTTP، NTP، SNMP و غیره)، '
                                'اطلاعاتی جمع\u200cآوری شد اما شناسایی دقیق سیستم\u200cعامل ممکن نبود.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '58184': {   'pluginName': 'شناسایی رابط PJL پرینتر HP',
                 'description': 'میزبان راه دور پرینتری است که اجازه به دست آوردن اطلاعات از طریق PJL را می\u200cدهد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '11933': {   'pluginName': 'پرینترها را اسکن نکنید',
                 'description': 'میزبان راه دور به نظر پرینتر شبکه، دستگاه چندکاره یا سایر دستگاه\u200cهای شکننده '
                                'می\u200cرسد. چنین دستگاه\u200cهایی ممکن است به دلیل اسکن آسیب ببینند.',
                 'solution': 'اگر نگران چنین رفتاری نیستید، تنظیم “Scan Network Printers” را تحت بخش Advanced فعال '
                             'کنید.'},
    '14274': {   'pluginName': 'اسکنر SNMP Nessus',
                 'description': 'این پلاگین اسکن SNMP روی ماشین راه دور اجرا می\u200cکند تا پورت\u200cهای باز را پیدا '
                                'کند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '19689': {   'pluginName': 'شناسایی وب\u200cسرور تعبیه\u200cشده',
                 'description': 'وب\u200cسرور راه دور نمی\u200cتواند CGI های ارائه شده توسط کاربر را میزبانی کند. اسکن '
                                'CGI روی این سرور غیرفعال خواهد شد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '35712': {   'pluginName': 'شناسایی UPnP وب\u200cسرور',
                 'description': 'Nessus توانست با جستجو در این وب\u200cسرور، اطلاعاتی درباره دستگاه فعال UPnP استخراج '
                                'کند.',
                 'solution': 'در صورت تمایل ترافیک ورودی به این پورت را فیلتر کنید.'},
    '35711': {   'pluginName': 'شناسایی پروتکل Universal Plug and Play (UPnP)',
                 'description': 'دستگاه راه دور به درخواست SSDP M-SEARCH پاسخ داد. بنابراین از Universal Plug and Play '
                                'پشتیبانی می\u200cکند.',
                 'solution': 'در صورت تمایل دسترسی به این پورت را فیلتر کنید.'},
    '70544': {   'pluginName': 'پشتیبانی از مجموعه رمزهای SSL Cipher Block Chaining',
                 'description': 'میزبان راه دور از استفاده رمزهای SSL که در حالت Cipher Block Chaining (CBC) کار '
                                'می\u200cکنند پشتیبانی می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '57041': {   'pluginName': 'پشتیبانی از مجموعه رمزهای SSL Perfect Forward Secrecy',
                 'description': 'میزبان راه دور از استفاده رمزهای SSL که رمزنگاری Perfect Forward Secrecy (PFS) ارائه '
                                'می\u200cدهند پشتیبانی می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '156899': {   'pluginName': 'مجموعه رمزهای توصیه\u200cشده SSL/TLS',
                  'description': 'میزبان راه دور پورت\u200cهای باز SSL/TLS دارد که مجموعه رمزهای غیرتوصیه\u200cشده را '
                                 'تبلیغ می\u200cکنند. توصیه می\u200cشود فقط رمزهای قوی فعال شوند.',
                  'solution': 'فقط پشتیبانی از مجموعه رمزهای توصیه\u200cشده را فعال کنید.'},
    '21643': {   'pluginName': 'پشتیبانی از مجموعه رمزهای SSL',
                 'description': 'این پلاگین تشخیص می\u200cدهد که کدام رمزهای SSL توسط سرویس راه دور برای رمزنگاری '
                                'ارتباطات پشتیبانی می\u200cشوند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '47864': {   'pluginName': 'نسخه سیسکو IOS',
                 'description': 'میزبان راه دور IOS، سیستم\u200cعاملی برای روترهای سیسکو را اجرا می\u200cکند. امکان '
                                'خواندن نسخه IOS وجود دارد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '94761': {   'pluginName': 'اطلاعات گواهینامه مرجع ریشه گواهی SSL',
                 'description': 'سرویس راه دور از زنجیره گواهینامه SSL استفاده می\u200cکند که شامل مرجع گواهی ریشه '
                                'خودامضا است.',
                 'solution': 'اطمینان حاصل کنید که استفاده از این گواهینامه مرجع گواهی ریشه با سیاست\u200cهای امنیتی '
                             'سازمان شما مطابقت دارد.'},
    '10863': {   'pluginName': 'اطلاعات گواهینامه SSL',
                 'description': 'این پلاگین به تمام پورت\u200cهای مرتبط با SSL متصل شده و تلاش می\u200cکند '
                                'گواهینامه\u200cهای X.509 را استخراج و نمایش دهد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '56984': {   'pluginName': 'نسخه\u200cهای پشتیبانی شده SSL / TLS',
                 'description': 'این پلاگین تشخیص می\u200cدهد که کدام نسخه\u200cهای SSL و TLS توسط سرویس راه دور برای '
                                'رمزنگاری ارتباطات پشتیبانی می\u200cشوند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '40448': {   'pluginName': 'شناسایی پروتکل\u200cهای پشتیبانی شده SNMP',
                 'description': 'این پلاگین پروتکل\u200cهای SNMP پشتیبانی شده توسط میزبان راه دور را شناسایی '
                                'می\u200cکند. SNMP (Simple Network Management Protocol) برای مدیریت و نظارت بر تجهیزات '
                                'شبکه استفاده می\u200cشود. نسخه\u200cهای مختلف SNMP دارای سطوح امنیتی متفاوتی هستند.',
                 'solution': 'اطمینان حاصل کنید که تنها نسخه\u200cهای امن SNMP (نسخه 3) فعال باشند و نسخه\u200cهای '
                             'قدیمی\u200cتر (v1, v2c) غیرفعال شوند. همچنین از community string های قوی استفاده کنید.'},
    '10884': {   'pluginName': 'شناسایی سرور پروتکل زمان شبکه (NTP)',
                 'description': 'سرور NTP روی پورت 123 گوش می\u200cدهد. اگر به صورت ایمن پیکربندی نشده باشد، ممکن است '
                                'اطلاعاتی درباره سیستم فراهم کند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '10663': {   'pluginName': 'شناسایی سرور DHCP',
                 'description': 'این اسکریپت با سرور DHCP راه دور (اگر وجود داشته باشد) تماس گرفته و تلاش می\u200cکند '
                                'اطلاعاتی درباره شبکه بازیابی کند.',
                 'solution': 'فیلترینگ اعمال کنید تا این اطلاعات از شبکه دور نگه داشته شوند و هرگونه گزینه\u200cای که '
                             'استفاده نمی\u200cشود را حذف کنید.'},
    '10551': {   'pluginName': 'شمارش رابط\u200cهای شبکه با درخواست SNMP',
                 'description': 'با ارسال درخواست\u200cهای SNMP با community string مناسب، امکان به دست آوردن فهرست '
                                'رابط\u200cهای شبکه نصب شده روی میزبان راه دور وجود دارد.',
                 'solution': 'اگر از SNMP استفاده نمی\u200cکنید، سرویس SNMP روی میزبان راه دور را غیرفعال کنید یا '
                             'بسته\u200cهای UDP ورودی به پورت 161 را فیلتر کنید.'},
    '10800': {   'pluginName': 'افشای اطلاعات سیستم با جستجوی SNMP',
                 'description': 'با ارسال درخواست\u200cهای SNMP با community string مناسب، امکان به دست آوردن اطلاعات '
                                'سیستم درباره میزبان راه دور وجود دارد.',
                 'solution': 'اگر از SNMP استفاده نمی\u200cکنید، سرویس SNMP روی میزبان راه دور را غیرفعال کنید یا '
                             'بسته\u200cهای UDP ورودی به پورت 161 را فیلتر کنید.'},
    '185519': {   'pluginName': 'شناسایی سرور SNMP',
                  'description': 'سرویس راه دور یک agent SNMP است که داده\u200cهای مدیریتی درباره دستگاه فراهم '
                                 'می\u200cکند.',
                  'solution': 'اگر نیازی به این سرویس نیست آن را غیرفعال کنید یا اگر سرویس لازم است، دسترسی را فقط به '
                              'میزبان\u200cهای داخلی محدود کنید.'},
    '35296': {   'pluginName': 'شناسایی نسخه پروتکل SNMP',
                 'description': 'با ارسال درخواست get-next-request SNMP، امکان تعیین نسخه پروتکل سرویس SNMP راه دور '
                                'وجود دارد.',
                 'solution': 'اگر از SNMP استفاده نمی\u200cکنید، سرویس SNMP روی میزبان راه دور را غیرفعال کنید یا '
                             'بسته\u200cهای UDP ورودی به پورت 161 را فیلتر کنید.'},
    '121010': {   'pluginName': 'شناسایی پروتکل TLS نسخه 1.1',
                  'description': 'سرویس راه دور اتصالات رمزنگاری شده با TLS 1.1 را می\u200cپذیرد. TLS 1.1 از '
                                 'الگوریتم\u200cهای رمزنگاری مدرن پشتیبانی نمی\u200cکند.',
                  'solution': 'پشتیبانی از TLS 1.2 و/یا 1.3 را فعال کنید و پشتیبانی از TLS 1.1 را غیرفعال کنید.'},
    '42822': {   'pluginName': 'شناسایی Strict Transport Security (STS)',
                 'description': 'وب\u200cسرور راه دور Strict Transport Security (STS) را پیاده\u200cسازی کرده است. هدف '
                                'STS اطمینان از این است که ارتباطات همیشه از طریق HTTPS صورت گیرد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '42980': {   'pluginName': 'انقضای گواهینامه SSL - اعتبار آینده',
                 'description': 'گواهینامه SSL برای سرویس فعال SSL راه دور هنوز معتبر نیست.',
                 'solution': 'اطمینان حاصل کنید که ساعت سیستم میزبان سرور Nessus همگام است. اگر همگام است، گواهینامه '
                             'جدید خریداری کنید.'},
    '105161': {   'pluginName': 'شناسایی Cisco Smart Install',
                  'description': 'ویژگی Cisco Smart Install (SMI) روی میزبان راه دور فعال است. اگر نقش SMI Client فعال '
                                 'باشد، ممکن است امکان دسترسی غیرمجاز وجود داشته باشد.',
                  'solution': 'اگر نیازی نیست، ویژگی Smart Install را غیرفعال کنید.'},
    '10881': {   'pluginName': 'نسخه\u200cهای پروتکل SSH پشتیبانی شده',
                 'description': 'این پلاگین نسخه\u200cهای پروتکل SSH که توسط دیمون SSH راه دور پشتیبانی می\u200cشوند '
                                'را تعیین می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '149334': {   'pluginName': 'پذیرش احراز هویت رمز عبور SSH',
                  'description': 'سرور SSH روی میزبان راه دور احراز هویت رمز عبور را می\u200cپذیرد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '153588': {   'pluginName': 'فعال بودن الگوریتم\u200cهای SSH SHA-1 HMAC',
                  'description': 'سرور SSH راه دور برای فعال کردن الگوریتم\u200cهای SHA-1 HMAC پیکربندی شده است. اگرچه '
                                 'NIST به طور رسمی SHA-1 را منسوخ کرده است.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '70657': {   'pluginName': 'الگوریتم\u200cها و زبان\u200cهای پشتیبانی شده SSH',
                 'description': 'این اسکریپت تشخیص می\u200cدهد که کدام الگوریتم\u200cها و زبان\u200cها توسط سرویس راه '
                                'دور برای رمزنگاری، احراز هویت و فشرده\u200cسازی پشتیبانی می\u200cشوند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '10267': {   'pluginName': 'اطلاعات نوع و نسخه سرور SSH',
                 'description': 'با ارسال درخواست احراز هویت خالی، امکان به دست آوردن اطلاعات درباره سرور SSH راه دور '
                                'وجود دارد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '40665': {   'pluginName': 'شناسایی صفحه وب محافظت شده',
                 'description': 'وب\u200cسرور راه دور برای صفحات زیر احراز هویت HTTP نیاز دارد. چندین طرح احراز هویت '
                                'پشتیبانی می\u200cشود.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '51080': {   'pluginName': 'وب\u200cسرور از احراز هویت بنیادی روی HTTPS استفاده می\u200cکند',
                 'description': 'وب\u200cسرور راه دور شامل صفحات وبی است که توسط احراز هویت بنیادی روی HTTPS محافظت '
                                'شده\u200cاند.',
                 'solution': 'اطمینان حاصل کنید که استفاده از احراز هویت HTTP Basic با سیاست\u200cهای امنیتی سازمان '
                             'شما مطابقت دارد.'},
    '84821': {   'pluginName': 'شمارش پروتکل\u200cهای پشتیبانی شده TLS ALPN',
                 'description': 'میزبان راه دور از افزونه TLS ALPN پشتیبانی می\u200cکند. این پلاگین پروتکل\u200cهایی '
                                'که افزونه تبلیغ می\u200cکند را شمارش می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '136318': {   'pluginName': 'شناسایی پروتکل TLS نسخه 1.2',
                  'description': 'سرویس راه دور اتصالات رمزنگاری شده با TLS 1.2 را می\u200cپذیرد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '87242': {   'pluginName': 'شمارش پروتکل\u200cهای پشتیبانی شده TLS NPN',
                 'description': 'میزبان راه دور از افزونه TLS NPN (Transport Layer Security Next Protocol Negotiation) '
                                'پشتیبانی می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '62564': {   'pluginName': 'پروتکل\u200cهای بعدی TLS پشتیبانی شده',
                 'description': 'این اسکریپت تشخیص می\u200cدهد که کدام پروتکل\u200cها توسط سرویس راه دور برای کپسوله '
                                'شدن توسط اتصالات TLS تبلیغ می\u200cشوند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '31422': {   'pluginName': 'شناسایی NAT معکوس/پروکسی میانی',
                 'description': 'NAT معکوس تکنولوژی است که به چندین کامپیوتر اجازه می\u200cدهد سرویس\u200cهای عمومی را '
                                'روی پورت\u200cهای مختلف از طریق یک IP عمومی واحد ارائه دهند.',
                 'solution': 'اطمینان حاصل کنید که این تنظیم توسط سیاست امنیتی شما مجاز است.'},
    '11819': {   'pluginName': 'شناسایی دیمون TFTP',
                 'description': 'میزبان راه دور دیمون TFTP (Trivial File Transfer Protocol) را اجرا می\u200cکند. TFTP '
                                'اغلب توسط روترها و تجهیزات شبکه برای بارگیری فریم\u200cویر استفاده می\u200cشود.',
                 'solution': 'اگر از این سرویس استفاده نمی\u200cکنید، آن را غیرفعال کنید.'},
    '85805': {   'pluginName': 'شناسایی HTTP/2 متن باز',
                 'description': 'میزبان راه دور سرور HTTP را اجرا می\u200cکند که از HTTP/2 بر روی TCP متن باز (h2c) '
                                'پشتیبانی می\u200cکند.',
                 'solution': 'در صورت تمایل ترافیک ورودی به این پورت را محدود کنید.'},
    '155705': {   'pluginName': 'شناسایی وب QNAP QTS/QES/QuTS hero',
                  'description': 'رابط وب QNAP QTS/QES/QuTS hero روی میزبان راه دور را شناسایی می\u200cکند.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '42823': {   'pluginName': 'Strict Transport Security (STS) غیرمطابق',
                 'description': 'وب\u200cسرور راه دور Strict Transport Security را پیاده\u200cسازی کرده است. اما به '
                                'تمام الزامات مشخص شده در RFC 6797 عمل نمی\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '10302': {   'pluginName': 'افشای اطلاعات وب\u200cسرور robots.txt',
                 'description': 'میزبان راه دور شامل فایلی به نام robots.txt است که برای جلوگیری از بازدید '
                                'ربات\u200cهای وب از بخش\u200cهای خاص سایت در نظر گرفته شده است.',
                 'solution': 'محتویات فایل robots.txt سایت را بررسی کنید، به جای ورودی\u200cها در فایل robots.txt از '
                             'تگ\u200cهای Robots META استفاده کنید.'},
    '138330': {   'pluginName': 'شناسایی پروتکل TLS نسخه 1.3',
                  'description': 'سرویس راه دور اتصالات رمزنگاری شده با TLS 1.3 را می\u200cپذیرد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '45410': {   'pluginName': 'عدم تطابق commonName گواهینامه SSL',
                 'description': 'سرویسی که روی میزبان راه دور اجرا می\u200cشود گواهینامه SSL ارائه می\u200cدهد که '
                                'commonName (CN) آن با نام میزبان مطابقت ندارد.',
                 'solution': 'اگر ماشین نام\u200cهای متعددی دارد، اطمینان حاصل کنید که کاربران از طریق نام میزبان DNS '
                             'موجود در گواهینامه به سرویس متصل می\u200cشوند.'},
    '66717': {   'pluginName': 'شناسایی mDNS (شبکه محلی)',
                 'description': 'سرویس راه دور پروتکل Bonjour (که به نام ZeroConf یا mDNS نیز شناخته می\u200cشود) را '
                                'درک می\u200cکند که به کاربر غیرمجاز از راه دور اجازه می\u200cدهد اطلاعاتی دریافت کند.',
                 'solution': 'در صورت تمایل ترافیک ورودی به پورت UDP 5353 را فیلتر کنید.'},
    '104887': {   'pluginName': 'نسخه Samba',
                  'description': 'Nessus توانست با ارسال درخواست احراز هویت، نسخه samba را از سیستم\u200cعامل راه دور '
                                 'به دست آورد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '66334': {   'pluginName': 'گزارش وصله',
                 'description': 'میزبان راه دور فاقد یک یا چند وصله امنیتی است. این پلاگین جدیدترین نسخه هر بسته '
                                'نرم\u200cافزاری نصب شده را لیست می\u200cکند.',
                 'solution': 'وصله\u200cهای فهرست شده در زیر را نصب کنید.'},
    '39520': {   'pluginName': 'شناسایی وصله امنیتی Backported (SSH)',
                 'description': 'وصله\u200cهای امنیتی ممکن است به سرور SSH راه دور backport شده باشند بدون اینکه شماره '
                                'نسخه آن تغییر کند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '181418': {   'pluginName': 'شناسایی OpenSSH',
                  'description': 'سرور SSH مبتنی بر OpenSSH روی میزبان راه دور شناسایی شد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '34850': {   'pluginName': 'Web Server Uses Basic Authentication Without HTTPS',
                 'description': "وب\u200cسرور راه دور شامل صفحات وب است که توسط احراز هویت 'Basic' روی پروتکل متن ساده "
                                'محافظت شده\u200cاند. این موضوع امکان شنود اطلاعات احراز هویت را فراهم می\u200cکند.',
                 'solution': 'اطمینان حاصل کنید که احراز هویت HTTP روی HTTPS منتقل می\u200cشود.'},
    '10674': {   'pluginName': 'افشای نسخه راه دور Microsoft SQL Server با جستجوی UDP',
                 'description': 'Microsoft SQL server دارای عملکردی است که کاربران راه دور می\u200cتوانند از سرور '
                                'پایگاه داده درباره نسخه جستجو کنند.',
                 'solution': 'اگر تنها یک نمونه SQL روی میزبان راه دور نصب شده، فیلتر کردن ترافیک ورودی به پورت '
                             '1434/udp را در نظر بگیرید.'},
    '141118': {   'pluginName': 'وضعیت اعتبار هدف بر اساس پروتکل احراز هویت - اعتبار معتبر ارائه شده',
                  'description': 'Nessus توانست تشخیص دهد که اعتبار معتبر برای پروتکل احراز هویت موجود روی هدف ارائه '
                                 'شده است.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '152743': {   'pluginName': 'دستورات کشف نرم\u200cافزار Unix در دسترس نیست',
                  'description': 'Nessus با مشکلاتی در اجرای دستورات روی میزبان هدف مواجه شده که برای یافتن '
                                 'نرم\u200cافزارهای نصب نشده از طریق مدیر بسته استفاده می\u200cشوند.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '117887': {   'pluginName': 'ارزیابی وصله امنیتی سیستم\u200cعامل در دسترس است',
                  'description': 'Nessus توانست با ورود به میزبان راه دور و اجرای دستورات، سطح وصله\u200cهای امنیتی '
                                 'سیستم\u200cعامل را تعیین کند.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '110095': {   'pluginName': 'مسائل اعتبار هدف بر اساس پروتکل احراز هویت - هیچ مسئله\u200cای یافت نشد',
                  'description': 'اعتبار معتبر برای پروتکل احراز هویت روی هدف راه دور ارائه شد و Nessus هیچ مشکلی را '
                                 'شناسایی نکرد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '45433': {   'pluginName': 'اطلاعات حافظه (از طریق DMI)',
                 'description': 'با استفاده از رابط SMBIOS (که به نام DMI نیز شناخته می\u200cشود)، امکان بازیابی '
                                'اطلاعات درباره حافظه سیستم راه دور وجود داشت.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '45432': {   'pluginName': 'اطلاعات پردازنده (از طریق DMI)',
                 'description': 'Nessus توانست اطلاعاتی درباره سخت\u200cافزار سیستم راه دور بازیابی کند، مانند نوع '
                                'پردازنده، سرعت و سازنده آن.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '35351': {   'pluginName': 'شمارش اطلاعات سیستم (از طریق DMI)',
                 'description': 'با استفاده از رابط SMBIOS (که به نام DMI نیز شناخته می\u200cشود)، امکان بازیابی '
                                'اطلاعات درباره سیستم راه دور وجود داشت.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '34098': {   'pluginName': 'اطلاعات BIOS (SSH)',
                 'description': 'با استفاده از SMBIOS و UEFI، امکان به دست آوردن اطلاعات BIOS وجود داشت.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '179200': {   'pluginName': 'شمارش پیکربندی مسیریابی شبکه از طریق SSH',
                  'description': 'Nessus was able to retrieve network routing information the remote host....',
                  'solution': 'n/a...'},
    '201456': {   'pluginName': 'پایان عمر Canonical Ubuntu Linux (18.04.x)',
                  'description': 'بر اساس نسخه آن، Canonical Ubuntu Linux نسخه 18.04.x است. بنابراین دیگر نگهداری '
                                 'نمی\u200cشود و پشتیبانی امنیتی ندارد.',
                  'solution': 'به نسخه\u200cای از Canonical Ubuntu Linux که در حال حاضر پشتیبانی می\u200cشود ارتقا '
                              'دهید.'},
    '200807': {   'pluginName': 'کتابخانه urllib3 Python کمتر از 1.26.19، کمتر از 2.2.2 (CVE-2024-37891)',
                  'description': 'urllib3 یک کتابخانه کلاینت HTTP کاربرپسند برای Python است. هنگام استفاده از پشتیبانی '
                                 'پروکسی urllib3 با ProxyManager، ممکن است آسیب\u200cپذیری امنیتی وجود داشته باشد.',
                  'solution': 'به نسخه urllib3 1.26.19، 2.2.2 یا بالاتر ارتقا دهید.'},
    '168980': {   'pluginName': 'شمارش متغیرهای PATH',
                  'description': 'متغیرهای PATH کاربر فعلی اسکن را شمارش می\u200cکند.',
                  'solution': 'اطمینان حاصل کنید که دایرکتوری\u200cهای فهرست شده اینجا با سیاست شرکتی مطابقت دارند.'},
    '171410': {   'pluginName': 'شناسایی روش تخصیص IP',
                  'description': 'روش تخصیص آدرس IP (استاتیک/پویا) را شمارش می\u200cکند.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '193143': {   'pluginName': 'اطلاعات منطقه زمانی Linux',
                  'description': 'Nessus توانست اطلاعات منطقه زمانی را از میزبان Linux راه دور جمع\u200cآوری کند.',
                  'solution': 'هیچ اقدامی لازم نیست.'},
    '156000': {   'pluginName': 'Apache Log4j نصب شده (Linux / Unix)',
                  'description': 'یک یا چند نمونه از Apache Log4j، یک API لاگ\u200cگیری، روی میزبان Linux / Unix راه '
                                 'دور نصب شده است.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '182774': {   'pluginName': 'Curl نصب شده (Linux / Unix)',
                  'description': 'Curl (که به عنوان curl و cURL نیز شناخته می\u200cشود) روی میزبان Linux / Unix راه '
                                 'دور نصب شده است.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '182848': {   'pluginName': 'libcurl نصب شده (Linux / Unix)',
                  'description': 'libcurl روی میزبان Linux / Unix راه دور نصب شده است. اطلاعات اضافی: مسیرهای بیشتری '
                                 'ممکن است در آینده اضافه شوند.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '168007': {   'pluginName': 'OpenSSL نصب شده (Linux)',
                  'description': 'OpenSSL روی میزبان Linux راه دور شناسایی شد. timeout پلاگین را می\u200cتوان روی '
                                 'مقدار سفارشی غیر از پیش\u200cفرض تنظیم کرد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '151883': {   'pluginName': 'Libgcrypt نصب شده (Linux/UNIX)',
                  'description': 'Libgcrypt، یک کتابخانه رمزنگاری، روی میزبان راه دور یافت شد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '189731': {   'pluginName': 'Vim نصب شده (Linux)',
                  'description': 'Vim روی میزبان Linux راه دور نصب شده است.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '192709': {   'pluginName': 'Tukaani XZ Utils نصب شده (Linux / Unix)',
                  'description': 'Tukaani XZ Utils روی میزبان Linux / Unix راه دور نصب شده است. XZ Utils شامل چندین '
                                 'جزء است شامل ابزارهای فشرده\u200cسازی و کتابخانه\u200cها.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '186361': {   'pluginName': 'VMWare Tools یا Open VM Tools نصب شده (Linux)',
                  'description': 'VMWare Tools یا Open VM Tools روی میزبان Linux راه دور شناسایی شد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '56468': {   'pluginName': 'زمان آخرین راه\u200cاندازی سیستم',
                 'description': 'با استفاده از اعتبارات ارائه شده، Nessus توانست تعیین کند که میزبان آخرین بار چه '
                                'زمانی راه\u200cاندازی شده است.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '25203': {   'pluginName': 'شمارش رابط\u200cهای IPv4 از طریق SSH',
                 'description': 'Nessus توانست با اتصال به میزبان راه دور از طریق SSH، رابط\u200cهای شبکه پیکربندی شده '
                                'با آدرس\u200cهای IPv4 را شمارش کند.',
                 'solution': 'هرگونه رابط IPv4 استفاده نشده را غیرفعال کنید.'},
    '25202': {   'pluginName': 'شمارش رابط\u200cهای IPv6 از طریق SSH',
                 'description': 'Nessus توانست با اتصال به میزبان راه دور از طریق SSH، رابط\u200cهای شبکه پیکربندی شده '
                                'با آدرس\u200cهای IPv6 را شمارش کند.',
                 'solution': 'اگر واقعاً از IPv6 استفاده نمی\u200cکنید، آن را غیرفعال کنید. ورنه هرگونه رابط IPv6 '
                             'استفاده نشده را غیرفعال کنید.'},
    '33276': {   'pluginName': 'شمارش آدرس\u200cهای MAC از طریق SSH',
                 'description': 'Nessus توانست با اتصال به میزبان راه دور از طریق SSH با اعتبارات ارائه شده، '
                                'آدرس\u200cهای MAC را شمارش کند.',
                 'solution': 'هرگونه رابط استفاده نشده را غیرفعال کنید.'},
    '170170': {   'pluginName': 'شمارش پیکربندی رابط شبکه از طریق SSH',
                  'description': 'Nessus توانست داده\u200cهای رابط شبکه روی میزبان راه دور را تجزیه و تحلیل کند.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '123678': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-3931-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '125141': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-3981-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '125724': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری کرنل Linux (USN-4007-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب\u200cپذیری '
                                 'مرجع شده قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '125998': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4017-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '126374': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : به\u200cروزرسانی کرنل Linux (USN-4041-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '126948': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4068-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '127889': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4094-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '128475': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4115-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '128680': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : رگرسیون کرنل Linux (USN-4115-2)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '129049': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4135-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '129490': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4144-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '130151': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4162-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '130965': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4185-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '131013': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری و رگرسیون کرنل Linux (USN-4185-3)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '131564': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4210-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '132691': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4227-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '133294': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4255-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '133800': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4287-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '134660': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4302-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '135269': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4318-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '136088': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4345-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '136710': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4363-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '137300': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4390-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '137849': {   'pluginName': 'Ubuntu 18.04 LTS / 20.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-4404-2)',
                  'description': 'The remote Ubuntu 18.04 LTS / 20.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '138139': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4414-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '138835': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4426-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '140183': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4485-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '140450': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS : Linux kernel آسیب\u200cپذیری (USN-4489-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS host has a package installed '
                                 'that is affected by...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '140722': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4526-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '141448': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4578-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '141541': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها '
                                '(USN-4591-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS host has a package installed '
                                 'that is affected by...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '142721': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS : Linux kernel آسیب\u200cپذیری (USN-4627-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS host has a package installed '
                                 'that is affected by...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '143445': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4660-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '144112': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : رگرسیون کرنل Linux (USN-4660-2)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '144749': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4680-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '144869': {   'pluginName': 'Ubuntu 18.04 LTS / 20.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-4689-2)',
                  'description': 'The remote Ubuntu 18.04 LTS / 20.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '145234': {   'pluginName': 'Ubuntu 18.04 LTS / 20.04 LTS : Linux kernel به\u200cروزرسانی (USN-4689-4)',
                  'description': 'The remote Ubuntu 18.04 LTS / 20.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '145007': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS : Linux kernel آسیب\u200cپذیری (USN-4694-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS host has a package installed '
                                 'that is affected by...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '145518': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : Linux kernel آسیب\u200cپذیری (USN-4710-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '147983': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4749-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '147992': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4877-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '147972': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4883-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '148108': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4890-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '148493': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4907-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '148691': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-4916-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '149410': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-4946-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '150155': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-4979-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '150952': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5003-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '151920': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5018-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '152640': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5044-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '153177': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5073-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '153569': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS : Linux kernel آسیب\u200cپذیری (USN-5086-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS host has a package installed '
                                 'that is affected by...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '153797': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5094-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '154273': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5114-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '154972': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5136-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '155747': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5164-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '156484': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5209-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '157352': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5268-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '158249': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5298-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '158728': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5319-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '159143': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5339-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '159372': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری (USN-5357-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by a vulnerabi...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '160065': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5385-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '161060': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5418-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '161809': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS / 22.04 LTS : Linux kernel '
                                'آسیب\u200cپذیری\u200cها (USN-5443-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS / 22.04 LTS host has a package '
                                 'installed that is...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '161954': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5466-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '162394': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS / 22.04 LTS : Linux kernel '
                                'آسیب\u200cپذیری\u200cها (USN-5485-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS / 22.04 LTS host has a package '
                                 'installed that is...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '162552': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS : Linux kernel آسیب\u200cپذیری (USN-5493-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS host has a package installed '
                                 'that is affected by...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '163111': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5515-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '164013': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-5560-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '164587': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری کرنل Linux (USN-5591-3)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر آسیب\u200cپذیری '
                                 'مرجع شده قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '165286': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5621-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '166008': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-5669-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '167770': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5727-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '168349': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-5757-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '169692': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-5790-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '170011': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها '
                                '(USN-5804-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS host has a package installed '
                                 'that is affected by...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '171263': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-5854-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '172134': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-5920-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '173654': {   'pluginName': 'Ubuntu 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-5984-1)',
                  'description': 'میزبان Ubuntu 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '174459': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-6029-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '174907': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS : Linux kernel آسیب\u200cپذیری (USN-6047-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS / 20.04 LTS host has a package installed '
                                 'that is affected by...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '175884': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-6081-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '176565': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها (USN-6130-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 LTS host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '178654': {   'pluginName': 'رگرسیون کرنل لینوکس در Ubuntu 16.04 ESM / 18.04 LTS (USN-6191-1)',
                  'description': 'در میزبان اوبونتو بسته کرنل لینوکسی نصب شده است که تحت تأثیر آسیب\u200cپذیری یا خطای '
                                 'رگرسیون گزارش\u200cشده در اعلان امنیتی USN-6191-1 قرار دارد.',
                  'solution': 'بسته\u200cهای کرنل تحت تأثیر را از طریق مخازن رسمی Ubuntu به\u200cروزرسانی کرده و سیستم '
                              'را راه\u200cاندازی مجدد کنید.'},
    '178913': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب\u200cپذیری\u200cها (USN-6252-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '180532': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب\u200cپذیری\u200cها (USN-6342-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '181899': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب\u200cپذیری\u200cها (USN-6396-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '183457': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب\u200cپذیری\u200cها (USN-6440-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '186083': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب\u200cپذیری\u200cها (USN-6494-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '189608': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Linux kernel آسیب\u200cپذیری\u200cها (USN-6604-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 ESM host has a package installed that is '
                                 'affected by multiple vu...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '190855': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-6647-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '192222': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-6701-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '193593': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : Linux kernel آسیب\u200cپذیری\u200cها '
                                '(USN-6740-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has a package installed '
                                 'that is affected by...',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '197215': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-6777-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '201860': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-6866-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '204834': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-6926-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '206075': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-6972-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '33851': {   'pluginName': 'سرویس\u200cهای شبکه خارج از مدیریت سیستم بسته\u200cبندی',
                 'description': 'برخی پردازش\u200cهای سرویس\u200cدهنده (Daemon) در حال اجرا روی سیستم\u200cعامل، متعلق '
                                'به بسته\u200cهای نصب\u200cشده دستی هستند و توسط مدیر بسته سیستم\u200cعامل (مانند apt '
                                'یا rpm) مدیریت و به\u200cروزرسانی نمی\u200cشوند.',
                 'solution': 'تا حد امکان از بسته\u200cهای رسمی ارائه\u200cشده توسط توزیع سیستم\u200cعامل استفاده کنید '
                             'و برای نرم\u200cافزارهای نصب\u200cشده دستی برنامه منظم به\u200cروزرسانی امنیتی داشته '
                             'باشید.'},
    '207588': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : آسیب\u200cپذیری\u200cهای کرنل Linux (USN-7028-1)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارد.',
                  'solution': 'بسته کرنل تحت تأثیر را به\u200cروزرسانی کنید.'},
    '157358': {   'pluginName': 'دستگاه\u200cهای ماونت شده Linux',
                  'description': 'اطلاعات دستگاه\u200cهای ماونت شده روی ماشین هدف را در زمان اسکن با استفاده از '
                                 'دستورات زیر گزارش می\u200cدهد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '110483': {   'pluginName': 'اطلاعات پروسه\u200cهای در حال اجرا Unix / Linux',
                  'description': 'گزارش تولید شده جزئیات پروسه\u200cهای در حال اجرا روی ماشین هدف را در زمان اسکن '
                                 'نمایش می\u200cدهد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '95928': {   'pluginName': 'شمارش فهرست کاربران Linux',
                 'description': 'با استفاده از اعتبارات ارائه شده، Nessus توانست کاربران و گروه\u200cهای محلی روی '
                                'میزبان راه دور را شمارش کند.',
                 'solution': 'هیچ اقدامی لازم نیست.'},
    '83303': {   'pluginName': 'Unix / Linux - اطلاعات کاربران محلی : رمزهای عبور هرگز منقضی نمی\u200cشوند',
                 'description': 'با استفاده از اعتبارات ارائه شده، Nessus توانست کاربران محلی فعال را فهرست کند که رمز '
                                'عبورشان هرگز منقضی نمی\u200cشود.',
                 'solution': 'به کاربران اجازه دهید یا آنها را ملزم کنید که رمز عبورشان را به طور منظم تغییر دهند.'},
    '25221': {   'pluginName': 'شمارش شنونده\u200cهای راه دور (Linux / AIX)',
                 'description': 'با ورود به میزبان راه دور با اعتبارات ارائه شده، Nessus توانست نام سرویس\u200cهایی که '
                                'روی پورت\u200cهای مختلف گوش می\u200cدهند را به دست آورد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '22869': {   'pluginName': 'شمارش نرم\u200cافزار (SSH)',
                 'description': 'Nessus توانست با فراخوانی دستورات مناسب، فهرست نرم\u200cافزارهای نصب شده روی میزبان '
                                'راه دور را تهیه کند.',
                 'solution': 'هرگونه نرم\u200cافزاری که با سیاست استفاده قابل قبول و امنیتی سازمان شما مطابقت ندارد را '
                             'حذف کنید.'},
    '163326': {   'pluginName': 'Tenable Nessus نصب شده (Linux)',
                  'description': 'Tenable Nessus روی میزبان Linux راه دور نصب شده است.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '178778': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Avahi آسیب\u200cپذیری (USN-6129-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '176714': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : Python آسیب\u200cپذیری '
                                '(USN-6139-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای '
                                 'بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '176745': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS : nghttp2 آسیب\u200cپذیری (USN-6142-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS راه دور دارای بسته\u200cهای نصب شده '
                                 'است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '177108': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : Vim '
                                'آسیب\u200cپذیری\u200cها (USN-6154-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای '
                                 'بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '177352': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Requests آسیب\u200cپذیری (USN-6155-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای python-requests و/یا python3-requests تحت تأثیر را به\u200cروزرسانی '
                              'کنید.'},
    '183410': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : GLib آسیب\u200cپذیری\u200cها (USN-6165-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '177431': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : libcap2 آسیب\u200cپذیری (USN-6166-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '177453': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : libx11 آسیب\u200cپذیری (USN-6168-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '178445': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Bind آسیب\u200cپذیری (USN-6183-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '178326': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : CUPS آسیب\u200cپذیری (USN-6184-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '181839': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : AccountsService آسیب\u200cپذیری (USN-6190-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '177901': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : OpenLDAP آسیب\u200cپذیری (USN-6197-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '177900': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : GNU Screen آسیب\u200cپذیری (USN-6198-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری قرار دارد.',
                  'solution': 'بسته screen تحت تأثیر را به\u200cروزرسانی کنید.'},
    '178283': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : LibTIFF آسیب\u200cپذیری\u200cها (USN-6229-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '181247': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : curl آسیب\u200cپذیری\u200cها (USN-6237-3)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '179075': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : OpenSSH آسیب\u200cپذیری (USN-6242-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '178940': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : Open VM Tools '
                                'آسیب\u200cپذیری (USN-6257-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای '
                                 'بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '178948': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS : Open-iSCSI آسیب\u200cپذیری\u200cها '
                                '(USN-6259-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS راه دور دارای بسته\u200cهای نصب شده '
                                 'است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای iscsiuio و/یا open-iscsi تحت تأثیر را به\u200cروزرسانی کنید.'},
    '179306': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS : Vim آسیب\u200cپذیری\u200cها '
                                '(USN-6270-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS راه دور دارای '
                                 'بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '179597': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS : OpenSSH به\u200cروزرسانی (USN-6279-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS راه دور دارای بسته\u200cهای نصب شده '
                                 'است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '183789': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : MySQL آسیب\u200cپذیری (USN-6288-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '179893': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : LibTIFF '
                                'آسیب\u200cپذیری\u200cها (USN-6290-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای '
                                 'بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '180004': {   'pluginName': 'Ubuntu 18.04 ESM / 20.04 LTS / 22.04 LTS : Vim آسیب\u200cپذیری\u200cها (USN-6302-1)',
                  'description': 'میزبان Ubuntu 18.04 ESM / 20.04 LTS / 22.04 LTS راه دور دارای بسته\u200cهای نصب شده '
                                 'است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '180321': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS : elfutils آسیب\u200cپذیری\u200cها '
                                '(USN-6322-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS راه دور دارای بسته\u200cهای نصب شده '
                                 'است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '180472': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : BusyBox آسیب\u200cپذیری\u200cها (USN-6335-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '181129': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Python آسیب\u200cپذیری (USN-6354-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '181883': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : CUPS آسیب\u200cپذیری (USN-6361-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '181838': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Open VM Tools آسیب\u200cپذیری (USN-6365-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای open-vm-tools، open-vm-tools-desktop و/یا open-vm-tools-dev تحت تأثیر را '
                              'به\u200cروزرسانی کنید.'},
    '181451': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS : gawk آسیب\u200cپذیری '
                                '(USN-6373-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS راه دور دارای بسته نصب '
                                 'شده است که تحت تأثیر قرار دارد.',
                  'solution': 'بسته gawk تحت تأثیر را به\u200cروزرسانی کنید.'},
    '181560': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : GNU binutils آسیب\u200cپذیری\u200cها (USN-6381-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '181765': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : CUPS آسیب\u200cپذیری (USN-6391-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '183232': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Python آسیب\u200cپذیری (USN-6394-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '181944': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Python آسیب\u200cپذیری (USN-6400-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '182420': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : LibTomMath '
                                'آسیب\u200cپذیری (USN-6402-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای '
                                 'بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای libtommath-dev، libtommath0 و/یا libtommath1 تحت تأثیر را '
                              'به\u200cروزرسانی کنید.'},
    '182843': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : libx11 آسیب\u200cپذیری\u200cها (USN-6407-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '182531': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : GNU binutils آسیب\u200cپذیری\u200cها (USN-6413-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '182789': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Bind آسیب\u200cپذیری (USN-6421-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '182769': {   'pluginName': 'Ubuntu 18.04 ESM / 20.04 LTS / 22.04 LTS : Vim آسیب\u200cپذیری\u200cها (USN-6420-1)',
                  'description': 'میزبان Ubuntu 18.04 ESM / 20.04 LTS / 22.04 LTS راه دور دارای بسته\u200cهای نصب شده '
                                 'است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '182891': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : LibTIFF '
                                'آسیب\u200cپذیری (USN-6428-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای '
                                 'بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '182932': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : curl آسیب\u200cپذیری (USN-6429-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '183384': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : OpenSSL آسیب\u200cپذیری\u200cها (USN-6435-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '183834': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : ncurses آسیب\u200cپذیری (USN-6451-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '183889': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : Vim '
                                'آسیب\u200cپذیری\u200cها (USN-6452-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور '
                                 'دارای بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '186613': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Open VM Tools آسیب\u200cپذیری\u200cها (USN-6463-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای open-vm-tools، open-vm-tools-desktop و/یا open-vm-tools-dev تحت تأثیر را '
                              'به\u200cروزرسانی کنید.'},
    '184161': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Kerberos آسیب\u200cپذیری (USN-6467-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '185342': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : urllib3 '
                                'آسیب\u200cپذیری\u200cها (USN-6473-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور '
                                 'دارای بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای python-urllib3 و/یا python3-urllib3 تحت تأثیر را به\u200cروزرسانی کنید.'},
    '185569': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : procps-ng '
                                'آسیب\u200cپذیری (USN-6477-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور '
                                 'دارای بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '186016': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : Avahi '
                                'آسیب\u200cپذیری\u200cها (USN-6487-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور '
                                 'دارای بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '187680': {   'pluginName': 'Ubuntu 18.04 ESM : GnuTLS آسیب\u200cپذیری (USN-6499-2)',
                  'description': 'میزبان Ubuntu 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری مرجع شده قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '186225': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS : LibTIFF '
                                'آسیب\u200cپذیری\u200cها (USN-6512-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS راه دور دارای '
                                 'بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '186226': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : Python آسیب\u200cپذیری\u200cها (USN-6513-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '189108': {   'pluginName': 'Ubuntu 18.04 ESM : PostgreSQL آسیب\u200cپذیری\u200cها (USN-6538-2)',
                  'description': 'میزبان Ubuntu 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '186676': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 : GNU C Library '
                                'آسیب\u200cپذیری\u200cها (USN-6541-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 راه دور دارای '
                                 'بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '186711': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : GNU Tar '
                                'آسیب\u200cپذیری (USN-6543-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور '
                                 'دارای بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'Update the affected tar and / or tar-scripts packages....'},
    '186991': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 : Vim '
                                'آسیب\u200cپذیری\u200cها (USN-6557-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.04 / 23.10 راه دور '
                                 'دارای بسته\u200cهای نصب شده است که تحت تأثیر قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '187955': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : OpenSSH آسیب\u200cپذیری\u200cها (USN-6560-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '201049': {   'pluginName': 'Ubuntu 18.04 LTS : SQLite آسیب\u200cپذیری (USN-6566-2)',
                  'description': 'The remote Ubuntu 18.04 LTS host has packages installed that are affected by a '
                                 'vulnerability as refe...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '188054': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : MySQL آسیب\u200cپذیری\u200cها (USN-6583-1)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '192577': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : PAM آسیب\u200cپذیری (USN-6588-2)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that '
                                 'are affected by...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '189998': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM : libssh آسیب\u200cپذیری\u200cها (USN-6592-2)',
                  'description': 'میزبان Ubuntu 16.04 ESM / 18.04 ESM راه دور دارای بسته\u200cهای نصب شده است که تحت '
                                 'تأثیر آسیب\u200cپذیری\u200cهای متعددی قرار دارند.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '189537': {   'pluginName': 'Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.10 : Jinja2 '
                                'آسیب\u200cپذیری\u200cها (USN-6599-1)',
                  'description': 'The remote Ubuntu 16.04 ESM / 18.04 ESM / 20.04 LTS / 22.04 LTS / 23.10 host has '
                                 'packages installed ...',
                  'solution': 'Update the affected python-jinja2 and / or python3-jinja2 packages....'},
    '190449': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : OpenSSL آسیب\u200cپذیری\u200cها (USN-6632-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS host has packages installed that are '
                                 'affected by multiple vu...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '190598': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : shadow '
                                'آسیب\u200cپذیری (USN-6640-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 '
                                 'host has package...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '190689': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : curl آسیب\u200cپذیری (USN-6641-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS host has packages installed that are '
                                 'affected by a vulnerabi...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '190713': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 23.10 : LibTIFF '
                                'آسیب\u200cپذیری\u200cها (USN-6644-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 23.10 host has '
                                 'packages installed ...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '191794': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : libxml2 آسیب\u200cپذیری (USN-6658-2)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that '
                                 'are affected by...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '191054': {   'pluginName': 'Ubuntu 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : OpenSSL به\u200cروزرسانی '
                                '(USN-6663-1)',
                  'description': 'The remote Ubuntu 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has packages '
                                 'installed that are aff...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '191066': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : less آسیب\u200cپذیری '
                                '(USN-6664-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has a '
                                 'package installed...',
                  'solution': 'Update the affected less package....'},
    '191499': {   'pluginName': 'Ubuntu 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : python-cryptography '
                                'آسیب\u200cپذیری\u200cها (USN-6673-1)',
                  'description': 'The remote Ubuntu 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has packages '
                                 'installed that are aff...',
                  'solution': 'Update the affected python-cryptography and / or python3-cryptography packages....'},
    '191736': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : ncurses آسیب\u200cپذیری (USN-6684-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that '
                                 'are affected by...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '192219': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : Vim '
                                'آسیب\u200cپذیری (USN-6698-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 '
                                 'host has package...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '192404': {   'pluginName': 'Ubuntu 18.04 LTS : OpenSSL آسیب\u200cپذیری\u200cها (USN-6709-1)',
                  'description': 'The remote Ubuntu 18.04 LTS host has packages installed that are affected by '
                                 'multiple vulnerabilitie...',
                  'solution': 'Update the affected libssl1.0-dev, libssl1.0.0 and / or openssl1.0 packages....'},
    '192630': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : curl آسیب\u200cپذیری (USN-6718-2)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS host has packages installed that are '
                                 'affected by a vulnerabi...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '193082': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : Bind آسیب\u200cپذیری\u200cها (USN-6723-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that '
                                 'are affected by...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '193362': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : klibc '
                                'آسیب\u200cپذیری\u200cها (USN-6736-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 '
                                 'host has package...',
                  'solution': 'Update the affected klibc-utils, libklibc and / or libklibc-dev packages....'},
    '193704': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : LXD آسیب\u200cپذیری (USN-6738-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS host has packages installed that are '
                                 'affected by a vulnerabi...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '193905': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : nghttp2 '
                                'آسیب\u200cپذیری\u200cها (USN-6754-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 host has '
                                 'packages installed ...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '194474': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS. '
                                ': less آسیب\u200cپذیری (USN-6756-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 '
                                 '/ 24.04 LTS. hos...',
                  'solution': 'Update the affected less package....'},
    '194950': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : GNU C Library آسیب\u200cپذیری\u200cها '
                                '(USN-6762-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that '
                                 'are affected by...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '197569': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : idna '
                                'آسیب\u200cپذیری (USN-6780-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS '
                                 'host has package...',
                  'solution': 'Update the affected pypy-idna, python-idna and / or python3-idna packages....'},
    '198044': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS '
                                ': Jinja2 آسیب\u200cپذیری (USN-6787-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 '
                                 '/ 24.04 LTS host...',
                  'solution': 'Update the affected python-jinja2 and / or python3-jinja2 packages....'},
    '198244': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : GNU C '
                                'Library آسیب\u200cپذیری\u200cها (USN-6804-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS '
                                 'host has package...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '200128': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : GDK-PixBuf '
                                'آسیب\u200cپذیری (USN-6806-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS '
                                 'host has package...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '200307': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS '
                                ': LibTIFF آسیب\u200cپذیری (USN-6827-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 '
                                 '/ 24.04 LTS host...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '200879': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS : CUPS '
                                'آسیب\u200cپذیری (USN-6844-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 / 24.04 LTS '
                                 'host has package...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '201126': {   'pluginName': 'رگرسیون CUPS در Ubuntu 16.04 تا 24.04 (USN-6844-2)',
                  'description': 'میزبان اوبونتو راه دور دارای بسته\u200cهای سیستم چاپ CUPS است که تحت تأثیر رگرسیون '
                                 'گزارش\u200cشده در اعلان USN-6844-2 قرار دارد.',
                  'solution': 'بسته\u200cهای تحت تأثیر را به آخرین نسخه ارائه\u200cشده در مخازن Ubuntu '
                              'به\u200cروزرسانی کنید.'},
    '201110': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : Wget آسیب\u200cپذیری (USN-6852-2)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری قرار دارد.',
                  'solution': 'Update the affected wget package....'},
    '202187': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 : Python '
                                'آسیب\u200cپذیری\u200cها (USN-6891-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 23.10 '
                                 'host has package...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '204962': {   'pluginName': 'Ubuntu 18.04 LTS : Bind آسیب\u200cپذیری\u200cها (USN-6909-2)',
                  'description': 'The remote Ubuntu 18.04 LTS host has packages installed that are affected by '
                                 'multiple vulnerabilitie...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '206015': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS : curl آسیب\u200cپذیری (USN-6944-2)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS host has packages installed that '
                                 'are affected by...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '205195': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : '
                                'Kerberos آسیب\u200cپذیری\u200cها (USN-6947-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 '
                                 'LTS host has pac...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '205444': {   'pluginName': 'Ubuntu 14.04 LTS / 18.04 LTS / 20.04 LTS : Libcroco آسیب\u200cپذیری\u200cها '
                                '(USN-6958-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 18.04 LTS / 20.04 LTS host has packages installed that '
                                 'are affected by...',
                  'solution': 'Update the affected libcroco-tools, libcroco3 and / or libcroco3-dev packages....'},
    '206590': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : '
                                'Twisted آسیب\u200cپذیری\u200cها (USN-6988-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 '
                                 'LTS host has pac...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '206625': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : Vim '
                                'آسیب\u200cپذیری\u200cها (USN-6993-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 '
                                 'LTS host has pac...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '206788': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : LibTIFF '
                                'آسیب\u200cپذیری (USN-6997-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS host has '
                                 'packages instal...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '207059': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 24.04 LTS : Expat '
                                'آسیب\u200cپذیری\u200cها (USN-7000-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 24.04 LTS host has '
                                 'packages instal...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '207058': {   'pluginName': 'Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : '
                                'Setuptools آسیب\u200cپذیری (USN-7002-1)',
                  'description': 'The remote Ubuntu 14.04 LTS / 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 '
                                 'LTS host has pac...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '207462': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS : Python آسیب\u200cپذیری\u200cها '
                                '(USN-7015-2)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS host has packages '
                                 'installed that are...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '207976': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS : Python آسیب\u200cپذیری '
                                '(USN-7015-3)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS host has packages '
                                 'installed that are...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '207439': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : Git آسیب\u200cپذیری\u200cها (USN-7023-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS host has packages installed that are '
                                 'affected by multiple vu...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '207800': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS : ca-certificates به\u200cروزرسانی (USN-7034-2)',
                  'description': 'میزبان Ubuntu 16.04 LTS / 18.04 LTS راه دور دارای بسته نصب شده است که تحت تأثیر '
                                 'آسیب\u200cپذیری قرار دارد.',
                  'solution': 'Update the affected ca-certificates package....'},
    '207799': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : APR '
                                'آسیب\u200cپذیری (USN-7038-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS host has '
                                 'packages instal...',
                  'solution': 'Update the affected libapr1, libapr1-dev and / or libapr1t64 packages....'},
    '207823': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS : ConfigObj آسیب\u200cپذیری '
                                '(USN-7040-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS host has packages '
                                 'installed that are...',
                  'solution': 'Update the affected python-configobj and / or python3-configobj packages....'},
    '207994': {   'pluginName': 'Ubuntu 18.04 LTS : CUPS آسیب\u200cپذیری (USN-7041-2)',
                  'description': 'The remote Ubuntu 18.04 LTS host has packages installed that are affected by a '
                                 'vulnerability as refe...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '207996': {   'pluginName': 'Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS : Vim '
                                'آسیب\u200cپذیری (USN-7048-1)',
                  'description': 'The remote Ubuntu 16.04 LTS / 18.04 LTS / 20.04 LTS / 22.04 LTS / 24.04 LTS host has '
                                 'packages instal...',
                  'solution': 'بسته\u200cهای تحت تأثیر را به\u200cروزرسانی کنید.'},
    '198218': {   'pluginName': 'شناسایی اشتراک Ubuntu Pro',
                  'description': 'میزبان اوبونتو راه دور دارای اشتراک فعال Ubuntu Pro برای دریافت '
                                 'به\u200cروزرسانی\u200cهای امنیتی گسترده است.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '55472': {   'pluginName': 'نام میزبان دستگاه (Device Hostname)',
                 'description': 'این پلاگین نام میزبان (Hostname) سیستم هدف را که از طریق SSH یا WMI جمع\u200cآوری شده '
                                'است گزارش می\u200cدهد.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '97993': {   'pluginName': 'شناسایی سیستم\u200cعامل و فهرست نرم\u200cافزارهای نصب\u200cشده از طریق SSH v2',
                 'description': 'اسکنر Nessus توانست از طریق پروتکل SSH v2 وارد میزبان راه دور شود و اطلاعات '
                                'سیستم\u200cعامل و فهرست بسته\u200cها/نرم\u200cافزارهای نصب\u200cشده را استخراج کند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '10147': {   'pluginName': 'شناسایی سرور Nessus',
                 'description': 'یک سرویس (Daemon) اسکنر Nessus روی پورت میزبان راه دور در حال شنود است.',
                 'solution': 'اطمینان حاصل کنید نصب و فعال\u200cسازی سرویس Nessus مجاز بوده و دسترسی به پورت مدیریتی '
                             'آن به IPهای مدیران شبکه محدود شده باشد.'},
    '64582': {   'pluginName': 'اطلاعات اتصالات شبکه (Netstat)',
                 'description': 'این پلاگین فهرست پورت\u200cهای در حال شنود و اتصالات فعال شبکه را که از خروجی '
                                'ابزارهای سیستم جمع\u200cآوری شده گزارش می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است. پورت\u200cها و اتصالات مشکوک یا غیرضروری را بررسی نمایید.'},
    '14272': {   'pluginName': 'اسکن پورت با Netstat از طریق SSH',
                 'description': 'اسکنر Nessus توانست با اجرای دستور netstat از طریق نشست SSH پورت\u200cهای باز و در '
                                'حال شنود میزبان را فهرست\u200cبرداری کند.',
                 'solution': 'این پلاگین اطلاعاتی است. پورت\u200cهای باز غیرضروری را بررسی و مسدود کنید.'},
    '24786': {   'pluginName': 'اسکن ویندوز بدون دسترسی مدیریتی (Admin Privileges)',
                 'description': 'اسکنر Nessus اعتبارنامه SMB دریافت کرده اما حساب کاربری ارائه\u200cشده فاقد دسترسی '
                                'مدیریتی (Administrator) روی میزبان هدف بوده است؛ در نتیجه برخی بررسی\u200cهای رجیستری '
                                'و فایل\u200cهای سیستمی انجام نشده\u200cاند.',
                 'solution': 'برای انجام ارزیابی دقیق آسیب\u200cپذیری\u200cهای محلی، اسکنر را با حساب کاربری دارای '
                             'دسترسی مدیریتی لازم پیکربندی کنید.'},
    '39521': {   'pluginName': 'شناسایی وصله\u200cهای امنیتی Backport شده (وب\u200cسرور)',
                 'description': 'توزیع سیستم\u200cعامل ممکن است وصله\u200cهای امنیتی را بدون تغییر شماره نسخه اصلی بنر '
                                'به وب\u200cسرور منتقل (Backport) کرده باشد که می\u200cتواند تشخیص صرفاً مبتنی بر بنر '
                                'را تحت تاثیر قرار دهد.',
                 'solution': 'این پلاگین اطلاعاتی است. برای اطمینان از نصب وصله\u200cها از اسکن احراز هویت\u200cشده '
                             'استفاده کنید.'},
    '84574': {   'pluginName': 'شناسایی وصله\u200cهای امنیتی Backport شده (PHP)',
                 'description': 'توزیع سیستم\u200cعامل ممکن است وصله\u200cهای امنیتی را بدون تغییر شماره نسخه در بنر '
                                'PHP اعمال (Backport) کرده باشد.',
                 'solution': 'این پلاگین اطلاعاتی است. وضعیت به\u200cروزرسانی بسته\u200cهای PHP را با ابزار مدیریت '
                             'بسته سیستم\u200cعامل بررسی کنید.'},
    '47830': {   'pluginName': 'پارامتر قابل تزریق در تست عمومی CGI',
                 'description': 'اسکنر Nessus توانست رشته\u200cهای بی\u200cخطر را در پارامترهای CGI تزریق کرده و '
                                'آن\u200cها را بدون فیلتر مناسب در پاسخ HTTP بازخوانی کند که می\u200cتواند نشانه '
                                'آسیب\u200cپذیری تزریق یا XSS باشد.',
                 'solution': 'ورودی\u200cهای کاربر را به دقت اعتبارسنجی کرده و خروجی\u200cها را پیش از نمایش در صفحات '
                             'وب Encode نمایید.'},
    '100669': {   'pluginName': 'کوکی\u200cهای منقضی\u200cشده در برنامه وب',
                  'description': 'برنامه وب در میزبان راه دور هنگام احراز هویت یا نشست\u200cهای عادی، کوکی\u200cهایی '
                                 'با تاریخ انقضای گذشته یا نامعتبر تنظیم می\u200cکند که می\u200cتواند نشان\u200cدهنده '
                                 'پیکربندی نادرست مدیریت نشست باشد.',
                  'solution': 'تمام کوکی\u200cهای صادرشده توسط برنامه وب را بررسی کرده و در صورت نگهداری اطلاعات حساس '
                              'یا نشست، تاریخ انقضا و ویژگی\u200cهای امنیتی آن\u200cها را به درستی تنظیم کنید.'},
    '85602': {   'pluginName': 'نبود پرچم Secure روی کوکی\u200cهای برنامه وب',
                 'description': 'برنامه وب راه دور کوکی\u200cهایی را بدون پرچم Secure تنظیم می\u200cکند که این موضوع '
                                'باعث می\u200cشود مرورگر بتواند کوکی را از طریق ارتباط غیرامن HTTP نیز ارسال کند.',
                 'solution': 'پرچم Secure را برای تمام کوکی\u200cهای حساس و نشست در برنامه وب فعال کرده و ترافیک را '
                             'روی HTTPS منتقل نمایید.'},
    '48204': {   'pluginName': 'شناسایی نسخه Apache HTTP Server',
                 'description': 'میزبان راه دور در حال اجرای وب\u200cسرور Apache HTTP Server است و نسخه دقیق آن از هدر '
                                'یا پاسخ سرور شناسایی شد.',
                 'solution': 'این پلاگین اطلاعاتی است. از به\u200cروز بودن نسخه Apache و پنهان\u200cکردن جزئیات نسخه '
                             'با ServerTokens Prod اطمینان حاصل کنید.'},
    '18261': {   'pluginName': 'افشای توزیع لینوکس از طریق بنر Apache',
                 'description': 'وب\u200cسرور Apache در هدر Server پاسخ\u200cهای HTTP نام توزیع لینوکس و اطلاعات نسخه '
                                'ماژول\u200cها را افشا می\u200cکند.',
                 'solution': 'در فایل پیکربندی httpd.conf / apache2.conf مقدار ServerTokens را روی Prod و '
                             'ServerSignature را روی Off تنظیم کنید.'},
    '193176': {   'pluginName': 'آسیب\u200cپذیری در Grafana Labs نسخه\u200cهای قدیمی\u200cتر از 9.5.18 / 10.0.13 / '
                                '10.1.9 / 10.2.6 / 10.3.5 (CVE-2024-1313)',
                  'description': 'نسخه Grafana Labs نصب\u200cشده روی میزبان راه دور دارای آسیب\u200cپذیری '
                                 'شناسایی\u200cشده با شناسه CVE-2024-1313 است.',
                  'solution': 'Grafana Labs را به نسخه 9.5.18، 10.0.13، 10.1.9، 10.2.6، 10.3.5 یا بالاتر ارتقا دهید.'},
    '192023': {   'pluginName': 'آسیب\u200cپذیری در Grafana Labs نسخه\u200cهای قدیمی\u200cتر از 10.0.12 / 10.1.8 / '
                                '10.2.5 / 10.3.4 / 9.5.7 (CVE-2024-1442)',
                  'description': 'نسخه Grafana Labs نصب\u200cشده روی میزبان راه دور قدیمی\u200cتر از نسخه\u200cهای '
                                 'اصلاح\u200cشده است و تحت تأثیر آسیب\u200cپذیری CVE-2024-1442 قرار دارد.',
                  'solution': 'Grafana Labs را به نسخه 10.0.12، 10.1.8، 10.2.5، 10.3.4، 9.5.7 یا بالاتر ارتقا دهید.'},
    '208027': {   'pluginName': 'دسترسی نادرست در Grafana Labs (CVE-2024-8118)',
                  'description': 'نسخه Grafana Labs نصب\u200cشده روی میزبان راه دور قدیمی\u200cتر از نسخه\u200cهای '
                                 'اصلاح\u200cشده است و دارای آسیب\u200cپذیری کنترل دسترسی نادرست (CVE-2024-8118) '
                                 'می\u200cباشد.',
                  'solution': 'Grafana Labs را به نسخه 10.3.10، 10.4.9، 11.0.5، 11.1.6، 11.2.1 یا بالاتر ارتقا دهید.'},
    '181419': {   'pluginName': 'شناسایی رابط وب Grafana Labs',
                  'description': 'رابط کاربری وب سامانه پایش Grafana Labs روی میزبان راه دور شناسایی شد.',
                  'solution': 'این پلاگین اطلاعاتی است. اطمینان حاصل کنید Grafana به آخرین نسخه امنیتی '
                              'به\u200cروزرسانی شده و احراز هویت آن تقویت شده است.'},
    '48243': {   'pluginName': 'شناسایی نسخه PHP',
                 'description': 'اسکنر Nessus توانست نسخه زبان PHP فعال روی وب\u200cسرور میزبان راه دور را از طریق هدر '
                                'X-Powered-By یا بنرهای سرور شناسایی کند.',
                 'solution': 'در فایل php.ini مقدار expose_php = Off را تنظیم کنید تا نسخه PHP در هدرها افشا نشود و '
                             'PHP را به نسخه پشتیبانی\u200cشده ارتقا دهید.'},
    '35786': {   'pluginName': 'شناسایی رابط وب Zabbix',
                 'description': 'وب\u200cسرور راه دور رابط تحت وب سامانه پایش Zabbix را میزبانی می\u200cکند.',
                 'solution': 'اطمینان حاصل کنید دسترسی به پنل وب Zabbix محدود به مدیران مجاز بوده و با HTTPS و نسخه '
                             'به\u200cروز محافظت می\u200cشود.'},
    '49704': {   'pluginName': 'پیوندهای خروجی خارجی در برنامه وب',
                 'description': 'اسکنر Nessus با خزش در صفحات برنامه وب میزبان، پیوندهای (HREF) اشاره\u200cکننده به '
                                'دامنه\u200cها و سایت\u200cهای خارجی را استخراج کرده است.',
                 'solution': 'این پلاگین اطلاعاتی است. پیوندهای خارجی را از نظر امنیت و صحت بررسی نمایید.'},
    '42057': {   'pluginName': 'اجازه تکمیل خودکار رمز عبور در فرم\u200cهای وب',
                 'description': 'برنامه وب حداقل یک فیلد از نوع password دارد که قابلیت تکمیل خودکار مرورگر '
                                '(Autocomplete) روی آن غیرفعال نشده است و می\u200cتواند باعث ذخیره شدن گذرواژه در '
                                'مرورگر کاربر شود.',
                 'solution': "ویژگی autocomplete='off' یا 'new-password' را به فیلدهای حساس و رمز عبور در فرم\u200cهای "
                             'HTML اضافه کنید.'},
    '26194': {   'pluginName': 'ارسال اطلاعات ورود به صورت متن باز در برنامه وب',
                 'description': 'وب\u200cسرور راه دور دارای فرم\u200cهای HTML حاوی فیلد رمز عبور (password) است که '
                                'اطلاعات را از طریق پروتکل رمزنگاری\u200cنشده HTTP به جای HTTPS ارسال می\u200cکند.',
                 'solution': 'اطمینان حاصل کنید تمام فرم\u200cهای ورود و صفحات حساس منحصراً از طریق پروتکل HTTPS '
                             'بارگذاری و ارسال می\u200cشوند.'},
    '84502': {   'pluginName': 'نبود هدر HSTS در سرور HTTPS',
                 'description': 'سرور HTTPS راه دور هدر امنیتی HTTP Strict Transport Security (HSTS) را ارسال '
                                'نمی\u200cکند. نبود این هدر امکان حملات تنزل پروتکل (SSL Stripping) و رهگیری ترافیک را '
                                'افزایش می\u200cدهد.',
                 'solution': 'وب\u200cسرور را طوری پیکربندی کنید که هدر Strict-Transport-Security را با مقدار مناسب '
                             '(مثلاً max-age=31536000; includeSubDomains) در پاسخ\u200cهای HTTPS ارسال کند.'},
    '69826': {   'pluginName': 'عدم تطابق ویژگی Secure کوکی HTTP با نوع انتقال',
                 'description': 'وب\u200cسرور راه دور کوکی\u200cهایی را با پرچم Secure روی ارتباط غیرامن HTTP ارسال '
                                'می\u200cکند یا ویژگی Secure آن\u200cها با بستر انتقال همخوانی ندارد.',
                 'solution': 'تنظیم کوکی\u200cهای دارای ویژگی Secure را منحصراً به ارتباطات HTTPS محدود نمایید.'},
    '46180': {   'pluginName': 'نام\u200cهای دامنه (DNS) اضافی میزبان',
                 'description': 'نام\u200cهای میزبان اضافی و متفاوت از نام اصلی (مانند SAN گواهی\u200cنامه\u200cها یا '
                                'هدرها) توسط پلاگین\u200cهای مختلف روی میزبان شناسایی شد.',
                 'solution': 'در صورت نیاز به بررسی دامنه\u200cهای مجازی دیگر، اسکن مجدد را با نام\u200cهای میزبان '
                             'مجازی (vhost) مربوطه انجام دهید.'},
    '10940': {   'pluginName': 'شناسایی سرویس Remote Desktop Protocol (RDP)',
                 'description': 'سرویس RDP روی میزبان راه دور فعال است که به کاربران اجازه ورود گرافیکی از راه دور را '
                                'می\u200cدهد و در صورت پیکربندی نادرست هدف رایج حملات Brute-Force و سوءاستفاده است.',
                 'solution': 'در صورت عدم نیاز سرویس RDP را غیرفعال کنید؛ در غیر این صورت NLA را فعال کرده، دسترسی را '
                             'به VPN/IPهای مجاز محدود کنید و از قرارگیری مستقیم آن در اینترنت جلوگیری نمایید.'},
    '22073': {   'pluginName': 'شناسایی پایگاه داده Oracle',
                 'description': 'میزبان راه دور در حال اجرای پایگاه داده Oracle است و اطلاعات نسخه آن از طریق شبکه '
                                'قابل استخراج می\u200cباشد.',
                 'solution': 'دسترسی به پورت\u200cهای پایگاه داده Oracle را صرفاً به IP سرورهای برنامه مجاز محدود '
                             'کنید.'},
    '10658': {   'pluginName': 'افشای نسخه Oracle Database tnslsnr از راه دور',
                 'description': 'سرویس Oracle tnslsnr (رابط شبکه پایگاه داده Oracle) روی میزبان فعال است و اطلاعات '
                                'نسخه و وضعیت خود را به درخواست\u200cهای راه دور پاسخ می\u200cدهد.',
                 'solution': 'ترافیک ورودی به پورت Listener اوراکل (معمولاً 1521) را با فایروال محدود کنید تا فقط '
                             'میزبان\u200cهای مجاز بتوانند به آن متصل شوند.'},
    '65792': {   'pluginName': 'شناسایی ارتباط رمزنگاری\u200cنشده سرور VNC',
                 'description': 'این پلاگین نسخه پروتکل VNC و روش\u200cهای امنیتی آن را بررسی کرده و تشخیص داده که '
                                'سرویس VNC امکان ارتباط بدون رمزنگاری را فراهم می\u200cکند.',
                 'solution': 'ارتباط VNC را از طریق تونل SSH یا VPN رمزنگاری کنید یا از نسخه VNC با پشتیبانی رمزنگاری '
                             'قوی استفاده نمایید.'},
    '19288': {   'pluginName': 'شناسایی نوع احراز هویت سرور VNC',
                 'description': 'این پلاگین نسخه پروتکل سرور VNC و روش\u200cهای امنیتی (Security Types) '
                                'پشتیبانی\u200cشده توسط آن را بررسی و گزارش می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است. از فعال بودن احراز هویت قوی و رمزنگاری برای دسترسی VNC اطمینان '
                             'حاصل کنید.'},
    '10342': {   'pluginName': 'شناسایی نرم\u200cافزار VNC',
                 'description': 'میزبان راه دور در حال اجرای سرویس VNC (Virtual Network Computing) با استفاده از '
                                'پروتکل RFB است که امکان دسترسی گرافیکی از راه دور به میزبان را فراهم می\u200cکند.',
                 'solution': 'اطمینان حاصل کنید استفاده از VNC مطابق با سیاست\u200cهای امنیتی سازمان است، دسترسی به '
                             'پورت آن را با فایروال محدود کرده و ترافیک را از طریق تونل رمزنگاری\u200cشده (مانند SSH '
                             'یا VPN) عبور دهید.'},
    '10437': {   'pluginName': 'فهرست اشتراک\u200cهای خروجی NFS',
                 'description': 'این پلاگین فهرست دایرکتوری\u200cها و اشتراک\u200cهای صادرشده از طریق سرویس NFS روی '
                                'میزبان راه دور را بازیابی و گزارش می\u200cکند.',
                 'solution': 'تنظیمات /etc/exports را بررسی کرده و اطمینان حاصل کنید هر اشتراک NFS فقط برای '
                             'هاست\u200cهای مجاز و با حداقل سطح دسترسی لازم (مانند read-only در صورت امکان) صادر شده '
                             'است.'},
    '53335': {   'pluginName': 'شناسایی سرویس RPC portmapper (TCP)',
                 'description': 'سرویس RPC portmapper روی پورت TCP در حال اجرا است و امکان کشف پورت سرویس\u200cهای ONC '
                                'RPC فعال روی میزبان را فراهم می\u200cکند.',
                 'solution': 'در صورت عدم نیاز سرویس portmapper را غیرفعال یا پورت 111 TCP را در فایروال مسدود '
                             'نمایید.'},
    '11111': {   'pluginName': 'شمارش سرویس\u200cهای RPC',
                 'description': 'با ارسال درخواست DUMP به سرویس portmapper، امکان فهرست\u200cبرداری سرویس\u200cهای ONC '
                                'RPC در حال اجرا روی میزبان و پورت\u200cهای آن\u200cها فراهم شده است.',
                 'solution': 'دسترسی به پورت 111 (portmapper) و سرویس\u200cهای غیرضروری RPC را در فایروال مسدود کنید.'},
    '10223': {   'pluginName': 'شناسایی سرویس RPC portmapper',
                 'description': 'سرویس RPC portmapper روی این پورت فعال است. این سرویس به کاربران شبکه اجازه '
                                'می\u200cدهد شماره پورت سرویس\u200cهای ثبت\u200cشده ONC RPC را روی میزبان استعلام '
                                'کنند.',
                 'solution': 'در صورت عدم نیاز سرویس rpcbind/portmap را غیرفعال کنید یا دسترسی به پورت 111 را در '
                             'فایروال مسدود نمایید.'},
    '11422': {   'pluginName': 'وب\u200cسرور پیکربندی\u200cنشده - وجود صفحه نصب پیش\u200cفرض',
                 'description': 'وب\u200cسرور راه دور همچنان صفحه خوش\u200cآمدگویی پیش\u200cفرض نصب را نمایش '
                                'می\u200cدهد که نشان می\u200cدهد وب\u200cسرور به صورت کامل پیکربندی یا ایمن\u200cسازی '
                                'نشده است.',
                 'solution': 'در صورت عدم نیاز وب\u200cسرور را غیرفعال کنید؛ در غیر این صورت صفحات پیش\u200cفرض را حذف '
                             'کرده و تنظیمات امنیتی وب\u200cسرور را اعمال نمایید.'},
    '66173': {   'pluginName': 'تصویر صفحه RDP (RDP Screenshot)',
                 'description': 'این پلاگین از طریق پروتکل RDP به میزبان راه دور متصل شده و تصویر صفحه ورود را دریافت '
                                'کرده است (نشان\u200cدهنده عدم اجبار NLA پیش از نمایش صفحه ورود).',
                 'solution': 'احراز هویت سطح شبکه (NLA) را برای سرویس RDP فعال کنید تا پیش از احراز هویت، صفحه ورود '
                             'گرافیکی ارائه نشود.'},
    '64814': {   'pluginName': 'استفاده Terminal Services از SSL/TLS',
                 'description': 'سرویس Terminal Services (RDP) روی میزبان راه دور برای استفاده از لایه رمزنگاری '
                                'SSL/TLS پیکربندی شده است.',
                 'solution': 'این پلاگین اطلاعاتی است. اطمینان حاصل کنید نسخه\u200cهای ناامن SSL/TLS غیرفعال بوده و از '
                             'TLS 1.2 به بالا استفاده می\u200cشود.'},
    '175142': {   'pluginName': 'یافتن ویژگی\u200cهای سرویس از طریق SLP',
                  'description': 'سرور راه دور از پروتکل Service Location Protocol (SLP) پشتیبانی می\u200cکند و پاسخ '
                                 'استعلام ویژگی\u200cهای سرویس را ارسال می\u200cنماید که می\u200cتواند در حملات تقویتی '
                                 'یا شناسایی اطلاعات سوءاستفاده شود.',
                  'solution': 'در صورت عدم نیاز سرویس SLP را غیرفعال کنید و ترافیک ورودی به پورت 427 TCP/UDP را مسدود '
                              'نمایید.'},
    '23778': {   'pluginName': 'شناسایی سرور SLP (UDP)',
                 'description': 'سرور راه دور از پروتکل Service Location Protocol (SLP) روی بستر UDP پشتیبانی '
                                'می\u200cکند که می\u200cتواند در حملات DoS تقویتی نیز سوءاستفاده شود.',
                 'solution': 'در صورت عدم نیاز سرویس SLP را غیرفعال کرده و دسترسی به پورت 427 UDP را محدود نمایید.'},
    '57396': {   'pluginName': 'شناسایی پلتفرم مجازی\u200cسازی VMware vSphere',
                 'description': 'پلتفرم مجازی\u200cسازی سازمانی VMware vSphere روی میزبان راه دور در حال اجرا است.',
                 'solution': 'این پلاگین اطلاعاتی است. دسترسی به کنسول مدیریتی vSphere را محدود کرده و '
                             'به\u200cروزرسانی\u200cهای امنیتی VMware را نصب نمایید.'},
    '23777': {   'pluginName': 'شناسایی سرور SLP (TCP)',
                 'description': 'سرور راه دور از پروتکل Service Location Protocol (SLP) روی بستر TCP پشتیبانی '
                                'می\u200cکند.',
                 'solution': 'در صورت عدم نیاز سرویس SLP را غیرفعال کرده و دسترسی به پورت 427 TCP را محدود نمایید.'},
    '20301': {   'pluginName': 'شناسایی سرور VMware ESX/GSX',
                 'description': 'بر اساس بنر سرویس احراز هویت، میزبان راه دور در حال اجرای سرور مجازی\u200cسازی VMware '
                                'ESX/GSX است.',
                 'solution': 'این پلاگین اطلاعاتی است. دسترسی به پورت مدیریتی را به مدیران مجاز محدود کنید.'},
    '11874': {   'pluginName': 'افشای سطح وصله IIS از طریق صفحه خطای 404',
                 'description': 'بر اساس امضای صفحه خطای 404 وب\u200cسرور Microsoft IIS، سطح Service Pack یا '
                                'به\u200cروزرسانی سرور قدیمی\u200cتر از آخرین نسخه پایدار به نظر می\u200cرسد.',
                 'solution': 'اطمینان حاصل کنید سیستم\u200cعامل و وب\u200cسرور IIS با آخرین به\u200cروزرسانی\u200cهای '
                             'امنیتی و Service Pack پایدار به\u200cروزرسانی شده است.'},
    '10092': {   'pluginName': 'شناسایی سرور FTP',
                 'description': 'امکان اتصال به پورت سرویس FTP و دریافت بنر سرور FTP وجود دارد. فعال بودن FTP بدون '
                                'رمزنگاری می\u200cتواند اطلاعات احراز هویت و داده\u200cها را به صورت متن باز افشا کند.',
                 'solution': 'در صورت عدم نیاز سرویس FTP را غیرفعال کنید؛ در غیر این صورت از پروتکل\u200cهای امن مانند '
                             'SFTP یا FTPS استفاده کرده و دسترسی را محدود نمایید.'},
    '17975': {   'pluginName': 'شناسایی سرویس (درخواست HTTP GET)',
                 'description': 'با ارسال درخواست GET و تحلیل بنر یا پاسخ خطای بازگشتی، سرویس در حال اجرا روی پورت '
                                'میزبان شناسایی شد.',
                 'solution': 'این پلاگین اطلاعاتی است. سرویس\u200cهای باز غیرضروری را بررسی کنید.'},
    '10942': {   'pluginName': 'شناسایی سرور Citrix',
                 'description': 'سرویس Citrix روی میزبان فعال است که امکان ورود گرافیکی از راه دور را برای کاربران '
                                'فراهم می\u200cکند.',
                 'solution': 'اطمینان حاصل کنید سرور Citrix با رمزنگاری قوی پیکربندی شده، دارای آخرین وصله\u200cهای '
                             'امنیتی است و دسترسی آن به کاربران مجاز محدود شده است.'},
    '11002': {   'pluginName': 'شناسایی سرور DNS',
                 'description': 'سرویس Domain Name System (DNS) روی میزبان راه دور در حال اجرا است و وظیفه ترجمه نام '
                                'دامنه\u200cها به آدرس IP را بر عهده دارد.',
                 'solution': 'در صورت عدم نیاز سرویس DNS را غیرفعال کنید یا دسترسی بازگشتی (Recursion) و استعلام آن را '
                             'به میزبان\u200cهای داخلی محدود نمایید.'},
    '86067': {   'pluginName': 'استفاده از الگوریتم منسوخ SHA-1 در امضای گواهی\u200cنامه SSL',
                 'description': 'سرویس SSL/TLS راه دور از گواهی\u200cنامه\u200cای استفاده می\u200cکند که با تابع هش '
                                'رمزنگاری ضعیف و منسوخ SHA-1 امضا شده است و مرورگرهای مدرن به آن اعتماد نمی\u200cکنند.',
                 'solution': 'گواهی\u200cنامه فعلی را با گواهی\u200cنامه\u200cای که با الگوریتم امن SHA-256 یا '
                             'قوی\u200cتر امضا شده است جایگزین کنید.'},
    '51891': {   'pluginName': 'پشتیبانی از ازسرگیری نشست SSL (Session Resume)',
                 'description': 'سرویس SSL/TLS میزبان از قابلیت ازسرگیری نشست (Session Resumption) با استفاده از '
                                'Session ID یا Session Ticket پشتیبانی می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است. در محیط\u200cهای حساس از چرخش منظم کلیدهای Session Ticket '
                             'اطمینان حاصل کنید.'},
    '11738': {   'pluginName': 'شناسایی سرور RADIUS',
                 'description': 'میزبان راه دور در حال اجرای سرویس احراز هویت RADIUS است.',
                 'solution': 'این پلاگین اطلاعاتی است. دسترسی به پورت\u200cهای RADIUS را صرفاً به تجهیزات شبکه (NAS) '
                             'مجاز محدود کنید.'},
    '69482': {   'pluginName': 'پشتیبانی از STARTTLS در Microsoft SQL Server',
                 'description': 'سرویس Microsoft SQL Server راه دور از آغاز رمزنگاری در مرحله پیش از ورود (Pre-Login '
                                'STARTTLS) پشتیبانی می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است. توصیه می\u200cشود گزینه Force Encryption را با گواهی\u200cنامه '
                             'معتبر فعال کنید.'},
    '108761': {   'pluginName': 'افشای اطلاعات میزبان MSSQL در NTLM SSP',
                  'description': 'با بررسی پیام چالش NTLM SSP صادرشده توسط سرویس Microsoft SQL Server در حین احراز '
                                 'هویت NTLM، می\u200cتوان اطلاعاتی مانند نام میزبان، نام دامنه و نسخه سیستم\u200cعامل '
                                 'را استخراج کرد.',
                  'solution': 'این پلاگین اطلاعاتی است. در صورت نیاز، دسترسی به پورت SQL Server را به شبکه\u200cهای '
                              'مورد اعتماد محدود کنید.'},
    '10144': {   'pluginName': 'شناسایی شنودگر TCP/IP سرور Microsoft SQL',
                 'description': 'میزبان راه دور در حال اجرای سرور پایگاه داده Microsoft SQL Server است و امکان استخراج '
                                'نسخه و اطلاعات سرویس از طریق پورت TCP/IP وجود دارد.',
                 'solution': 'دسترسی شبکه به پورت\u200cهای SQL Server (مانند 1433) را در فایروال صرفاً به '
                             'آدرس\u200cهای IP مجاز محدود کنید.'},
    '39470': {   'pluginName': 'اتمام زمان انتظار در تست\u200cهای عمومی CGI',
                 'description': 'برخی از آزمون\u200cهای عمومی CGI اسکنر بر روی برنامه وب هدف به دلیل تاخیر پاسخگویی با '
                                'اتمام زمان انتظار (Timeout) مواجه شدند و نتایج ممکن است کامل نباشد.',
                 'solution': 'در صورت نیاز زمان مجاز اجرا (maximum run time) برای تست\u200cهای وب\u200cاپلیکیشن را در '
                             'تنظیمات اسکنر افزایش دهید.'},
    '148307': {   'pluginName': 'اجرای کد از راه دور در ManageEngine OpManager Smart Update Manager',
                  'description': 'نرم\u200cافزار ManageEngine OpManager نصب\u200cشده روی میزبان دارای آسیب\u200cپذیری '
                                 'اجرای کد از راه دور (RCE) بدون نیاز به احراز هویت در بخش Smart Update Manager است.',
                  'solution': 'برای بیلدهای 12.5.204 تا 12.5.217، نرم\u200cافزار ManageEngine OpManager را به نسخه '
                              '12.5.218 یا بالاتر ارتقا دهید.'},
    '85582': {   'pluginName': 'احتمال آسیب\u200cپذیری Clickjacking در برنامه وب',
                 'description': 'وب\u200cسرور راه دور هدر X-Frame-Options یا دستورالعمل frame-ancestors در هدر '
                                'Content-Security-Policy را ارسال نمی\u200cکند که می\u200cتواند امکان سوءاستفاده از '
                                'صفحات برنامه در قاب\u200cهای مخرب (Clickjacking) را فراهم سازد.',
                 'solution': 'هدر X-Frame-Options (با مقدار SAMEORIGIN یا DENY) یا هدر Content-Security-Policy با '
                             'دستور frame-ancestors را در پاسخ\u200cهای وب\u200cسرور اضافه نمایید.'},
    '81377': {   'pluginName': 'شناسایی ManageEngine OpManager',
                 'description': 'نرم\u200cافزار پایش و مدیریت شبکه و دیتاسنتر ManageEngine OpManager روی وب\u200cسرور '
                                'راه دور شناسایی شد.',
                 'solution': 'این پلاگین اطلاعاتی است. اطمینان حاصل کنید OpManager به آخرین نسخه به\u200cروزرسانی شده '
                             'و دسترسی به آن محدود است.'},
    '39446': {   'pluginName': 'شناسایی سرور Apache Tomcat',
                 'description': 'اسکنر Nessus وجود سرویس Apache Tomcat را روی میزبان راه دور شناسایی کرد.',
                 'solution': 'این پلاگین اطلاعاتی است. نسخه Apache Tomcat را به\u200cروز نگه دارید و کنسول مدیریتی '
                             '(Manager) را ایمن\u200cسازی کنید.'},
    '10622': {   'pluginName': 'شناسایی سرور PPTP',
                 'description': 'میزبان راه دور سرویس VPN از نوع PPTP (Point-to-Point Tunneling Protocol) را اجرا '
                                'می\u200cکند. پروتکل PPTP از نظر رمزنگاری ضعیف شناخته می\u200cشود.',
                 'solution': 'استفاده از PPTP را متوقف کرده و به جای آن از پروتکل\u200cهای VPN امن\u200cتر مانند '
                             'IPsec/IKEv2 یا OpenVPN/WireGuard استفاده نمایید.'},
    '106628': {   'pluginName': 'شناسایی وب\u200cسرور lighttpd',
                  'description': 'اسکنر Nessus توانست از طریق هدر/بنر HTTP، وب\u200cسرور lighttpd را روی میزبان راه '
                                 'دور شناسایی کند.',
                  'solution': 'این پلاگین اطلاعاتی است. در صورت نیاز می\u200cتوانید نمایش بنر نسخه وب\u200cسرور را در '
                              'تنظیمات lighttpd مخفی کنید.'},
    '49705': {   'pluginName': 'استخراج آدرس\u200cهای ایمیل از برنامه وب',
                 'description': 'اسکنر Nessus با بررسی پیوندهای mailto: و محتوای صفحات وب، آدرس\u200cهای ایمیل موجود '
                                'در سایت را جمع\u200cآوری کرده است.',
                 'solution': 'این پلاگین اطلاعاتی است. در صورت نگرانی از جمع\u200cآوری ایمیل توسط هرزنامه\u200cنویسان، '
                             'آدرس\u200cهای ایمیل را به جای نمایش مستقیم از طریق فرم تماس ارائه دهید.'},
    '42410': {   'pluginName': 'افشای نام شبکه از طریق درخواست احراز هویت NTLMSSP در SMB',
                 'description': 'میزبان راه دور روی پورت 445 به درخواست\u200cهای SMB پاسخ می\u200cدهد و در پاسخ به '
                                'پیام احراز هویت NTLMSSP، نام NetBIOS، نام دامنه و اطلاعات سیستم\u200cعامل را افشا '
                                'می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است. دسترسی به پورت 445 را به شبکه\u200cهای داخلی مجاز محدود کنید.'},
    '50845': {   'pluginName': 'شناسایی کتابخانه OpenSSL',
                 'description': 'بر اساس رفتار سرویس در پاسخ به درخواست TLS با افزونه SNI خاص، استفاده از کتابخانه '
                                'OpenSSL در میزبان راه دور شناسایی شد.',
                 'solution': 'این پلاگین اطلاعاتی است. کتابخانه OpenSSL را همواره به آخرین نسخه امنیتی به\u200cروز نگه '
                             'دارید.'},
    '62563': {   'pluginName': 'پشتیبانی از روش\u200cهای فشرده\u200cسازی در SSL/TLS',
                 'description': 'این پلاگین بررسی می\u200cکند که آیا سرویس SSL/TLS از فشرده\u200cسازی داده در لایه TLS '
                                'پشتیبانی می\u200cکند یا خیر. فعال بودن فشرده\u200cسازی TLS می\u200cتواند زمینه حمله '
                                'CRIME را فراهم کند.',
                 'solution': 'پشتیبانی از فشرده\u200cسازی در سطح SSL/TLS را در تنظیمات سرور غیرفعال نمایید.'},
    '122534': {   'pluginName': 'پشتیبانی از STARTTLS در VMware',
                  'description': 'سرور VMware روی میزبان راه دور از ارتقای ارتباط غیررمزنگاری\u200cشده به ارتباط '
                                 'رمزنگاری\u200cشده با استفاده از دستور STARTTLS پشتیبانی می\u200cکند.',
                  'solution': 'این پلاگین اطلاعاتی است. از اجبار رمزنگاری TLS برای اتصالات مدیریتی اطمینان حاصل کنید.'},
    '21186': {   'pluginName': 'شناسایی رابط AJP Connector',
                 'description': 'میزبان راه دور در حال اجرای رابط AJP (Apache JServ Protocol) روی پورت شبکه است که '
                                'معمولاً برای ارتباط بین وب\u200cسرور و سرور برنامه (مانند Tomcat) استفاده '
                                'می\u200cشود.',
                 'solution': 'پورت AJP (معمولاً 8009) را در شبکه عمومی مسدود کرده، ارتباط را به localhost محدود کنید '
                             'یا احراز هویت/رمز عبور (requiredSecret) برای آن تنظیم نمایید.'},
    '33942': {   'pluginName': 'شناسایی سرور Cisco Secure Access Control (ACS)',
                 'description': 'میزبان راه دور در حال اجرای سامانه کنترل دسترسی Cisco Secure Access Control Server '
                                'است.',
                 'solution': 'دسترسی به پورت\u200cهای مدیریتی سرویس را به مدیران و شبکه\u200cهای مجاز محدود کنید.'},
    '10397': {   'pluginName': 'افشای فهرست سرورهای شبکه از طریق SMB LanMan',
                 'description': 'امکان دریافت فهرست مرور شبکه (Browse List) و دامنه\u200cها/رایانه\u200cهای همجوار از '
                                'سیستم ویندوز راه دور با ارسال درخواست به سرویس SMB LanMan وجود دارد.',
                 'solution': 'در صورت عدم نیاز دسترسی ناشناس به SMB را محدود کرده و سرویس\u200cهای قدیمی '
                             'NetBIOS/Browser را در محیط شبکه غیرفعال نمایید.'},
    '42981': {   'pluginName': 'نزدیک بودن تاریخ انقضای گواهی\u200cنامه SSL',
                 'description': 'اعتبار گواهی\u200cنامه SSL/TLS استفاده\u200cشده توسط سرویس راه دور در آینده نزدیک به '
                                'پایان می\u200cرسد.',
                 'solution': 'پیش از انقضای گواهی\u200cنامه، گواهی\u200cنامه SSL جدیدی تهیه و روی سرویس نصب نمایید.'},
    '83298': {   'pluginName': 'وجود گواهی\u200cنامه\u200cهای در آستانه انقضا در زنجیره گواهی SSL',
                 'description': 'زنجیره گواهی\u200cنامه SSL در میزبان راه دور شامل یک یا چند گواهی\u200cنامه است که '
                                'تاریخ انقضای آن\u200cها نزدیک است.',
                 'solution': 'گواهی\u200cنامه\u200cهای SSL در حال انقضا را در اسرع وقت تمدید و جایگزین کنید.'},
    '11154': {   'pluginName': 'شناسایی سرویس ناشناخته: بازیابی بنر',
                 'description': 'سرویس در حال اجرا روی پورت باز میزبان پاسخ بنری برگردانده که توسط الگوهای استاندارد '
                                'Nessus به طور قطعی شناسایی نشده است.',
                 'solution': 'پورت باز و سرویس مربوطه را در میزبان بررسی کرده و در صورت غیرضروری بودن آن را غیرفعال یا '
                             'محدود کنید.'},
    '11153': {   'pluginName': 'شناسایی سرویس (درخواست HELP)',
                 'description': 'از طریق ارسال دستور HELP و بررسی بنر یا پیام خطای برگشتی، نوع سرویس در حال اجرا روی '
                                'پورت میزبان راه دور شناسایی شده است.',
                 'solution': 'این پلاگین اطلاعاتی است. سرویس\u200cهای غیرضروری را غیرفعال کنید.'},
    '106658': {   'pluginName': 'شناسایی کتابخانه JQuery',
                  'description': 'اسکنر Nessus توانست وجود کتابخانه جاوااسکریپت jQuery را در برنامه وب میزبان راه دور '
                                 'شناسایی کند.',
                  'solution': 'این پلاگین اطلاعاتی است. اطمینان حاصل کنید نسخه jQuery استفاده\u200cشده به\u200cروز '
                              'بوده و فاقد آسیب\u200cپذیری\u200cهای XSS شناخته شده است.'},
    '56471': {   'pluginName': 'مرتب\u200cنبودن زنجیره گواهی\u200cنامه SSL',
                 'description': 'حداقل یکی از گواهی\u200cنامه\u200cهای X.509 ارسال\u200cشده در زنجیره گواهی\u200cنامه '
                                'SSL سرور در ترتیب صحیح قرار ندارد که ممکن است باعث خطا در اعتبارسنجی برخی '
                                'کلاینت\u200cها شود.',
                 'solution': 'ترتیب گواهی\u200cنامه\u200cها در زنجیره گواهی\u200cنامه سرور وب را اصلاح کنید (ابتدا '
                             'گواهی سرور، سپس گواهی\u200cهای میانی تا ریشه).'},
    '56472': {   'pluginName': 'وجود گواهی\u200cنامه\u200cهای اضافی در زنجیره گواهی SSL',
                 'description': 'حداقل یکی از گواهی\u200cنامه\u200cهای X.509 ارسال\u200cشده در زنجیره گواهی SSL برای '
                                'ساخت مسیر اعتماد ضروری نیست و حجم دست\u200cتکان\u200cدهی TLS را بی\u200cجهت افزایش '
                                'می\u200cدهد.',
                 'solution': 'گواهی\u200cنامه\u200cهای غیرضروری و تکراری را از فایل زنجیره گواهی سرور حذف کنید.'},
    '91263': {   'pluginName': 'نیاز به گواهی\u200cنامه کلاینت در سرویس SSL/TLS',
                 'description': 'سرویس SSL/TLS راه دور ارتباطات را رمزنگاری کرده و برای اتصال موفق، ارائه '
                                'گواهی\u200cنامه معتبر کلاینت را الزامی می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '35297': {   'pluginName': 'درخواست گواهی\u200cنامه کلاینت توسط سرویس SSL',
                 'description': 'سرویس SSL/TLS روی میزبان راه دور در زمان برقراری ارتباط رمزنگاری\u200cشده از کلاینت '
                                'گواهی\u200cنامه دیجیتال (Client Certificate) درخواست می\u200cکند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '22319': {   'pluginName': 'شناسایی سرویس MSRPC',
                 'description': 'میزبان راه دور سرویس Windows RPC (Microsoft Remote Procedure Call) را اجرا '
                                'می\u200cکند و به درخواست\u200cهای RPC Bind پاسخ می\u200cدهد.',
                 'solution': 'این پلاگین اطلاعاتی است. دسترسی به پورت 135 و پورت\u200cهای RPC داینامیک را در مرزهای '
                             'شبکه و فایروال محدود کنید.'},
    '25701': {   'pluginName': 'افشای اطلاعات سرور LDAP با درخواست جستجوی خاص',
                 'description': "با ارسال درخواست جستجوی LDAP با فیلتر 'objectClass=*' به صورت ناشناس، امکان استخراج "
                                'اطلاعاتی از ساختار دایرکتوری و تنظیمات سرور وجود دارد.',
                 'solution': 'دسترسی ناشناس (Anonymous Bind) را در سرور LDAP غیرفعال کرده و دسترسی به پورت LDAP را '
                             'محدود کنید.'},
    '20870': {   'pluginName': 'شناسایی سرور LDAP',
                 'description': 'میزبان راه دور سرویس Lightweight Directory Access Protocol (LDAP) را اجرا می\u200cکند '
                                'که برای مدیریت و جستجوی اطلاعات دایرکتوری شبکه استفاده می\u200cشود.',
                 'solution': 'در صورت نیاز به دسترسی شبکه، استفاده از LDAPS (LDAP روی TLS) را اجباری کرده و دسترسی '
                             'غیرمجاز را در فایروال مسدود نمایید.'},
    '10043': {   'pluginName': 'حمله منع سرویس از راه دور در سرویس Chargen UDP',
                 'description': 'سرویس Chargen (Character Generator) روی پورت UDP فعال است و هنگام دریافت بسته، '
                                'کاراکترهای تصادفی با حجم بالا ارسال می\u200cکند. مهاجم می\u200cتواند با جعل آدرس IP '
                                'مبدا، از این سرویس برای حملات منع سرویس بازتابی و تقویتی (Amplification DoS) استفاده '
                                'کند.',
                 'solution': 'در سیستم\u200cهای یونیکس/لینوکس سرویس chargen را در /etc/inetd.conf یا xinetd غیرفعال '
                             'کنید. در ویندوز سرویس Simple TCP/IP Services را متوقف کرده و دسترسی پورت 19 UDP/TCP را '
                             'در فایروال مسدود نمایید.'},
    '10052': {   'pluginName': 'شناسایی سرویس Daytime',
                 'description': 'میزبان راه دور سرویس Daytime را اجرا می\u200cکند که زمان محلی سیستم را به '
                                'درخواست\u200cکنندگان گزارش می\u200cدهد. این سرویس قدیمی ممکن است اطلاعات زمانی سیستم '
                                'را افشا کند یا در حملات تقویتی UDP سوءاستفاده شود.',
                 'solution': 'در صورت عدم نیاز، سرویس daytime را در تنظیمات سیستم غیرفعال کرده و پورت 13 TCP/UDP را در '
                             'فایروال مسدود نمایید.'},
    '43829': {   'pluginName': 'افشای اطلاعات از طریق سرویس Kerberos',
                 'description': 'اسکنر Nessus توانست نام Realm یا زمان سرور Kerberos را از میزبان راه دور استخراج کند.',
                 'solution': 'این پلاگین اطلاعاتی است. دسترسی به پورت\u200cهای Kerberos را به شبکه داخلی محدود کنید.'},
    '17651': {   'pluginName': 'استخراج سیاست رمز عبور ویندوز از طریق SMB',
                 'description': 'با استفاده از اعتبارنامه\u200cهای ارائه\u200cشده، امکان استخراج سیاست رمز عبور '
                                '(Password Policy) دامنه یا سیستم ویندوز از طریق SMB فراهم شده است.',
                 'solution': 'این پلاگین اطلاعاتی است. تنظیمات پیچیدگی، حداقل طول و قفل شدن حساب در Password Policy را '
                             'بررسی و تقویت کنید.'},
    '105042': {   'pluginName': 'تزریق دستور از راه دور در Zabbix Server (active checks)',
                  'description': 'سرور Zabbix در حال اجرا روی میزبان راه دور دارای آسیب\u200cپذیری تزریق دستور از راه '
                                 'دور (Command Injection) در قابلیت active checks است که به مهاجم اجازه اجرای دستورات '
                                 'دلخواه روی سرور را می\u200cدهد.',
                  'solution': 'Zabbix Server را به نسخه 3.4.0، 3.2.7، 3.0.10، 2.2.19 یا نسخه\u200cهای جدیدتر پایدار '
                              'ارتقا دهید.'},
    '22526': {   'pluginName': 'شناسایی سرور Zabbix',
                 'description': 'میزبان راه دور سرویس سرور مانیتورینگ Zabbix را اجرا می\u200cکند.',
                 'solution': 'ترافیک ورودی به پورت Zabbix (معمولاً 10051) را به کلاینت\u200cها و پروکسی\u200cهای مجاز '
                             'محدود کرده و نرم\u200cافزار را به\u200cروز نگه دارید.'},
    '99523': {   'pluginName': 'اجرای کد از راه دور در IIS 6.0 WebDAV ویندوز سرور 2003 (EXPLODINGCAN)',
                 'description': 'میزبان راه دور در حال اجرای Windows Server 2003 و IIS 6.0 با قابلیت WebDAV فعال است و '
                                'دارای آسیب\u200cپذیری سرریز بافر در پردازش درخواست PROPFIND (شناخته\u200cشده به نام '
                                'EXPLODINGCAN / CVE-2017-7269) است که اجازه اجرای کد از راه دور را به مهاجم '
                                'می\u200cدهد.',
                 'solution': 'ویندوز سرور 2003 و IIS 6.0 دیگر پشتیبانی نمی\u200cشوند؛ سیستم\u200cعامل را به نسخه '
                             'پشتیبانی\u200cشده ارتقا دهید یا فوراً سرویس WebDAV را در IIS 6.0 غیرفعال نمایید.'},
    '129585': {   'pluginName': 'افشای اطلاعات میزبان از طریق NTLM SSP روی HTTP(S)',
                  'description': 'امکان استخراج اطلاعات سیستم (مانند نام میزبان، نام دامنه و نسخه ویندوز) از پیام چالش '
                                 'NTLM SSP در سرویس HTTP/HTTPS وجود دارد.',
                  'solution': 'در صورت عدم نیاز احراز هویت NTLM روی وب را غیرفعال کرده و از روش\u200cهای مدرن\u200cتر '
                              '(مانند Kerberos یا OAuth/OIDC) استفاده کنید.'},
    '108804': {   'pluginName': 'شناسایی Microsoft Exchange Server (بدون احراز هویت)',
                  'description': 'یک یا چند سرویس Microsoft Exchange Server روی میزبان راه دور در حال شنود و ارائه '
                                 'سرویس هستند.',
                  'solution': 'این پلاگین اطلاعاتی است. اطمینان حاصل کنید سرور Exchange دارای آخرین '
                              'به\u200cروزرسانی\u200cهای امنیتی بوده و دسترسی\u200cهای مدیریتی آن محدود شده است.'},
    '12113': {   'pluginName': 'افشای آدرس IP داخلی وب\u200cسرور از طریق متد PROPFIND',
                 'description': 'پیکربندی IIS در میزبان راه دور از طریق رابط WebDAV (متد PROPFIND) آدرس IP خصوصی داخلی '
                                'سرور را در پاسخ HTTP افشا می\u200cکند.',
                 'solution': 'تنظیمات IIS و WebDAV را مطابق راهنمای امنیتی مایکروسافت اصلاح کرده و متدهای غیرضروری '
                             'HTTP را غیرفعال کنید.'},
    '12234': {   'pluginName': 'شناسایی سرویس وب Terminal Services',
                 'description': 'میزبان راه دور برای ارائه دسترسی وب به Terminal Services (منبع tsweb یا RD Web) '
                                'پیکربندی شده است.',
                 'solution': 'دسترسی به صفحه وب Terminal Services را با احراز هویت قوی و رمزنگاری HTTPS محافظت کنید و '
                             'در صورت عدم نیاز غیرفعال نمایید.'},
    '10263': {   'pluginName': 'شناسایی سرور SMTP',
                 'description': 'یک سرور پست الکترونیک (SMTP) روی این پورت در حال اجرا است. از آنجایی که سرورهای SMTP '
                                'هدف حملات هرزنامه، Relay غیرمجاز و سوءاستفاده هستند، بررسی پیکربندی آن\u200cها ضروری '
                                'است.',
                 'solution': 'در صورت عدم نیاز سرویس SMTP را غیرفعال کنید؛ در غیر این صورت ترافیک ورودی را فیلتر کرده '
                             'و از باز بودن Open Relay جلوگیری نمایید.'},
    '18528': {   'pluginName': 'بررسی اتصال به سرور SMTP',
                 'description': 'اسکنر Nessus توانست به سرور SMTP راه دور متصل شده و دستور HELO را با موفقیت ارسال '
                                'کند.',
                 'solution': 'این پلاگین اطلاعاتی است.'},
    '11424': {   'pluginName': 'شناسایی سرویس WebDAV',
                 'description': 'سرویس WebDAV (افزونه استاندارد HTTP برای مدیریت و ویرایش فایل\u200cها روی '
                                'وب\u200cسرور) روی میزبان فعال است. فعال بودن بدون کنترل WebDAV می\u200cتواند ریسک '
                                'تغییر یا بارگذاری غیرمجاز فایل ایجاد کند.',
                 'solution': 'در صورت عدم نیاز، WebDAV را در وب\u200cسرور (مانند IIS یا Apache) غیرفعال کرده یا دسترسی '
                             'به آن را با احراز هویت قوی محدود کنید.'},
    '57333': {   'pluginName': 'روش\u200cهای احراز هویت سرور NNTP',
                 'description': 'سرور NNTP راه دور روش\u200cهای احراز هویت پشتیبانی\u200cشده خود را اعلام می\u200cکند؛ '
                                'اگر احراز هویت روی کانال رمزنگاری\u200cنشده انجام شود، اطلاعات کاربری به صورت متن باز '
                                'منتقل می\u200cگردد.',
                 'solution': 'فهرست روش\u200cهای احراز هویت را بررسی کرده و احراز هویت را تنها روی ارتباط '
                             'رمزنگاری\u200cشده TLS مجاز نمایید.'},
    '17204': {   'pluginName': 'دسترسی ناشناس خواندن/نوشتن به سرور اخبار (NNTP)',
                 'description': 'سرور NNTP روی میزبان دسترسی ناشناس (بدون احراز هویت) برای کاربران راه دور فراهم کرده '
                                'است که می\u200cتواند منجر به انتشار اطلاعات یا سوءاستفاده شود.',
                 'solution': 'احراز هویت اجباری را در سرویس NNTP فعال کنید یا اتصالات ورودی را به آدرس\u200cهای مجاز '
                             'فیلتر نمایید.'},
    '11033': {   'pluginName': 'افشای اطلاعات از طریق سرور اخبار (NNTP)',
                 'description': 'با بررسی سرویس NNTP روی میزبان راه دور، اطلاعاتی درباره وضعیت سرور و قابلیت\u200cهای '
                                'آن قابل جمع\u200cآوری است.',
                 'solution': 'در صورت عدم استفاده، سرویس NNTP را غیرفعال کرده یا دسترسی به پورت 119 را محدود کنید.'},
    '122257': {   'pluginName': 'آسیب\u200cپذیری منع سرویس (DoS) در HP iLO 2 نسخه 2.23 و پایین\u200cتر',
                  'description': 'آسیب\u200cپذیری منع سرویس (Denial of Service) در رابط مدیریتی Integrated Lights-Out '
                                 '(iLO) 2 به دلیل پردازش نادرست درخواست\u200cها وجود دارد.',
                  'solution': 'میان\u200cپایه (Firmware) دستگاه HP iLO 2 را به نسخه 2.25 یا بالاتر ارتقا دهید و دسترسی '
                              'به رابط مدیریت را به شبکه ایزوله محدود کنید.'},
    '20285': {   'pluginName': 'شناسایی رابط مدیریت HP Integrated Lights-Out (iLO)',
                 'description': 'میزبان راه دور یک سرور/رابط مدیریت از راه دور HP Integrated Lights-Out (iLO) است.',
                 'solution': 'ترافیک ورودی به رابط مدیریت iLO را به شبکه مدیریتی ایزوله و آدرس\u200cهای IP مدیران '
                             'سیستم محدود کنید.'},
    '90525': {   'pluginName': 'آسیب\u200cپذیری\u200cهای متعدد OpenSSL در Cisco IOS (CSCut46130)',
                 'description': 'دستگاه Cisco IOS راه دور فاقد وصله امنیتی لازم بوده و تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای متعدد OpenSSL قرار دارد.',
                 'solution': 'نسخه Cisco IOS را به نسخه اصلاح\u200cشده معرفی\u200cشده در شناسه خطای Cisco CSCut46130 '
                             'ارتقا دهید.'},
    '93899': {   'pluginName': 'آسیب\u200cپذیری\u200cهای متعدد منع سرویس در مسیریابی Multicast سیسکو IOS '
                               '(cisco-sa-20160928-msdp)',
                 'description': 'بر اساس نسخه و پیکربندی گزارش\u200cشده، دستگاه Cisco IOS راه دور تحت تأثیر '
                                'آسیب\u200cپذیری\u200cهای منع سرویس در MSDP قرار دارد.',
                 'solution': 'نسخه Cisco IOS را به نسخه اصلاح\u200cشده معرفی\u200cشده در اطلاعیه امنیتی '
                             'cisco-sa-20160928-msdp ارتقا دهید.'},
    '73341': {   'pluginName': 'آسیب\u200cپذیری منع سرویس (DoS) در Cisco IOS IKEv2 (cisco-sa-20140326-ikev2)',
                 'description': 'بر اساس نسخه گزارش\u200cشده، سیستم\u200cعامل Cisco IOS روی میزبان راه دور تحت تأثیر '
                                'آسیب\u200cپذیری منع سرویس در پیاده\u200cسازی IKEv2 قرار دارد.',
                 'solution': 'نسخه Cisco IOS را به نسخه اصلاح\u200cشده معرفی\u200cشده در اطلاعیه امنیتی '
                             'cisco-sa-20140326-ikev2 ارتقا دهید.'},
    '88988': {   'pluginName': 'آسیب\u200cپذیری\u200cهای متعدد OpenSSL در Cisco IOS (CSCup22590)',
                 'description': 'دستگاه Cisco IOS راه دور فاقد وصله امنیتی ارائه\u200cشده توسط سیسکو است و سرویس تحت '
                                'تأثیر آسیب\u200cپذیری\u200cهای OpenSSL روی آن فعال می\u200cباشد.',
                 'solution': 'نسخه Cisco IOS را به نسخه اصلاح\u200cشده معرفی\u200cشده در شناسه خطای Cisco CSCup22590 '
                             'ارتقا دهید.'},
    '77153': {   'pluginName': 'آسیب\u200cپذیری منع سرویس (DoS) در Cisco IOS EnergyWise (cisco-sa-20140806-energywise)',
                 'description': 'بر اساس نسخه گزارش\u200cشده، نرم\u200cافزار Cisco IOS روی میزبان راه دور دارای '
                                'آسیب\u200cپذیری منع سرویس در قابلیت EnergyWise است.',
                 'solution': 'وصله امنیتی یا نسخه اصلاح\u200cشده معرفی\u200cشده در اطلاعیه امنیتی سیسکو را اعمال '
                             'نمایید.'},
    '82574': {   'pluginName': 'آسیب\u200cپذیری منع سرویس (DoS) در Cisco IOS IKEv2 (cisco-sa-20150325-ikev2)',
                 'description': 'بر اساس نسخه گزارش\u200cشده، نرم\u200cافزار Cisco IOS روی دستگاه راه دور دارای '
                                'آسیب\u200cپذیری منع سرویس در ماژول IKEv2 است.',
                 'solution': 'وصله امنیتی یا نسخه اصلاح\u200cشده معرفی\u200cشده در اطلاعیه امنیتی '
                             'cisco-sa-20150325-ikev2 را نصب نمایید.'},
    '86246': {   'pluginName': 'آسیب\u200cپذیری منع سرویس (DoS) در Cisco IOS IPv6 Snooping (cisco-sa-20150923-fhs)',
                 'description': 'دستگاه Cisco IOS راه دور فاقد وصله امنیتی لازم بوده و قابلیت IPv6 Snooping روی آن '
                                'فعال است که می\u200cتواند منجر به از کار افتادن دستگاه شود.',
                 'solution': 'نرم\u200cافزار دستگاه را به نسخه اصلاح\u200cشده معرفی\u200cشده در شناسه\u200cهای خطای '
                             'CSCuo04400 و CSCus19794 ارتقا دهید.'},
    '11367': {   'pluginName': 'شناسایی سرویس Discard',
                 'description': 'میزبان راه دور سرویس discard را اجرا می\u200cکند. این سرویس معمولاً یک سوکت شنونده '
                                'راه\u200cاندازی می\u200cکند و هر داده\u200cای که به آن ارسال شود را دور '
                                'می\u200cاندازد.',
                 'solution': 'در سیستم\u200cهای Unix، خط discard را در /etc/inetd.conf کامنت کنید و پروسه inetd را '
                             'مجدداً راه\u200cاندازی کنید.'},
    '39466': {   'pluginName': 'CGI عمومی XSS (تست سریع)',
                 'description': 'وب\u200cسرور راه دور میزبان اسکریپت\u200cهای CGI است که رشته\u200cهای درخواست با '
                                'محتویات مخرب را به طور مناسب پاکسازی نمی\u200cکنند.',
                 'solution': 'دسترسی به برنامه آسیب\u200cپذیر را محدود کنید. برای وصله یا ارتقا با فروشنده تماس '
                             'بگیرید.'},
    '55904': {   'pluginName': 'CGI عمومی Script Injection (تست سریع)',
                 'description': 'وب\u200cسرور راه دور میزبان یک یا چند اسکریپت CGI است که رشته\u200cهای درخواست را به '
                                'طور مناسب پاکسازی نمی\u200cکنند.',
                 'solution': 'دسترسی به برنامه آسیب\u200cپذیر را محدود کنید. برای وصله یا ارتقا با فروشنده تماس '
                             'بگیرید.'},
    '49067': {   'pluginName': 'CGI عمومی HTML Injection (تست سریع)',
                 'description': 'وب\u200cسرور راه دور میزبان اسکریپت\u200cهای CGI است که رشته\u200cهای درخواست با '
                                'محتویات مخرب را به طور مناسب پاکسازی نمی\u200cکنند.',
                 'solution': 'یا دسترسی به برنامه آسیب\u200cپذیر را محدود کنید یا برای به\u200cروزرسانی با فروشنده '
                             'تماس بگیرید.'},
    '121516': {   'pluginName': 'شناسایی JBoss Remoting',
                  'description': 'میزبان راه دور سرویس JBoss Remoting را اجرا می\u200cکند که یک فریم\u200cورک عمومی '
                                 'برای ارتباط راه دور فراهم می\u200cکند.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '12053': {   'pluginName': 'حل نام دامنه کامل میزبان (FQDN)',
                 'description': 'Nessus توانست نام دامنه کامل (FQDN) میزبان راه دور را حل کند.',
                 'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '46215': {   'pluginName': 'عدم تطابق نام میزبان و آدرس IP',
                 'description': 'نام این ماشین یا حل نمی\u200cشود یا به آدرس IP متفاوتی حل می\u200cشود. این ممکن است '
                                'مشکلاتی ایجاد کند.',
                 'solution': 'DNS معکوس یا فایل host را اصلاح کنید.'},
    '165678': {   'pluginName': 'Cisco IOS Software آسیب\u200cپذیری DoS پروتکل صنعتی عمومی '
                                '(cisco-sa-iosxe-cip-dos-9rTbKLt9)',
                  'description': 'آسیب\u200cپذیری در پردازش بسته\u200cهای ناقص پروتکل صنعتی عمومی (CIP) که به روتر '
                                 'ارسال می\u200cشوند.',
                  'solution': 'به نسخه ثابت مربوط که در Cisco bug ID CSCwa96810 ارجاع شده ارتقا دهید.'},
    '148223': {   'pluginName': 'Cisco IOS Software آسیب\u200cپذیری DoS مدیریت منابع ARP (cisco-sa-arp-mtfhBfjE)',
                  'description': 'آسیب\u200cپذیری در مدیریت Address Resolution Protocol (ARP) نرم\u200cافزار Cisco IOS '
                                 'که می\u200cتواند به مهاجم اجازه حمله DoS دهد.',
                  'solution': 'به نسخه ثابت مربوط که در Cisco bug ID CSCvv75175 ارجاع شده ارتقا دهید.'},
    '142959': {   'pluginName': 'Cisco IOS Software آسیب\u200cپذیری DoS پروتکل PROFINET '
                                '(cisco-sa-ios-profinet-dos-65qYG3W5)',
                  'description': 'بر اساس نسخه و پیکربندی گزارش شده، نرم\u200cافزار Cisco IOS که روی میزبان راه دور '
                                 'اجرا می\u200cشود دارای آسیب\u200cپذیری DoS است.',
                  'solution': 'به نسخه ثابت مربوط که در Cisco bug ID CSCvr54115 ارجاع شده ارتقا دهید.'},
    '141231': {   'pluginName': 'Cisco IOS Software آسیب\u200cپذیری DoS در MP BGP EVPN '
                                '(cisco-sa-ios-bgp-evpn-dos-LNfYJxfF)',
                  'description': 'بر اساس نسخه گزارش شده، IOS تحت تأثیر آسیب\u200cپذیری انکار سرویس (DoS) در '
                                 'پیاده\u200cسازی MP BGP EVPN قرار دارد.',
                  'solution': 'به نسخه ثابت مربوط که در Cisco bug IDs CSCvr81264 و CSCvr83128 ارجاع شده ارتقا دهید.'},
    '132048': {   'pluginName': 'Cisco IOS Software آسیب\u200cپذیری نشت حافظه ایجنت PnP '
                                '(cisco-sa-20180926-pnp-memleak)',
                  'description': 'بر اساس نسخه گزارش شده، Cisco IOS تحت تأثیر آسیب\u200cپذیری نشت حافظه در ایجنت '
                                 'Software Plug and Play قرار دارد.',
                  'solution': 'به نسخه ثابت مربوط که در Cisco bug ID CSCvi30136 ارجاع شده ارتقا دهید.'},
    '132634': {   'pluginName': 'تلاش\u200cهای اتصال SSLv2 منسوخ',
                  'description': 'این پلاگین هرگونه اتصال SSLv2 که به عنوان بخشی از اسکن تلاش شده را شمارش و گزارش '
                                 'می\u200cدهد.',
                  'solution': 'این پلاگین اطلاعاتی است و نیازی به اقدام خاصی ندارد.'},
    '15588': {   'pluginName': 'شناسایی ترافیک HTTP روی پورت SSL وب\u200cسرور',
                 'description': 'Nessus کشف کرده که با HTTP متن باز روی پورت SSL ارتباط برقرار می\u200cکند. Nessus این '
                                'موضوع را به طور خودکار اصلاح کرده است.',
                 'solution': 'تست\u200cهای SSL را در تنظیمات Services فعال کنید، یا اگر این گزینه قبلاً فعال است '
                             'timeout را افزایش دهید.'},
    '40406': {   'pluginName': 'خطاهای HTTP در تست\u200cهای عمومی CGI',
                 'description': 'هنگام اجرای تست\u200cهای عمومی CGI روی وب سرور راه دور، Nessus با مشکلاتی مواجه شده '
                                'است. این ممکن است نشان\u200cدهنده مشکلات در پیکربندی وب سرور، محدودیت\u200cهای شبکه، '
                                'یا وجود مکانیزم\u200cهای محافظتی باشد.',
                 'solution': 'اسکن مجدد با timeout شبکه طولانی\u200cتر یا کاهش موازی\u200cسازی. همچنین بررسی '
                             'لاگ\u200cهای وب سرور برای شناسایی علت دقیق خطاها و رفع مشکلات پیکربندی.'},
    '140657': {   'pluginName': 'افزایش سطح دسترسی Microsoft Netlogon (Zerologon)',
                  'severity': '4',
                  'description': 'کنترلر دامنه ویندوز در برابر آسیب\u200cپذیری حیاتی Zerologon (CVE-2020-1472) در '
                                 'پروتکل Netlogon آسیب\u200cپذیر است. مهاجم بدون احراز هویت در شبکه می\u200cتواند با '
                                 'ارسال بسته\u200cهای دستکاری\u200cشده Netlogon، رمز عبور حساب ماشین کنترلر دامنه را '
                                 'بازنشانی کرده و دسترسی مدیر دامنه (Domain Admin) به دست آورد.',
                  'solution': 'به\u200cروزرسانی امنیتی اوت ۲۰۲۰ مایکروسافت و پس از آن را نصب کرده و حالت Full Secure '
                              'Channel Enforcement را برای Netlogon فعال کنید.',
                  'see_also': 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-1472'},
    '134420': {   'pluginName': 'اجرای کد از راه دور در فشرده\u200cسازی SMBv3 ویندوز (SMBGhost)',
                  'severity': '4',
                  'description': 'میزبان ویندوز در برابر آسیب\u200cپذیری حیاتی اجرای کد از راه دور در پیاده\u200cسازی '
                                 'فشرده\u200cسازی پروتکل SMBv3.1.1 (شناخته\u200cشده به نام SMBGhost / CVE-2020-0796) '
                                 'آسیب\u200cپذیر است. مهاجم بدون احراز هویت می\u200cتواند با ارسال بسته '
                                 'دستکاری\u200cشده SMBv3 کد دلخواه اجرا کند.',
                  'solution': 'به\u200cروزرسانی امنیتی KB4551762 مایکروسافت را نصب کنید و تا زمان نصب وصله، '
                              'فشرده\u200cسازی SMBv3 را غیرفعال و پورت 445 را در مرزهای شبکه مسدود نمایید.',
                  'see_also': 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-0796'},
    '94437': {   'pluginName': 'پشتیبانی از رمزهای بلوکی ۶۴ بیتی SSL/TLS (حمله SWEET32)',
                 'severity': '2',
                 'description': 'سرویس SSL/TLS از الگوریتم\u200cهای رمزنگاری بلوکی ۶۴ بیتی (مانند 3DES یا Blowfish) '
                                'پشتیبانی می\u200cکند. در انتقال داده\u200cهای حجیم، این رمزنگاری\u200cها در برابر '
                                'حمله تصادم SWEET32 (CVE-2016-2183) آسیب\u200cپذیر هستند و امکان بازیابی بخشی از متن '
                                'ساده را به مهاجم می\u200cدهند.',
                 'solution': 'پیکربندی SSL/TLS سرور را اصلاح کرده و تمام رمزهای بلوکی ۶۴ بیتی (مانند DES و 3DES) را '
                             'غیرفعال کنید و از AES-GCM یا ChaCha20 استفاده نمایید.',
                 'see_also': 'https://sweet32.info/'},
    '156016': {   'pluginName': 'اجرای کد از راه دور در Apache Log4j (Log4Shell)',
                  'severity': '4',
                  'description': 'سرویس تحت وب میزبان راه دور از نسخه آسیب\u200cپذیر کتابخانه Apache Log4j استفاده '
                                 'می\u200cکند و در برابر آسیب\u200cپذیری بحرانی Log4Shell (CVE-2021-44228) '
                                 'آسیب\u200cپذیر است که به مهاجم اجازه اجرای کد دلخواه از راه دور از طریق تزریق JNDI '
                                 'را می\u200cدهد.',
                  'solution': 'کتابخانه Apache Log4j را به نسخه 2.17.1 یا بالاتر ارتقا دهید یا وصله امنیتی تولیدکننده '
                              'برنامه را نصب نمایید.',
                  'see_also': 'https://logging.apache.org/log4j/2.x/security.html'},
    '151488': {   'pluginName': 'اجرای کد از راه دور در Windows Print Spooler (PrintNightmare)',
                  'severity': '4',
                  'description': 'سرویس Print Spooler ویندوز در میزبان راه دور به دلیل عدم نصب وصله یا پیکربندی ناامن '
                                 'رجیستری Point and Print در برابر آسیب\u200cپذیری PrintNightmare (CVE-2021-34527) '
                                 'آسیب\u200cپذیر است.',
                  'solution': 'به\u200cروزرسانی\u200cهای امنیتی مایکروسافت را نصب کنید، کلیدهای رجیستری '
                              'RestrictDriverInstallationToAdministrators را تنظیم کرده و در سرورهایی که نیازی به چاپ '
                              'ندارند سرویس Print Spooler را غیرفعال نمایید.',
                  'see_also': 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527'},
    '151440': {   'pluginName': 'فعال بودن سرویس Windows Print Spooler (بررسی ریسک PrintNightmare)',
                  'severity': '2',
                  'description': 'سرویس Windows Print Spooler روی میزبان راه دور فعال است که در صورت عدم اعمال '
                                 'وصله\u200cها یا تنظیمات امنیتی می\u200cتواند سطح حمله مرتبط با PrintNightmare را '
                                 'افزایش دهد.',
                  'solution': 'در سرورها (به\u200cویژه کنترلرهای دامنه) در صورت عدم نیاز به خدمات چاپ، سرویس Print '
                              'Spooler را متوقف و غیرفعال کنید.'},
    '147171': {   'pluginName': 'دور زدن احراز هویت در Microsoft Exchange Server (ProxyLogon)',
                  'severity': '4',
                  'description': 'سرور Microsoft Exchange در برابر آسیب\u200cپذیری دور زدن احراز هویت و SSRF شناخته '
                                 'شده به نام ProxyLogon (CVE-2021-26855) آسیب\u200cپذیر است که می\u200cتواند به اجرای '
                                 'کد از راه دور با دسترسی SYSTEM منجر شود.',
                  'solution': 'فوراً آخرین به\u200cروزرسانی\u200cهای امنیتی تجمعی (CU) و وصله\u200cهای اضطراری '
                              'مایکروسافت برای Exchange Server را نصب کرده و سرور را از نظر وجود Web Shell بررسی کنید.',
                  'see_also': 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-26855'},
    '152458': {   'pluginName': 'اجرای کد از راه دور در Microsoft Exchange Server (ProxyShell)',
                  'severity': '4',
                  'description': 'سرور Microsoft Exchange در برابر زنجیره آسیب\u200cپذیری ProxyShell (CVE-2021-34473, '
                                 'CVE-2021-34523, CVE-2021-31207) آسیب\u200cپذیر است که به مهاجم غیرمجاز اجازه اجرای '
                                 'کد از راه دور را می\u200cدهد.',
                  'solution': 'به\u200cروزرسانی\u200cهای امنیتی مایکروسافت برای Exchange Server را فوراً نصب کرده و '
                              'سیستم را برای نشانه\u200cهای نفوذ بررسی نمایید.',
                  'see_also': 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34473'}}

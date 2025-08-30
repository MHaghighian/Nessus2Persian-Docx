import re
from pathlib import Path

class HTMLParser:
    def __init__(self, html_file_path):
        self.html_file_path = Path(html_file_path)
        self.ip_to_name = {}
        self._parse_html()
    
    def _parse_html(self):
        """پارس کردن فایل HTML و استخراج نام کامپیوترها"""
        if not self.html_file_path.exists():
            print(f"❌ HTML file not found: {self.html_file_path}")
            return
        
        try:
            with open(self.html_file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # استفاده از regex برای پیدا کردن ردیف‌های جدول
            # الگو: <td class="head">نام</td><td class="head">IP</td>
            pattern = r'<td class="head">([^<]+)</td>\s*<td class="head">([^<]+)</td>\s*<td class="head">([^<]+)</td>'
            matches = re.findall(pattern, content)
            
            for match in matches:
                # match[0] = Status, match[1] = Name, match[2] = IP
                name = match[1].strip()
                ip = match[2].strip()
                
                # اگر نام کامپیوتر با IP متفاوت باشد، آن را ذخیره کن
                if name != ip:
                    self.ip_to_name[ip] = name
                else:
                    # اگر نام همان IP باشد، نام خالی بگذار
                    self.ip_to_name[ip] = ""
            
            print(f"✅ {len(self.ip_to_name)} IPs extracted from HTML file")
            
        except Exception as e:
            print(f"❌ Error parsing HTML file: {e}")
    
    def get_computer_name(self, ip):
        """دریافت نام کامپیوتر برای یک IP"""
        return self.ip_to_name.get(ip, "")
    
    def get_all_ips(self):
        """دریافت تمام IP های موجود در فایل HTML"""
        return list(self.ip_to_name.keys())

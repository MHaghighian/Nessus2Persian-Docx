import re
from pathlib import Path

class HTMLParser:
    def __init__(self, html_file_path):
        self.html_file_path = Path(html_file_path)
        self.ip_to_name = {}
        self._parse_html()
    
    def _parse_html(self):
        """Parse the HTML file and extract IP-to-computer-name mappings."""
        if not self.html_file_path.exists():
            print(f"❌ HTML file not found: {self.html_file_path}")
            return

        try:
            with open(self.html_file_path, 'r', encoding='utf-8') as f:
                content = f.read()

            # Match table cells: <td class="head">Status</td><td class="head">Name</td><td class="head">IP</td>
            pattern = r'<td class="head">([^<]+)</td>\s*<td class="head">([^<]+)</td>\s*<td class="head">([^<]+)</td>'
            matches = re.findall(pattern, content)

            for match in matches:
                name = match[1].strip()
                ip = match[2].strip()
                self.ip_to_name[ip] = name if name != ip else ""

            print(f"✅ {len(self.ip_to_name)} IPs extracted from HTML file")

        except Exception as e:
            print(f"❌ Error parsing HTML file: {e}")

    def get_computer_name(self, ip):
        """Return the computer name mapped to an IP address."""
        return self.ip_to_name.get(ip, "")

    def get_all_ips(self):
        """Return all IP addresses parsed from the HTML file."""
        return list(self.ip_to_name.keys())

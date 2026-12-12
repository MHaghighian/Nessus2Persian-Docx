#!/usr/bin/env python3
from lxml import etree

class NESSUS:
    def __init__(self, xml_content):
        # پارامترهای تک مقداری (string)
        self.single_params = [
            "agent", "cvss3_base_score", "cvss3_temporal_score", "cvss3_temporal_vector", "cvss3_vector",
            "cvss_base_score", "cvss_temporal_score", "cvss_temporal_vector", "cvss_vector", "description",
            "exploit_available", "exploitability_ease", "exploited_by_nessus", "fname", "in_the_news",
            "patch_publication_date", "plugin_modification_date", "plugin_name", "plugin_publication_date",
            "plugin_type", "script_version", "see_also", "solution", "synopsis", "vuln_publication_date",
            "compliance",
            "{http://www.nessus.org/cm}compliance-check-id",
            "{http://www.nessus.org/cm}compliance-check-name",
            "{http://www.nessus.org/cm}audit-file",
            "{http://www.nessus.org/cm}compliance-info",
            "{http://www.nessus.org/cm}compliance-result",
            "{http://www.nessus.org/cm}compliance-see-also"
        ]
        # تبدیل رشته XML به بایت‌ها
        bytes_xml = bytes(xml_content, encoding='utf-8')
        self.p = etree.XMLParser(huge_tree=True, ns_clean=True, recover=True)
        self.root = etree.fromstring(text=bytes_xml, parser=self.p)

    def parse_nessus_by_host_plug(self):
        vulnerabilities = dict()
        for block in self.root:
            if block.tag == "Report":
                for report_host in block:
                    # جمع‌آوری اطلاعات HostProperties
                    host_properties_dict = {}
                    for report_item in report_host:
                        if report_item.tag == "HostProperties":
                            for host_prop in report_item:
                                host_properties_dict[host_prop.attrib['name']] = host_prop.text
                    
                    # پردازش آیتم‌های هر میزبان
                    for report_item in report_host:
                        if 'pluginName' in report_item.attrib:
                            vulner_struct = {
                                'host': report_host.attrib.get('name', ''),
                                'port': report_item.attrib.get('port', '0'),
                                'pluginName': report_item.attrib.get('pluginName', ''),
                                'pluginFamily': report_item.attrib.get('pluginFamily', ''),
                                'pluginID': report_item.attrib.get('pluginID', ''),
                                'svc_name': report_item.attrib.get('svc_name', ''),
                                'protocol': report_item.attrib.get('protocol', ''),
                                'severity': report_item.attrib.get('severity', '0'),
                            }
                            # خواندن پارامترهای داخلی
                            for param in report_item:
                                if param.tag == "risk_factor":
                                    vulner_struct['riskFactor'] = param.text
                                elif param.tag == "plugin_output":
                                    if param.text:
                                        vulner_struct.setdefault("plugin_output", [])
                                        if param.text not in vulner_struct["plugin_output"]:
                                            vulner_struct["plugin_output"].append(param.text)
                                else:
                                    if param.tag not in self.single_params:
                                        vulner_struct.setdefault(param.tag, [])
                                        # اطمینان از اینکه لیست است
                                        if not isinstance(vulner_struct[param.tag], list):
                                            vulner_struct[param.tag] = [vulner_struct[param.tag]]
                                        if param.text not in vulner_struct[param.tag]:
                                            vulner_struct[param.tag].append(param.text)
                                    else:
                                        vulner_struct[param.tag] = param.text
                            # اضافه کردن host properties به ساختار آسیب‌پذیری
                            for key, value in host_properties_dict.items():
                                vulner_struct[key] = value
                            
                            # تعیین شناسه منحصربفرد آسیب‌پذیری
                            compliance_check_id = ""
                            if vulner_struct.get('compliance') == 'true':
                                compliance_check_id = vulner_struct.get('{http://www.nessus.org/cm}compliance-check-id', "")
                            
                            if compliance_check_id == "":
                                vulner_id = f"{vulner_struct['host']}|{vulner_struct['port']}|{vulner_struct['protocol']}|{vulner_struct['pluginID']}"
                            else:
                                vulner_id = f"{vulner_struct['host']}|{vulner_struct['port']}|{vulner_struct['protocol']}|{vulner_struct['pluginID']}|{compliance_check_id}"
                            
                            if vulner_id not in vulnerabilities:
                                vulnerabilities[vulner_id] = vulner_struct
        return vulnerabilities

    def parse_nessus_by_vuln(self):
        vulns = dict()
        for block in self.root:
            if block.tag == "Report":
                for report_host in block:
                    host_properties_dict = {}
                    for report_item in report_host:
                        if report_item.tag == "HostProperties":
                            for host_prop in report_item:
                                # اصلاح نام کلید host_fqdn
                                if host_prop.attrib['name'] == 'host-fqdn':
                                    host_properties_dict['host_fqdn'] = host_prop.text
                                else:
                                    host_properties_dict[host_prop.attrib['name']] = host_prop.text
                        
                        if 'pluginName' in report_item.attrib:
                            vulner_struct = {
                                'host': report_host.attrib.get('name', ''),
                                'port': report_item.attrib.get('port', '0'),
                                'pluginName': report_item.attrib.get('pluginName', ''),
                                'pluginFamily': report_item.attrib.get('pluginFamily', ''),
                                'pluginID': report_item.attrib.get('pluginID', ''),
                                'svc_name': report_item.attrib.get('svc_name', ''),
                                'protocol': report_item.attrib.get('protocol', ''),
                                'severity': report_item.attrib.get('severity', '0'),
                            }
                            for param in report_item:
                                if param.tag == "risk_factor":
                                    vulner_struct['riskFactor'] = param.text
                                elif param.tag == "plugin_output":
                                    if param.text:
                                        vulner_struct.setdefault("plugin_output", [])
                                        if param.text not in vulner_struct["plugin_output"]:
                                            vulner_struct["plugin_output"].append(param.text)
                                else:
                                    if param.tag not in self.single_params:
                                        vulner_struct.setdefault(param.tag, [])
                                        if not isinstance(vulner_struct[param.tag], list):
                                            vulner_struct[param.tag] = [vulner_struct[param.tag]]
                                        if param.text not in vulner_struct[param.tag]:
                                            vulner_struct[param.tag].append(param.text)
                                    else:
                                        vulner_struct[param.tag] = param.text
                            
                            # افزودن اطلاعات host properties
                            for key, value in host_properties_dict.items():
                                vulner_struct[key] = value
                            
                            compliance_check_id = ""
                            if vulner_struct.get('compliance') == 'true':
                                compliance_check_id = vulner_struct.get('{http://www.nessus.org/cm}compliance-check-id', "")

                            host = vulner_struct['host']
                            port = vulner_struct['port']
                            protocol = vulner_struct['protocol']

                            # اگر pluginID قبلا ثبت نشده، ایجاد ورودی جدید
                            if vulner_struct['pluginID'] not in vulns:
                                # تبدیل مقادیر به لیست برای ترکیب نهایی
                                if 'host_fqdn' in vulner_struct and vulner_struct['host_fqdn']:
                                    vulner_struct['host_fqdn'] = [vulner_struct['host_fqdn']]
                                else:
                                    vulner_struct['host_fqdn'] = []
                                vulner_struct['plugin_output'] = list(vulner_struct.get('plugin_output', []))

                                target = host if port == '0' else f"{host}:{port}/{protocol}"

                                vulner_struct['host'] = [host]
                                vulner_struct['port'] = [port]
                                vulner_struct['protocol'] = [protocol]
                                vulner_struct['target'] = [target]

                                vulns[vulner_struct['pluginID']] = vulner_struct
                            else:
                                # افزودن اطلاعات جدید به ورودی قبلی
                                existing = vulns[vulner_struct['pluginID']]
                                existing['host'].append(host)
                                existing['port'].append(port)
                                existing['protocol'].append(protocol)

                                target = host if port == '0' else f"{host}:{port}/{protocol}"
                                if target not in existing['target']:
                                    existing['target'].append(target)

                                if vulner_struct.get('host_fqdn'):
                                    fqdn = vulner_struct['host_fqdn']
                                    if fqdn not in existing['host_fqdn']:
                                        existing['host_fqdn'].append(fqdn)
                                for out_item in vulner_struct.get('plugin_output', []):
                                    if out_item and out_item not in existing['plugin_output']:
                                        existing['plugin_output'].append(out_item)

        return vulns

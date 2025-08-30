#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re
from collections import defaultdict

def extract_service_name(plugin_name, description):
    """
    استخراج نام سرویس/سیستم عامل از نام plugin و توضیحات
    """
    # تبدیل به lowercase برای مقایسه بهتر
    name_lower = plugin_name.lower()
    desc_lower = description.lower() if description else ""
    
    # الگوهای شناخته شده
    patterns = {
        'ubuntu': ['ubuntu', 'debian'],
        'centos': ['centos', 'red hat', 'rhel'],
        'windows': ['windows', 'microsoft'],
        'mysql': ['mysql', 'mariadb'],
        'apache': ['apache', 'httpd'],
        'nginx': ['nginx'],
        'ssh': ['ssh', 'openssh'],
        'ftp': ['ftp', 'vsftpd'],
        'telnet': ['telnet'],
        'smtp': ['smtp', 'postfix', 'sendmail'],
        'dns': ['dns', 'bind'],
        'dhcp': ['dhcp'],
        'snmp': ['snmp'],
        'ldap': ['ldap'],
        'kerberos': ['kerberos'],
        'samba': ['samba', 'smb'],
        'postgresql': ['postgresql', 'postgres'],
        'oracle': ['oracle'],
        'sqlserver': ['sql server', 'mssql'],
        'tomcat': ['tomcat'],
        'jboss': ['jboss'],
        'weblogic': ['weblogic'],
        'websphere': ['websphere'],
        'iis': ['iis', 'internet information services'],
        'exchange': ['exchange'],
        'sharepoint': ['sharepoint'],
        'active_directory': ['active directory', 'ad'],
        'firewall': ['firewall', 'iptables', 'ufw'],
        'antivirus': ['antivirus', 'av'],
        'backup': ['backup'],
        'monitoring': ['monitoring', 'nagios', 'zabbix'],
        'virtualization': ['vmware', 'virtualbox', 'hyper-v'],
        'docker': ['docker', 'container'],
        'kubernetes': ['kubernetes', 'k8s']
    }
    
    # بررسی الگوها
    for service, keywords in patterns.items():
        for keyword in keywords:
            if keyword in name_lower or keyword in desc_lower:
                return service
    
    # اگر الگوی خاصی پیدا نشد، از نام plugin استفاده کن
    # حذف کلمات اضافی
    common_words = ['vulnerability', 'security', 'check', 'scan', 'detection', 'update', 'patch']
    words = name_lower.split()
    filtered_words = [word for word in words if word not in common_words and len(word) > 2]
    
    if filtered_words:
        return '_'.join(filtered_words[:3])  # حداکثر 3 کلمه
    
    return 'unknown'

def smart_deduplicate_vulnerabilities(vulns):
    """
    حذف هوشمند آسیب‌پذیری‌های تکراری بر اساس سرویس/سیستم عامل
    """
    print("🔍 Starting smart deduplication...")
    
    # گروه‌بندی آسیب‌پذیری‌ها بر اساس IP و سرویس
    ip_service_groups = defaultdict(lambda: defaultdict(list))
    
    for plugin_id, vuln in vulns.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]
        
        for target in targets:
            if ':' in target:
                ip = target.split(':')[0]
            else:
                ip = target
            
            # استخراج نام سرویس
            service_name = extract_service_name(
                vuln.get('pluginName', ''),
                vuln.get('description', '')
            )
            
            # اضافه کردن plugin_id به آسیب‌پذیری
            vuln_copy = vuln.copy()
            vuln_copy['plugin_id'] = plugin_id
            
            # گروه‌بندی بر اساس IP و سرویس
            ip_service_groups[ip][service_name].append(vuln_copy)
    
    print(f"📊 Found {len(ip_service_groups)} unique IPs")
    
    # برای هر IP و سرویس، فقط بالاترین severity نگه دار
    deduplicated_vulns = {}
    removed_count = 0
    original_count = 0
    
    for ip, service_groups in ip_service_groups.items():
        print(f"📊 Processing IP {ip}:")
        
        for service_name, vuln_list in service_groups.items():
            original_count += len(vuln_list)
            
            if len(vuln_list) == 1:
                # فقط یک آسیب‌پذیری، نگه دار
                vuln = vuln_list[0]
                deduplicated_vulns[vuln['plugin_id']] = vuln
                print(f"  ✅ {service_name}: 1 vulnerability (kept)")
            else:
                # چندین آسیب‌پذیری، بالاترین severity نگه دار
                # مرتب‌سازی بر اساس severity (نزولی)
                vuln_list.sort(key=lambda x: int(x.get('severity', '0')), reverse=True)
                
                # نگه داشتن بالاترین severity
                highest_vuln = vuln_list[0]
                deduplicated_vulns[highest_vuln['plugin_id']] = highest_vuln
                
                removed_count += len(vuln_list) - 1
                print(f"  ✅ {service_name}: {len(vuln_list)} vulnerabilities -> 1 (Severity: {highest_vuln.get('severity', '0')})")
    
    print(f"✅ {removed_count} duplicate vulnerabilities removed")
    print(f"📊 Original count: {original_count}")
    print(f"📊 Final count: {len(deduplicated_vulns)}")
    
    return deduplicated_vulns

def analyze_vulnerability_groups(vulns):
    """
    تحلیل گروه‌های آسیب‌پذیری برای نمایش
    """
    print("\n📊 Vulnerability Group Analysis:")
    
    ip_service_groups = defaultdict(lambda: defaultdict(list))
    
    for plugin_id, vuln in vulns.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]
        
        for target in targets:
            if ':' in target:
                ip = target.split(':')[0]
            else:
                ip = target
            
            service_name = extract_service_name(
                vuln.get('pluginName', ''),
                vuln.get('description', '')
            )
            
            ip_service_groups[ip][service_name].append({
                'plugin_id': plugin_id,
                'name': vuln.get('pluginName', ''),
                'severity': vuln.get('severity', '0')
            })
    
    # نمایش 5 IP اول برای نمونه
    count = 0
    for ip, service_groups in ip_service_groups.items():
        if count >= 5:
            break
        
        print(f"\n📍 IP: {ip}")
        for service_name, vuln_list in service_groups.items():
            severity_counts = {}
            for vuln in vuln_list:
                severity = vuln['severity']
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            severity_str = ', '.join([f"{count}x {sev}" for sev, count in severity_counts.items()])
            print(f"  🔧 {service_name}: {len(vuln_list)} vulnerabilities ({severity_str})")
        
        count += 1

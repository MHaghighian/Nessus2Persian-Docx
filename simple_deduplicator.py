#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from collections import defaultdict

def simple_deduplicate_vulnerabilities(vulnerabilities):
    """حذف ساده آسیب‌پذیری‌های تکراری بر اساس IP و بالاترین severity"""
    print("🔍 Starting simple duplicate vulnerability removal...")
    
    # گروه‌بندی بر اساس IP
    ip_groups = defaultdict(list)
    
    for plugin_id, vuln in vulnerabilities.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]
        
        # استخراج IP ها
        for target in targets:
            if ':' in target:
                ip = target.split(':')[0]
            else:
                ip = target
            ip_groups[ip].append((plugin_id, vuln))
    
    print(f"📊 Number of unique IPs: {len(ip_groups)}")
    
    # انتخاب بالاترین severity برای هر IP
    deduplicated = {}
    
    for ip, vuln_list in ip_groups.items():
        if len(vuln_list) == 1:
            # فقط یک آسیب‌پذیری
            plugin_id, vuln = vuln_list[0]
            deduplicated[plugin_id] = vuln
        else:
            # چندین آسیب‌پذیری - انتخاب بالاترین severity
            highest_severity = 0
            best_vuln = None
            best_plugin_id = None
            
            for plugin_id, vuln in vuln_list:
                severity = int(vuln.get('severity', '0'))
                if severity > highest_severity:
                    highest_severity = severity
                    best_vuln = vuln
                    best_plugin_id = plugin_id
            
            if best_vuln:
                deduplicated[best_plugin_id] = best_vuln
                print(f"  ✅ IP {ip}: {len(vuln_list)} vulnerabilities -> 1 (Severity: {highest_severity})")
    
    original_count = len(vulnerabilities)
    final_count = len(deduplicated)
    removed_count = original_count - final_count
    
    print(f"✅ {removed_count} duplicate vulnerabilities removed")
    print(f"📊 Final count: {final_count} vulnerabilities")
    
    return deduplicated

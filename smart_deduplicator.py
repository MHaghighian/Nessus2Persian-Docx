#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import re
from collections import defaultdict

# الگوهای سرویس/سیستم‌عامل با تطبیق مرز کلمه (word boundary) برای جلوگیری از تطبیق اشتباه زیررشته‌ها
_SERVICE_PATTERNS = {
    'ubuntu': [r'\bubuntu\b', r'\bdebian\b', r'اوبونتو', r'دبیان'],
    'centos': [r'\bcentos\b', r'\bred hat\b', r'\brhel\b', r'\brockylinux\b', r'\balmalinux\b'],
    'windows': [r'\bwindows\b', r'\bmicrosoft\b', r'ویندوز', r'مایکروسافت'],
    'mysql': [r'\bmysql\b', r'\bmariadb\b'],
    'apache': [r'\bapache\b', r'\bhttpd\b'],
    'nginx': [r'\bnginx\b'],
    'ssh': [r'\bssh\b', r'\bopenssh\b'],
    'ftp': [r'\bftp\b', r'\bvsftpd\b'],
    'telnet': [r'\btelnet\b'],
    'smtp': [r'\bsmtp\b', r'\bpostfix\b', r'\bsendmail\b'],
    'dns': [r'\bdns\b', r'\bbind\b'],
    'dhcp': [r'\bdhcp\b'],
    'snmp': [r'\bsnmp\b'],
    'ldap': [r'\bldap\b', r'\bldaps\b'],
    'kerberos': [r'\bkerberos\b'],
    'samba': [r'\bsamba\b', r'\bsmb\b', r'\bsmbv1\b', r'\bsmbv2\b', r'\bsmbv3\b'],
    'rdp': [r'\brdp\b', r'\bremote desktop\b', r'\bterminal services\b'],
    'ssl_tls': [r'\bssl\b', r'\btls\b', r'\bopenssl\b', r'گواهی[‌\s]?نامه'],
    'postgresql': [r'\bpostgresql\b', r'\bpostgres\b'],
    'oracle': [r'\boracle\b', r'\btlsnr\b', r'\btnslsnr\b'],
    'sqlserver': [r'\bsql server\b', r'\bmssql\b'],
    'tomcat': [r'\btomcat\b'],
    'jboss': [r'\bjboss\b'],
    'weblogic': [r'\bweblogic\b'],
    'websphere': [r'\bwebsphere\b'],
    'iis': [r'\biis\b', r'\binternet information services\b'],
    'exchange': [r'\bexchange\b'],
    'sharepoint': [r'\bsharepoint\b'],
    'active_directory': [r'\bactive directory\b'],
    'firewall': [r'\bfirewall\b', r'\biptables\b', r'\bufw\b'],
    'antivirus': [r'\bantivirus\b', r'\banti-virus\b'],
    'backup': [r'\bbackup\b'],
    'monitoring': [r'\bmonitoring\b', r'\bnagios\b', r'\bzabbix\b', r'\bgrafana\b'],
    'virtualization': [r'\bvmware\b', r'\besxi\b', r'\bvirtualbox\b', r'\bhyper-v\b'],
    'docker': [r'\bdocker\b', r'\bcontainer\b'],
    'kubernetes': [r'\bkubernetes\b', r'\bk8s\b'],
}

_COMPILED_PATTERNS = {
    service: [re.compile(pat, re.IGNORECASE) for pat in patterns]
    for service, patterns in _SERVICE_PATTERNS.items()
}


def extract_service_name(plugin_name, description=""):
    """استخراج نام سرویس/سیستم‌عامل از نام plugin و توضیحات بدون خطای زیررشته."""
    combined = f"{plugin_name or ''} {description or ''}"

    for service, regexes in _COMPILED_PATTERNS.items():
        for rx in regexes:
            if rx.search(combined):
                return service

    common_words = {'vulnerability', 'security', 'check', 'scan', 'detection', 'update', 'patch', 'آسیب‌پذیری', 'شناسایی'}
    words = re.findall(r'[\w\u0600-\u06FF]+', (plugin_name or '').lower())
    filtered_words = [w for w in words if w not in common_words and len(w) > 2]
    if filtered_words:
        return '_'.join(filtered_words[:3])
    return 'unknown'


def _safe_severity_int(vuln):
    try:
        return int(vuln.get('severity', '0'))
    except (TypeError, ValueError):
        return 0


def smart_deduplicate_vulnerabilities(vulns):
    """
    حذف هوشمند آسیب‌پذیری‌های تکراری بر اساس IP و سرویس/سیستم‌عامل
    همراه با نگهداری دقیق targetهای مربوط به همان آسیب‌پذیری انتخاب‌شده.
    """
    print("🔍 Starting smart deduplication...")

    # گروه‌بندی (ip, service_name) -> لیست رکوردهای (plugin_id, target)
    ip_service_groups = defaultdict(lambda: defaultdict(list))

    for plugin_id, vuln in vulns.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]

        service_name = extract_service_name(
            vuln.get('_orig_pluginName') or vuln.get('pluginName', ''),
            vuln.get('_orig_description') or vuln.get('description', ''),
        )

        # گروه‌بندی targetهای یک plugin روی یک IP با هم تا اطلاعات پورت‌ها حفظ شود
        ip_to_targets = defaultdict(list)
        for target in targets:
            ip = target.split(':')[0] if ':' in target else target
            if target not in ip_to_targets[ip]:
                ip_to_targets[ip].append(target)

        for ip, ip_targets in ip_to_targets.items():
            ip_service_groups[ip][service_name].append({
                'plugin_id': plugin_id,
                'vuln': vuln,
                'ip_targets': ip_targets,
            })

    print(f"📊 Found {len(ip_service_groups)} unique IPs")

    deduplicated_vulns = {}
    removed_count = 0
    original_count = 0

    for ip, service_groups in ip_service_groups.items():
        for service_name, entries in service_groups.items():
            original_count += len(entries)
            entries.sort(key=lambda e: _safe_severity_int(e['vuln']), reverse=True)
            winner = entries[0]
            removed_count += len(entries) - 1

            pid = winner['plugin_id']
            if pid not in deduplicated_vulns:
                vuln_copy = winner['vuln'].copy()
                vuln_copy['plugin_id'] = pid
                vuln_copy['target'] = list(winner['ip_targets'])
                deduplicated_vulns[pid] = vuln_copy
            else:
                existing_targets = deduplicated_vulns[pid]['target']
                for t in winner['ip_targets']:
                    if t not in existing_targets:
                        existing_targets.append(t)

    print(f"✅ {removed_count} duplicate vulnerabilities removed")
    print(f"📊 Original count: {original_count}")
    print(f"📊 Final count: {len(deduplicated_vulns)}")

    return deduplicated_vulns


def analyze_vulnerability_groups(vulns):
    """تحلیل گروه‌های آسیب‌پذیری برای نمایش."""
    print("\n📊 Vulnerability Group Analysis:")
    ip_service_groups = defaultdict(lambda: defaultdict(list))

    for plugin_id, vuln in vulns.items():
        targets = vuln.get('target', [])
        if isinstance(targets, str):
            targets = [targets]

        service_name = extract_service_name(
            vuln.get('_orig_pluginName') or vuln.get('pluginName', ''),
            vuln.get('_orig_description') or vuln.get('description', ''),
        )

        for target in targets:
            ip = target.split(':')[0] if ':' in target else target
            ip_service_groups[ip][service_name].append({
                'plugin_id': plugin_id,
                'name': vuln.get('pluginName', ''),
                'severity': vuln.get('severity', '0')
            })

    for count, (ip, service_groups) in enumerate(ip_service_groups.items()):
        if count >= 5:
            break
        print(f"\n📍 IP: {ip}")
        for service_name, vuln_list in service_groups.items():
            severity_counts = {}
            for vuln in vuln_list:
                sev = vuln['severity']
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
            severity_str = ', '.join([f"{cnt}x {sev}" for sev, cnt in severity_counts.items()])
            print(f"  🔧 {service_name}: {len(vuln_list)} vulnerabilities ({severity_str})")

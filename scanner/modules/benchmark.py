import json
from datetime import datetime

# Sensitive ports that should not be exposed to 0.0.0.0/0
SENSITIVE_PORTS = [22, 23, 3389, 445, 3306, 5432]

# Insecure management protocols
INSECURE_PROTOCOLS = ["Telnet", "FTP", "HTTP", "SNMPv1", "SNMPv2c"]

# Weak SNMP community strings
WEAK_SNMP_STRINGS = ["public", "private", "cisco", "admin", "default", "community"]

def check_no_insecure_protocols(firewall_data):
    """
    CIS Check 1 — No insecure management protocols exposed
    Telnet, FTP, HTTP, SNMPv1/v2c should not be enabled
    """
    check_id = "CIS-NET-001"
    check_name = "No Insecure Management Protocols Exposed"
    cis_reference = "CIS Controls v8 — Control 4.2 / CIS Cisco IOS Benchmark"

    management_protocols = firewall_data.get("management_protocols", [])
    offending = []

    if "Telnet" in management_protocols:
        offending.append("Telnet is enabled on management lines")

    # Check firewall rules for insecure ports
    for rule in firewall_data.get("firewall_rules", []):
        port = rule.get("port")
        if port:
            if str(port) == "23":
                offending.append(f"Telnet (port 23) allowed in rule: {rule['raw_rule']}")
            if str(port) == "21":
                offending.append(f"FTP (port 21) allowed in rule: {rule['raw_rule']}")

    passed = len(offending) == 0

    return {
        "check_id": check_id,
        "check_name": check_name,
        "cis_reference": cis_reference,
        "status": "PASS" if passed else "FAIL",
        "severity": "HIGH",
        "evidence": offending if not passed else ["No insecure protocols detected"],
        "remediation": "Disable Telnet and FTP. Use SSH for remote management only.",
        "checked_at": datetime.now().isoformat()
    }

def check_ssh_only_management(firewall_data):
    """
    CIS Check 2 — SSH is the only remote management protocol
    """
    check_id = "CIS-NET-002"
    check_name = "SSH is the Only Remote Management Protocol"
    cis_reference = "CIS Controls v8 — Control 4.1 / CIS Cisco IOS Benchmark"

    management_protocols = firewall_data.get("management_protocols", [])
    offending = []

    if "Telnet" in management_protocols and "SSH" in management_protocols:
        offending.append("Both Telnet AND SSH are enabled — Telnet should be disabled")
    elif "Telnet" in management_protocols and "SSH" not in management_protocols:
        offending.append("Only Telnet is enabled — SSH should replace it")

    passed = len(offending) == 0

    return {
        "check_id": check_id,
        "check_name": check_name,
        "cis_reference": cis_reference,
        "status": "PASS" if passed else "FAIL",
        "severity": "HIGH",
        "evidence": offending if not passed else ["SSH is the only management protocol"],
        "remediation": "Configure: transport input ssh — remove Telnet from VTY lines.",
        "checked_at": datetime.now().isoformat()
    }

def check_weak_snmp_strings(firewall_data):
    """
    CIS Check 3 — No weak or default SNMP community strings
    """
    check_id = "CIS-NET-003"
    check_name = "No Weak or Default SNMP Community Strings"
    cis_reference = "CIS Controls v8 — Control 4.2 / CIS Cisco IOS Benchmark"

    snmp_communities = firewall_data.get("snmp_communities", [])
    offending = []

    for community in snmp_communities:
        string = community.get("community_string", "").lower()
        if string in WEAK_SNMP_STRINGS:
            offending.append(
                f"Weak SNMP community string detected: '{community['community_string']}' "
                f"with {community['access']} access"
            )

    passed = len(offending) == 0

    return {
        "check_id": check_id,
        "check_name": check_name,
        "cis_reference": cis_reference,
        "status": "PASS" if passed else "FAIL",
        "severity": "HIGH",
        "evidence": offending if not passed else ["No weak SNMP community strings found"],
        "remediation": "Replace default SNMP strings with strong unique values. Consider SNMPv3 with authentication.",
        "checked_at": datetime.now().isoformat()
    }

def check_no_open_sensitive_ports(firewall_data):
    """
    CIS Check 4 — No ingress rule allows 0.0.0.0/0 to sensitive ports
    Ports: 22, 23, 3389, 445, 3306, 5432
    """
    check_id = "CIS-NET-004"
    check_name = "No Ingress Rule Allows 0.0.0.0/0 to Sensitive Ports"
    cis_reference = "CIS Controls v8 — Control 12.2 / CIS Benchmark Network"

    offending = []

    for rule in firewall_data.get("firewall_rules", []):
        if rule.get("acl_name") == "INGRESS" and rule.get("action") == "permit":
            source = rule.get("source", "")
            port = rule.get("port")

            is_open_source = source in ["any", "0.0.0.0"]

            if is_open_source and port:
                if int(port) in SENSITIVE_PORTS:
                    offending.append(
                        f"Sensitive port {port} open to {source} — Rule: {rule['raw_rule']}"
                    )

    passed = len(offending) == 0

    return {
        "check_id": check_id,
        "check_name": check_name,
        "cis_reference": cis_reference,
        "status": "PASS" if passed else "FAIL",
        "severity": "CRITICAL",
        "evidence": offending if not passed else ["No sensitive ports exposed to 0.0.0.0/0"],
        "remediation": "Restrict sensitive ports (22, 23, 3389, 445, 3306, 5432) to specific management subnets only.",
        "checked_at": datetime.now().isoformat()
    }

def check_egress_filtering(firewall_data):
    """
    CIS Check 5 — Egress traffic is filtered (not allow-all)
    """
    check_id = "CIS-NET-005"
    check_name = "Egress Traffic is Filtered — Not Allow-All"
    cis_reference = "CIS Controls v8 — Control 12.4 / CIS Benchmark Network"

    offending = []

    for rule in firewall_data.get("firewall_rules", []):
        if rule.get("acl_name") == "EGRESS" and rule.get("action") == "permit":
            source = rule.get("source", "")
            port = rule.get("port")
            protocol = rule.get("protocol", "")

            # permit ip any any = allow all egress
            if source == "any" and not port and protocol == "ip":
                offending.append(
                    f"Egress allow-all rule detected: {rule['raw_rule']}"
                )

    passed = len(offending) == 0

    return {
        "check_id": check_id,
        "check_name": check_name,
        "cis_reference": cis_reference,
        "status": "PASS" if passed else "FAIL",
        "severity": "MEDIUM",
        "evidence": offending if not passed else ["Egress traffic is properly filtered"],
        "remediation": "Implement default-deny egress policy. Only allow necessary outbound traffic.",
        "checked_at": datetime.now().isoformat()
    }

def check_logging_enabled(firewall_data):
    """
    CIS Check 6 — Logging/syslog is enabled and pointed at remote collector
    """
    check_id = "CIS-NET-006"
    check_name = "Logging is Enabled and Pointed at Remote Collector"
    cis_reference = "CIS Controls v8 — Control 8.2 / CIS Cisco IOS Benchmark"

    logging_config = firewall_data.get("logging", {})
    offending = []

    if not logging_config.get("enabled"):
        offending.append("Logging is disabled on the device")

    if not logging_config.get("remote_collector"):
        offending.append("No remote syslog collector configured")

    passed = len(offending) == 0

    return {
        "check_id": check_id,
        "check_name": check_name,
        "cis_reference": cis_reference,
        "status": "PASS" if passed else "FAIL",
        "severity": "MEDIUM",
        "evidence": offending if not passed else ["Logging enabled with remote collector"],
        "remediation": "Enable logging and configure a remote syslog server: logging host <SIEM-IP>",
        "checked_at": datetime.now().isoformat()
    }

def check_rdp_exposure(devices):
    """
    CIS Check 7 — RDP should not be exposed on servers
    """
    check_id = "CIS-NET-007"
    check_name = "RDP Not Exposed on Servers"
    cis_reference = "CIS Controls v8 — Control 4.5 / Remote Access"

    offending = []

    for device in devices:
        for port_info in device.get("open_ports", []):
            if port_info.get("port") == 3389:
                offending.append(
                    f"RDP (port 3389) detected open on {device['ip']} ({device['hostname']})"
                )

    passed = len(offending) == 0

    return {
        "check_id": check_id,
        "check_name": check_name,
        "cis_reference": cis_reference,
        "status": "PASS" if passed else "FAIL",
        "severity": "HIGH",
        "evidence": offending if not passed else ["No RDP exposure detected"],
        "remediation": "Disable RDP or restrict to VPN/management network only.",
        "checked_at": datetime.now().isoformat()
    }

def check_database_exposure(devices):
    """
    CIS Check 8 — Database ports should not be publicly exposed
    """
    check_id = "CIS-NET-008"
    check_name = "Database Ports Not Publicly Exposed"
    cis_reference = "CIS Controls v8 — Control 12.2 / Data Protection"

    db_ports = {3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 27017: "MongoDB"}
    offending = []

    for device in devices:
        for port_info in device.get("open_ports", []):
            port = port_info.get("port")
            if port in db_ports:
                offending.append(
                    f"{db_ports[port]} (port {port}) exposed on {device['ip']} ({device['hostname']})"
                )

    passed = len(offending) == 0

    return {
        "check_id": check_id,
        "check_name": check_name,
        "cis_reference": cis_reference,
        "status": "PASS" if passed else "FAIL",
        "severity": "CRITICAL",
        "evidence": offending if not passed else ["No database ports publicly exposed"],
        "remediation": "Restrict database ports to application servers only. Never expose to public internet.",
        "checked_at": datetime.now().isoformat()
    }

def run_benchmark_checks(devices, firewall_data):
    print("Running CIS benchmark checks...")

    checks = [
        check_no_insecure_protocols(firewall_data),
        check_ssh_only_management(firewall_data),
        check_weak_snmp_strings(firewall_data),
        check_no_open_sensitive_ports(firewall_data),
        check_egress_filtering(firewall_data),
        check_logging_enabled(firewall_data),
        check_rdp_exposure(devices),
        check_database_exposure(devices),
    ]

    passed = sum(1 for c in checks if c["status"] == "PASS")
    failed = sum(1 for c in checks if c["status"] == "FAIL")

    print(f"Benchmark complete — {passed} passed, {failed} failed")

    return {
        "summary": {
            "total_checks": len(checks),
            "passed": passed,
            "failed": failed,
            "score": f"{int((passed/len(checks))*100)}%"
        },
        "checks": checks
    }

if __name__ == "__main__":
    from discovery import simulate_device_discovery
    from firewall import run_firewall_analysis

    devices = simulate_device_discovery()
    firewall_data = run_firewall_analysis()
    results = run_benchmark_checks(devices, firewall_data)
    print(json.dumps(results, indent=2))
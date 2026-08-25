import json
from datetime import datetime

def get_simulated_firewall_config():
    """
    Simulates a firewall configuration file.
    Based on a Cisco IOS / iptables style config.
    """
    config = """
! Cisco IOS Firewall Configuration - Sample
! Generated for Network Posture Scanner Demo

hostname Router-01
!
! Management Access
line vty 0 4
 transport input telnet ssh
 password cisco123
!
! SNMP Configuration  
snmp-server community public RO
snmp-server community private RW
!
! Interface Configuration
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 no shutdown
!
! Access Control Lists
ip access-list extended INGRESS-RULES
 permit tcp any any eq 22
 permit tcp any any eq 23
 permit tcp 0.0.0.0 0.0.0.0 eq 3389
 permit tcp any any eq 445
 permit tcp any any eq 3306
 permit tcp any any eq 5432
 permit tcp any any eq 80
 permit tcp any any eq 443
 permit ip any any
!
ip access-list extended EGRESS-RULES
 permit ip any any
!
! Logging
no logging on
! end
"""
    return config

def parse_firewall_rules(config):
    """
    Parses firewall config and extracts rules
    """
    rules = []
    rule_id = 1
    lines = config.strip().split('\n')
    
    in_acl = False
    current_acl = ""
    
    for line in lines:
        line = line.strip()
        
        # Detect ACL block
        if 'ip access-list' in line:
            in_acl = True
            if 'INGRESS' in line:
                current_acl = "INGRESS"
            elif 'EGRESS' in line:
                current_acl = "EGRESS"
            continue
        
        # Parse rules inside ACL
        if in_acl and line.startswith(('permit', 'deny')):
            parts = line.split()
            action = parts[0]  # permit or deny
            protocol = parts[1] if len(parts) > 1 else "ip"
            source = parts[2] if len(parts) > 2 else "any"
            
            # Extract destination port if exists
            port = None
            if 'eq' in parts:
                eq_index = parts.index('eq')
                port = parts[eq_index + 1] if eq_index + 1 < len(parts) else None
            
            destination = "any"
            
            rules.append({
                "rule_id": f"RULE-{rule_id:03d}",
                "acl_name": current_acl,
                "action": action,
                "protocol": protocol,
                "source": source,
                "destination": destination,
                "port": port,
                "raw_rule": line,
                "parsed_time": datetime.now().isoformat()
            })
            rule_id += 1
        
        # Exit ACL block on blank line or new section
        if in_acl and line.startswith('!') and current_acl:
            in_acl = False
            current_acl = ""
    
    return rules

def get_snmp_config(config):
    """Extract SNMP community strings"""
    snmp_communities = []
    for line in config.split('\n'):
        if 'snmp-server community' in line:
            parts = line.strip().split()
            if len(parts) >= 3:
                snmp_communities.append({
                    "community_string": parts[2],
                    "access": parts[3] if len(parts) > 3 else "unknown"
                })
    return snmp_communities

def get_management_protocols(config):
    """Check what management protocols are enabled"""
    protocols = []
    if 'transport input telnet' in config:
        protocols.append("Telnet")
    if 'transport input ssh' in config or 'transport input telnet ssh' in config:
        protocols.append("SSH")
    if 'no logging' in config:
        protocols.append("Logging-Disabled")
    return protocols

def get_logging_config(config):
    """Check if logging is configured"""
    if 'no logging' in config:
        return {"enabled": False, "remote_collector": None}
    if 'logging host' in config:
        for line in config.split('\n'):
            if 'logging host' in line:
                host = line.strip().split()[-1]
                return {"enabled": True, "remote_collector": host}
    return {"enabled": False, "remote_collector": None}

def run_firewall_analysis():
    print("Analysing firewall configuration...")
    config = get_simulated_firewall_config()
    rules = parse_firewall_rules(config)
    snmp = get_snmp_config(config)
    protocols = get_management_protocols(config)
    logging_config = get_logging_config(config)
    
    result = {
        "firewall_rules": rules,
        "snmp_communities": snmp,
        "management_protocols": protocols,
        "logging": logging_config,
        "raw_config": config,
        "analysis_time": datetime.now().isoformat()
    }
    
    print(f"Found {len(rules)} firewall rules")
    print(f"Management protocols: {protocols}")
    print(f"SNMP communities: {[s['community_string'] for s in snmp]}")
    return result

if __name__ == "__main__":
    result = run_firewall_analysis()
    print(json.dumps(result, indent=2))
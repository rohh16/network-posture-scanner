import socket
import json
from datetime import datetime

# Simulated network devices for demo

SIMULATED_HOSTS = [
    "192.168.1.1",
    "192.168.1.2", 
    "192.168.1.3",
    "192.168.1.10",
    "192.168.1.100"
]

# Common ports to scan
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    161: "SNMP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt"
}

def get_hostname(ip):
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname
    except:
        return "Unknown"

def scan_ports(ip, timeout=0.5):
    open_ports = []
    for port, service in COMMON_PORTS.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                open_ports.append({
                    "port": port,
                    "service": service,
                    "state": "open"
                })
            sock.close()
        except:
            pass
    return open_ports

def get_service_banner(ip, port, timeout=1):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        sock.close()
        return banner[:100]
    except:
        return "No banner"

def is_host_reachable(ip, timeout=1):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        # Try connecting to port 80 or 22
        for port in [80, 22, 443, 23]:
            result = sock.connect_ex((ip, port))
            if result == 0:
                sock.close()
                return True
        sock.close()
        return False
    except:
        return False

def simulate_device_discovery():
    """
    Simulates network discovery since we don't have a real network lab.
    Returns realistic device data for demo purposes.
    """
    simulated_devices = [
        {
            "ip": "192.168.1.1",
            "hostname": "router.local",
            "mac_vendor": "Cisco Systems",
            "open_ports": [
                {"port": 22, "service": "SSH", "state": "open"},
                {"port": 80, "service": "HTTP", "state": "open"},
                {"port": 23, "service": "Telnet", "state": "open"},
                {"port": 161, "service": "SNMP", "state": "open"}
            ],
            "banners": {
                "22": "SSH-2.0-OpenSSH_7.4",
                "80": "HTTP/1.1 200 OK Server: cisco-ios"
            },
            "scan_time": datetime.now().isoformat(),
            "status": "reachable"
        },
        {
            "ip": "192.168.1.2",
            "hostname": "webserver.local",
            "mac_vendor": "Dell Inc.",
            "open_ports": [
                {"port": 22, "service": "SSH", "state": "open"},
                {"port": 80, "service": "HTTP", "state": "open"},
                {"port": 443, "service": "HTTPS", "state": "open"},
                {"port": 3306, "service": "MySQL", "state": "open"}
            ],
            "banners": {
                "22": "SSH-2.0-OpenSSH_8.2",
                "80": "HTTP/1.1 200 OK Server: Apache/2.4.41"
            },
            "scan_time": datetime.now().isoformat(),
            "status": "reachable"
        },
        {
            "ip": "192.168.1.3",
            "hostname": "dbserver.local",
            "mac_vendor": "HP Inc.",
            "open_ports": [
                {"port": 22, "service": "SSH", "state": "open"},
                {"port": 3306, "service": "MySQL", "state": "open"},
                {"port": 5432, "service": "PostgreSQL", "state": "open"},
                {"port": 3389, "service": "RDP", "state": "open"}
            ],
            "banners": {
                "22": "SSH-2.0-OpenSSH_8.0",
                "3306": "MySQL 8.0.26"
            },
            "scan_time": datetime.now().isoformat(),
            "status": "reachable"
        },
        {
            "ip": "192.168.1.10",
            "hostname": "Unknown",
            "mac_vendor": "Unknown",
            "open_ports": [],
            "banners": {},
            "scan_time": datetime.now().isoformat(),
            "status": "unreachable"
        },
        {
            "ip": "192.168.1.100",
            "hostname": "workstation.local",
            "mac_vendor": "Intel Corp.",
            "open_ports": [
                {"port": 22, "service": "SSH", "state": "open"},
                {"port": 445, "service": "SMB", "state": "open"}
            ],
            "banners": {
                "22": "SSH-2.0-OpenSSH_8.9"
            },
            "scan_time": datetime.now().isoformat(),
            "status": "reachable"
        }
    ]
    return simulated_devices

def run_discovery():
    print("Starting network discovery...")
    devices = simulate_device_discovery()
    print(f"Discovery complete. Found {len(devices)} hosts.")
    return devices

if __name__ == "__main__":
    devices = run_discovery()
    print(json.dumps(devices, indent=2))
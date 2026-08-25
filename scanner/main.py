import json
import sys
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from modules.discovery import run_discovery
from modules.firewall import run_firewall_analysis
from modules.benchmark import run_benchmark_checks
from modules.aws_sender import send_scan_to_aws

def run_full_scan():
    print("=" * 50)
    print("  NETWORK POSTURE SCANNER")
    print("  Visiblaze Security Assessment Tool")
    print("=" * 50)
    print()

    print("[1/4] Running device discovery...")
    devices = run_discovery()
    print(f"      Found {len(devices)} hosts")
    print()

    print("[2/4] Analysing firewall configuration...")
    firewall_data = run_firewall_analysis()
    print(f"      Found {len(firewall_data['firewall_rules'])} firewall rules")
    print()

    print("[3/4] Running CIS benchmark checks...")
    benchmark_results = run_benchmark_checks(devices, firewall_data)
    summary = benchmark_results["summary"]
    print(f"      Score: {summary['score']} ({summary['passed']}/{summary['total_checks']} checks passed)")
    print()

    print("[4/4] Sending results to AWS...")
    send_scan_to_aws(devices, firewall_data, benchmark_results)
    print()

    report = {
        "scan_summary": {
            "total_devices": len(devices),
            "reachable_devices": len([d for d in devices if d["status"] == "reachable"]),
            "total_firewall_rules": len(firewall_data["firewall_rules"]),
            "benchmark_score": summary["score"],
            "checks_passed": summary["passed"],
            "checks_failed": summary["failed"]
        },
        "devices": devices,
        "firewall_data": firewall_data,
        "benchmark_results": benchmark_results
    }

    print("=" * 50)
    print(f"  SCAN COMPLETE")
    print(f"  Devices Found    : {report['scan_summary']['total_devices']}")
    print(f"  Reachable Hosts  : {report['scan_summary']['reachable_devices']}")
    print(f"  Firewall Rules   : {report['scan_summary']['total_firewall_rules']}")
    print(f"  Security Score   : {report['scan_summary']['benchmark_score']}")
    print("=" * 50)

    with open("scan_report.json", "w") as f:
        json.dump(report, f, indent=2)
    print("\n  Report saved to scan_report.json")

    return report




if __name__ == "__main__":
    report = run_full_scan()
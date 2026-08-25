from flask import Flask, jsonify, request
from flask_cors import CORS
import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'scanner'))

from modules.discovery import run_discovery
from modules.firewall import run_firewall_analysis
from modules.benchmark import run_benchmark_checks

app = Flask(__name__)
CORS(app)

API_KEY = "visiblaze-secret-key-2024"

scan_data = {"devices": [], "firewall_data": {}, "benchmark_results": {}}

def check_api_key():
    return request.headers.get("X-API-Key") == API_KEY

def run_scan():
    devices = run_discovery()
    firewall_data = run_firewall_analysis()
    benchmark_results = run_benchmark_checks(devices, firewall_data)
    scan_data["devices"] = devices
    scan_data["firewall_data"] = firewall_data
    scan_data["benchmark_results"] = benchmark_results

print("Running initial scan...")
run_scan()
print("Done — API ready!")

@app.route("/", methods=["GET"])
def home():
    return jsonify({"message": "Network Posture Scanner API", "version": "1.0"})

@app.route("/summary", methods=["GET"])
def get_summary():
    if not check_api_key():
        return jsonify({"error": "Unauthorized"}), 401
    devices = scan_data.get("devices", [])
    benchmark = scan_data.get("benchmark_results", {})
    firewall = scan_data.get("firewall_data", {})
    return jsonify({
        "total_devices": len(devices),
        "reachable_devices": len([d for d in devices if d["status"] == "reachable"]),
        "total_firewall_rules": len(firewall.get("firewall_rules", [])),
        "benchmark_score": benchmark.get("summary", {}).get("score", "0%"),
        "checks_passed": benchmark.get("summary", {}).get("passed", 0),
        "checks_failed": benchmark.get("summary", {}).get("failed", 0)
    })

@app.route("/devices", methods=["GET"])
def get_devices():
    if not check_api_key():
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify({"total": len(scan_data["devices"]), "devices": scan_data["devices"]})

@app.route("/firewall-rules", methods=["GET"])
def get_firewall_rules():
    if not check_api_key():
        return jsonify({"error": "Unauthorized"}), 401
    fw = scan_data.get("firewall_data", {})
    return jsonify({
        "total_rules": len(fw.get("firewall_rules", [])),
        "firewall_rules": fw.get("firewall_rules", []),
        "snmp_communities": fw.get("snmp_communities", []),
        "management_protocols": fw.get("management_protocols", []),
        "logging": fw.get("logging", {})
    })

@app.route("/cis-results", methods=["GET"])
def get_cis_results():
    if not check_api_key():
        return jsonify({"error": "Unauthorized"}), 401
    benchmark = scan_data.get("benchmark_results", {})
    return jsonify({
        "summary": benchmark.get("summary", {}),
        "checks": benchmark.get("checks", [])
    })

@app.route("/scan", methods=["POST"])
def trigger_scan():
    if not check_api_key():
        return jsonify({"error": "Unauthorized"}), 401
    run_scan()
    return jsonify({"message": "Scan complete"})

if __name__ == "__main__":
    app.run(debug=True, port=5000)
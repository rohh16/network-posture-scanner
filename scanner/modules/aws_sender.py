import requests
import json

# Your AWS API Gateway URL
AWS_API_URL = "https://o01xqzi1he.execute-api.ap-south-1.amazonaws.com/prod"

# Paste your API key here  
AWS_API_KEY = "YOUR_ACTUAL_KEY"

HEADERS = {
    "x-api-key": AWS_API_KEY,
    "Content-Type": "application/json"
}

def send_scan_to_aws(devices, firewall_data, benchmark_results):
    print("Sending scan data to AWS...")

    payload = {
        "devices": devices,
        "firewall_rules": firewall_data.get("firewall_rules", []),
        "cis_checks": benchmark_results.get("checks", [])
    }
    

    try:
        response = requests.post(
            f"{AWS_API_URL}/ingest",
            headers=HEADERS,
            data=json.dumps(payload)  # changed from json= to data=
        )
        if response.status_code == 200:
            print("✅ Data sent to AWS successfully!")
            print(response.json())
        else:
            print(f"❌ Failed: {response.status_code}")
            print(response.text)
    except Exception as e:
        print(f"❌ Error: {e}")
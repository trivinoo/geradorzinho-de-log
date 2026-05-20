"""
SplunkHunter-Triage: Threat Intel Enricher (Phase 2)
----------------------------------------------------
This script reads your 'sample_logs.json' file, extracts all unique source IPs,
performs a live geo-location API lookup for each IP, and scores their security risk.

You will learn:
1. How to use Python's built-in 'urllib.request' to make HTTP API calls.
2. How to extract and deduplicate list elements using Python 'set'.
3. How to combine live data with static intelligence rules.
"""

import json
import os
import time
import urllib.request
import urllib.error

LOG_FILE = "sample_logs.json"

# A simulated threat intelligence intelligence database (blocklist)
# In real SOCs, you query databases like AbuseIPDB, AlienVault, or Virustotal.
THREAT_BLOCKLIST = {
    "185.220.101.5": {
        "threat_score": 98,
        "classification": "Tor Exit Node / Active Scanner",
        "threat_actor": "Unknown (Tor Network)",
    },
    "45.227.254.12": {
        "threat_score": 85,
        "classification": "Brute Force IP Botnet",
        "threat_actor": "Mirai Variant",
    },
}


def lookup_ip_geolocation(ip):
    """
    Makes a live HTTP request to a free, public IP lookup API (ip-api.com).
    Returns a dictionary of country, city, ISP, and organization.
    """
    # Private / Local IPs can't be geolocated on the public internet
    if ip.startswith("192.168.") or ip.startswith("127.") or ip == "0.0.0.0":
        return {
            "country": "Local Network (LAN)",
            "city": "Internal IP",
            "isp": "Private Subnet",
        }

    url = f"http://ip-api.com/json/{ip}"
    try:
        # Perform the HTTP GET request
        with urllib.request.urlopen(url, timeout=5) as response:
            data = response.read().decode("utf-8")
            parsed = json.loads(data)

            if parsed.get("status") == "success":
                return {
                    "country": parsed.get("country", "Unknown"),
                    "city": parsed.get("city", "Unknown"),
                    "isp": parsed.get("isp", "Unknown"),
                    "timezone": parsed.get("timezone", "Unknown"),
                }
    except Exception as e:
        # Fallback if the internet is disconnected or the API rate-limits us
        pass

    return {"country": "Unknown", "city": "Unknown", "isp": "Unknown"}


def enrich_threat_intel():
    if not os.path.exists(LOG_FILE):
        print(f"[-] Error: Could not find '{LOG_FILE}'. Run log_generator.py first!")
        return

    # 1. Open the logs and extract unique IPs
    with open(LOG_FILE, "r") as file:
        logs = json.load(file)

    # We use a Python 'set' because sets only store UNIQUE items automatically!
    unique_ips = set()
    for log in logs:
        if "src_ip" in log:
            unique_ips.add(log["src_ip"])

    print("=" * 70)
    print("            🛡️  SPLUNKHUNTER THREAT INTELLIGENCE ENRICHER            ")
    print("=" * 70)
    print(f"[*] Found {len(unique_ips)} unique IP addresses in log file.")
    print("[*] Starting live Threat Intel lookups...\n")

    # 2. Loop through each unique IP and enrich it
    for ip in unique_ips:
        print(f"🔍 Analyzing IP: {ip}...")

        # A: Get live geolocation and ISP info
        geo_info = lookup_ip_geolocation(ip)

        # B: Check our threat blocklist database
        threat_info = THREAT_BLOCKLIST.get(
            ip,
            {
                "threat_score": 0,
                "classification": "Clean / Unlisted",
                "threat_actor": "None",
            },
        )

        # C: Determine risk severity rating
        score = threat_info["threat_score"]
        if score >= 80:
            severity = "🔴 CRITICAL THREAT"
        elif score >= 50:
            severity = "🟡 WARNING"
        else:
            severity = "🟢 SAFE (LOW RISK)"

        # D: Print the enriched threat dashboard
        print(f"    ├─ Status:      {severity}")
        print(f"    ├─ Country/City: {geo_info['country']} ({geo_info['city']})")
        print(f"    ├─ ISP Provider: {geo_info['isp']}")
        if score > 0:
            print(f"    ├─ Threat Score: {score}/100")
            print(f"    ├─ Class:        {threat_info['classification']}")
            print(f"    └─ Threat Actor: {threat_info['threat_actor']}")
        else:
            print(f"    └─ Threat Score: {score}/100")
        print("-" * 70)

        # Pause briefly to be polite to the free geo-IP API (rate limiting)
        time.sleep(0.5)

    print("               Enrichment complete! SplunkHunter SOC Tool            ")
    print("=" * 70)


if __name__ == "__main__":
    enrich_threat_intel()

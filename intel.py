import os
import re
import json
import ipaddress
import subprocess
import requests
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

WHITELIST_PREFIXES = ("127.", "10.", "172.", "192.168.")
VALID_BATCH_IPS = set()

def is_valid_ipv4(ip_str: str) -> bool:
    try:
        ipaddress.IPv4Address(ip_str)
        return True
    except ValueError:
        return False

def check_ip_reputation(ip_address: str) -> str:
    """Queries the real AbuseIPDB API for global threat intelligence."""
    print(f"  [🔍 TOOL] Querying live AbuseIPDB API for {ip_address}...")
    if ip_address.startswith(WHITELIST_PREFIXES):
        return json.dumps({"ip": ip_address, "abuse_score": 0, "note": "Private internal IP"})

    url = "https://" + "api." + "abuseipdb.com" + "/api/v2/check"
    headers = {
        "Accept": "application/json",
        "Key": os.getenv("ABUSEIPDB_API_KEY")
    }
    params = {"ipAddress": ip_address, "maxAgeInDays": 90}

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        if resp.status_code == 200:
            data = resp.json()["data"]
            return json.dumps({
                "ip": data["ipAddress"],
                "abuse_score": data["abuseConfidenceScore"],
                "country": data["countryCode"],
                "isp": data["isp"],
                "total_reports": data["totalReports"]
            })
        return json.dumps({"error": f"AbuseIPDB HTTP {resp.status_code}"})
    except Exception as e:
        return json.dumps({"error": str(e)})

def block_ip_firewall(ip_address: str, reason: str) -> str:
    """Executes a real Linux iptables DROP rule with anti-hallucination guardrails."""
    if not is_valid_ipv4(ip_address):
        return json.dumps({"status": "denied", "message": "Invalid IPv4 address."})

    if ip_address not in VALID_BATCH_IPS:
        print(f"  [🛡️ GUARDRAIL BLOCKED] Hallucinated IP not in logs: {ip_address}")
        return json.dumps({"status": "denied", "message": "IP was not present in the log batch."})

    if ip_address.startswith(WHITELIST_PREFIXES):
        print(f"  [🛡️ GUARDRAIL BLOCKED] Refused to ban internal IP: {ip_address}")
        return json.dumps({"status": "denied", "message": "Protected internal IP."})

    print(f"  [🔨 KERNEL BAN] Dropping all packets from {ip_address} | Reason: {reason}")
    try:
        subprocess.run(["iptables", "-I", "INPUT", "-s", ip_address, "-j", "DROP"], check=True)
        with open("blocked_ips.txt", "a") as f:
            f.write(f"{datetime.now().isoformat()} | IPTABLES DROP {ip_address} | {reason}\n")
        return json.dumps({"status": "success", "blocked_ip": ip_address})
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})

def send_discord_alert(ip_address: str, severity: str, summary: str) -> str:
    """Sends a real-time incident alert embed to Discord (with optional SOCKS5 proxy)."""
    print(f"  [📲 TOOL] Sending Discord alert for {ip_address}...")
    webhook_url = os.getenv("DISCORD_WEBHOOK_URL")
    if not webhook_url:
        return json.dumps({"status": "skipped", "message": "No webhook configured"})

    use_proxy = os.getenv("USE_SOCKS_PROXY", "false").lower() == "true"
    proxy_url = os.getenv("SOCKS_PROXY_URL", "socks5h://127.0.0.1:1080")
    proxies = {"http": proxy_url, "https": proxy_url} if use_proxy else None

    payload = {
        "username": "SOC Sentinel AI",
        "embeds": [{
            "title": f"🚨 Security Incident Mitigated ({severity.upper()})",
            "description": summary,
            "color": 15158332,
            "fields": [
                {"name": "Blocked IP", "value": f"`{ip_address}`", "inline": True},
                {"name": "Action Taken", "value": "`iptables DROP`", "inline": True}
            ],
            "footer": {"text": f"Host: server1 | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"}
        }]
    }
    try:
        resp = requests.post(webhook_url, json=payload, proxies=proxies, timeout=10)
        return json.dumps({"status": "sent", "http_code": resp.status_code})
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})

def analyze_failed_logins(raw_logs: str) -> str:
    """Extracts real IPv4 addresses using Regex and counts failed login attempts."""
    print("  [📊 TOOL] Parsing logs with Regex...")
    counts = {}
    for line in raw_logs.splitlines():
        if "Failed password" in line or "Invalid user" in line:
            match = re.search(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", line)
            if match:
                ip = match.group(0)
                counts[ip] = counts.get(ip, 0) + 1
    return json.dumps(counts)

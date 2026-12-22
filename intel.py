import os, re, json, time, ipaddress, subprocess, requests
from datetime import datetime
from dotenv import load_dotenv
import incidents

load_dotenv()
incidents.init_db()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VALID_BATCH_IPS = set()
FAILED_LOGIN_COUNTS = {}
ABUSE_SCORES = {}
FAILED_EVENTS = {}
FAILED_WINDOW_SECONDS = int(os.getenv("FAILED_WINDOW_SECONDS", "300"))
ABUSE_CACHE_TTL = int(os.getenv("ABUSE_CACHE_TTL", "86400"))
_LIST_CACHE = {}
_DRY_RUN_SEEN = {}
_HTTP = requests.Session()
_ALERTED_INCIDENTS = set()
_REP_MEM = {}

FROM_IP_RE = re.compile(r"\bfrom\s+\[?([0-9a-fA-F:.]+)\]?\s+port\s+\d+")
RHOST_IP_RE = re.compile(r"\brhost=\[?([0-9a-fA-F:.]+)\]?")

def _env_bool(name, default=False):
    return os.getenv(name, str(default)).lower() in ("1", "true", "yes", "on")

def _env_int(name, default):
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default

def parse_ip(ip_str):
    try:
        return ipaddress.ip_address(str(ip_str).strip("[]"))
    except ValueError:
        return None

def is_valid_ip(ip_str):
    return parse_ip(ip_str) is not None

def is_valid_ipv4(ip_str):
    try:
        ipaddress.IPv4Address(ip_str)
        return True
    except ValueError:
        return False

def is_protected_ip(ip_str):
    ip = parse_ip(ip_str)
    if ip is None:
        return True
    return not ip.is_global

def extract_source_ip(line):
    # Take the LAST "from <ip> port <n>" in the line.
    # sshd appends the real "from <ip> port <n> ssh2" at the end; any earlier
    # "from ... port ..." can come from an attacker-controlled username.
    matches = FROM_IP_RE.findall(line)
    if matches:
        ip = matches[-1].strip("[]")
        if is_valid_ip(ip):
            return ip
    rhosts = RHOST_IP_RE.findall(line)
    if rhosts:
        ip = rhosts[-1].strip("[]")
        if is_valid_ip(ip):
            return ip
    return None

def extract_ipv4s(text):
    return {ip for line in text.splitlines() if (ip := extract_source_ip(line))}

def _load_ip_set(env_name, default_filename):
    path = os.path.join(BASE_DIR, os.getenv(env_name, default_filename))
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return set()
    cached = _LIST_CACHE.get(path)
    if cached and cached[0] == mtime:
        return cached[1]
    result = set()
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            ip = line.split()[0].strip("[]")
            if is_valid_ip(ip):
                result.add(ip)
    _LIST_CACHE[path] = (mtime, result)
    return result

def check_ip_reputation(ip_address: str) -> str:
    if not is_valid_ip(ip_address):
        return json.dumps({"error": "Invalid IP address"})
    if is_protected_ip(ip_address):
        ABUSE_SCORES[ip_address] = 0
        return json.dumps({"ip": ip_address, "abuse_score": 0, "note": "Protected/internal IP"})
    now = time.time()
    if ip_address in _REP_MEM:
        data, ts = _REP_MEM[ip_address]
        if now - ts < ABUSE_CACHE_TTL:
            ABUSE_SCORES[ip_address] = data.get("abuse_score", 0)
            return json.dumps({**data, "cached": "memory"})
    cached = incidents.get_cached_reputation(ip_address, ABUSE_CACHE_TTL)
    if cached:
        score = cached.get("score", 0)
        ABUSE_SCORES[ip_address] = score
        data = {
            "ip": ip_address,
            "abuse_score": score,
            "country": cached.get("country", ""),
            "isp": cached.get("isp", ""),
            "total_reports": cached.get("total_reports", 0),
        }
        _REP_MEM[ip_address] = (data, now)
        print(f"  [TOOL] AbuseIPDB cache hit (sqlite) for {ip_address} (score={score})")
        return json.dumps({**data, "cached": "sqlite"})
    print(f"  [TOOL] Querying AbuseIPDB API for {ip_address}...")
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": os.getenv("ABUSEIPDB_API_KEY")}
    params = {"ipAddress": ip_address, "maxAgeInDays": 90}
    try:
        r = _HTTP.get(url, headers=headers, params=params, timeout=10)
        if r.status_code == 200:
            d = r.json()["data"]
            score = d["abuseConfidenceScore"]
            ABUSE_SCORES[ip_address] = score
            data = {
                "ip": d["ipAddress"],
                "abuse_score": score,
                "country": d.get("countryCode", ""),
                "isp": d.get("isp", ""),
                "total_reports": d.get("totalReports", 0),
            }
            _REP_MEM[ip_address] = (data, now)
            incidents.save_reputation(ip_address, score, data["country"], data["isp"], data["total_reports"])
            return json.dumps(data)
        return json.dumps({"error": f"AbuseIPDB HTTP {r.status_code}"})
    except Exception as e:
        return json.dumps({"error": str(e)})

def _firewall_bin(ip_address):
    ip = parse_ip(ip_address)
    return "ip6tables" if ip and ip.version == 6 else "iptables"

def _iptables_rule_exists(ip_address):
    r = subprocess.run([_firewall_bin(ip_address), "-w", "-C", "INPUT", "-s", ip_address, "-j", "DROP"], capture_output=True)
    return r.returncode == 0

def _iptables_add(ip_address):
    subprocess.run([_firewall_bin(ip_address), "-w", "-I", "INPUT", "-s", ip_address, "-j", "DROP"], check=True)

def _iptables_delete_once(ip_address):
    r = subprocess.run([_firewall_bin(ip_address), "-w", "-D", "INPUT", "-s", ip_address, "-j", "DROP"], capture_output=True)
    return r.returncode == 0

def block_ip_firewall(ip_address: str, reason: str) -> str:
    if not is_valid_ip(ip_address):
        return json.dumps({"status": "denied", "message": "Invalid IP address."})
    if ip_address in _load_ip_set("ALLOWLIST_FILE", "allowlist.txt"):
        print(f"  [GUARDRAIL] allowlisted: {ip_address}")
        return json.dumps({"status": "denied", "message": "IP is in allowlist."})
    if is_protected_ip(ip_address):
        print(f"  [GUARDRAIL] protected/internal IP: {ip_address}")
        return json.dumps({"status": "denied", "message": "Protected internal IP."})
    block = _load_ip_set("BLOCKLIST_FILE", "blocklist.txt")
    if ip_address not in block:
        if ip_address not in VALID_BATCH_IPS:
            print(f"  [GUARDRAIL] not in batch: {ip_address}")
            return json.dumps({"status": "denied", "message": "IP was not present in the log batch."})
        min_failed = _env_int("MIN_FAILED_ATTEMPTS", 3)
        min_score = _env_int("MIN_ABUSE_SCORE", 75)
        failed = FAILED_LOGIN_COUNTS.get(ip_address, 0)
        score = ABUSE_SCORES.get(ip_address, -1)
        if score == -1:
            try:
                check_ip_reputation(ip_address)
            except Exception:
                pass
            score = ABUSE_SCORES.get(ip_address, -1)
        if failed < min_failed and score < min_score:
            print(f"  [GUARDRAIL] below thresholds {ip_address} (failed={failed}, score={score})")
            return json.dumps({"status": "denied", "message": "Below policy thresholds."})
    dry_run = _env_bool("DRY_RUN", False)
    if dry_run:
        cooldown = _env_int("DRY_RUN_COOLDOWN_SECONDS", 60)
        now = time.time()
        if now - _DRY_RUN_SEEN.get(ip_address, 0) < cooldown:
            return json.dumps({"status": "dry_run_duplicate", "blocked_ip": ip_address})
        _DRY_RUN_SEEN[ip_address] = now
        inc_id = incidents.record_incident(ip_address, reason, severity="medium", source="auto", action="dry_run", dry_run=True)
        print(f"  [DRY-RUN] would block {ip_address} | {reason}")
        return json.dumps({"status": "dry_run", "blocked_ip": ip_address, "incident_id": inc_id})
    if _iptables_rule_exists(ip_address):
        return json.dumps({"status": "already_blocked", "blocked_ip": ip_address})
    print(f"  [KERNEL BAN] {ip_address} | {reason}")
    try:
        _iptables_add(ip_address)
        inc_id = incidents.record_incident(ip_address, reason, severity="medium", source="auto", action="blocked", dry_run=False)
        with open(os.path.join(BASE_DIR, "blocked_ips.txt"), "a") as f:
            f.write(f"{datetime.now().isoformat()} | IPTABLES DROP {ip_address} | {reason}\n")
        return json.dumps({"status": "success", "blocked_ip": ip_address, "incident_id": inc_id})
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})

def manual_block_ip(ip_address: str, reason: str, source: str = "discord") -> str:
    if not is_valid_ip(ip_address):
        return json.dumps({"status": "denied", "message": "Invalid IP address."})
    if ip_address in _load_ip_set("ALLOWLIST_FILE", "allowlist.txt"):
        return json.dumps({"status": "denied", "message": "IP is in allowlist."})
    if is_protected_ip(ip_address):
        return json.dumps({"status": "denied", "message": "Protected internal IP."})
    if _env_bool("DRY_RUN", False):
        inc_id = incidents.record_incident(ip_address, reason, severity="high", source=source, action="dry_run", dry_run=True)
        return json.dumps({"status": "dry_run", "blocked_ip": ip_address, "incident_id": inc_id})
    if _iptables_rule_exists(ip_address):
        return json.dumps({"status": "already_blocked", "blocked_ip": ip_address})
    try:
        _iptables_add(ip_address)
        inc_id = incidents.record_incident(ip_address, reason, severity="high", source=source, action="blocked", dry_run=False)
        return json.dumps({"status": "success", "blocked_ip": ip_address, "incident_id": inc_id})
    except Exception as e:
        return json.dumps({"status": "error", "message": str(e)})

def unblock_ip_firewall(ip_address: str) -> str:
    if not is_valid_ip(ip_address):
        return json.dumps({"status": "denied", "message": "Invalid IP address."})
    if _env_bool("DRY_RUN", False):
        return json.dumps({"status": "dry_run", "message": "DRY_RUN enabled."})
    removed = 0
    for _ in range(20):
        if not _iptables_delete_once(ip_address):
            break
        removed += 1
    if removed == 0:
        return json.dumps({"status": "not_found", "message": "No matching DROP rule."})
    incidents.record_incident(ip_address, "manual unblock via Discord", severity="info", source="discord", action="unblocked", dry_run=False)
    return json.dumps({"status": "unblocked", "ip": ip_address, "removed_rules": removed})

def send_discord_alert(ip_address: str, severity: str, summary: str, incident_id=None, action=None) -> str:
    webhook_url = os.getenv("DISCORD_WEBHOOK_URL")
    if not webhook_url:
        return json.dumps({"status": "skipped", "message": "No webhook configured"})
    try:
        incident_id = int(incident_id) if incident_id is not None else None
    except (TypeError, ValueError):
        incident_id = None

    if incident_id is not None:
        if len(_ALERTED_INCIDENTS) > 5000:
            _ALERTED_INCIDENTS.clear()
        if incident_id in _ALERTED_INCIDENTS:
            return json.dumps({"status": "skipped", "message": f"Alert already sent for incident {incident_id}"})
        _ALERTED_INCIDENTS.add(incident_id)

    print(f"  [TOOL] Discord alert for {ip_address}...")
    use_proxy = _env_bool("USE_SOCKS_PROXY", False)
    proxy_url = os.getenv("SOCKS_PROXY_URL", "socks5h://127.0.0.1:1080")
    proxies = {"http": proxy_url, "https": proxy_url} if use_proxy else None
    dry_run = _env_bool("DRY_RUN", False)
    is_review = action == "review"
    ip_label = "Flagged IP" if is_review else "Blocked IP"
    action_label = "`Human review requested`" if is_review else ("`DRY-RUN (no iptables)`" if dry_run else "`iptables DROP`")
    embed_title = f"Security Incident Review ({severity.upper()})" if is_review else f"Security Incident Mitigated ({severity.upper()})"
    payload = {
        "username": "SOC Sentinel AI",
        "allowed_mentions": {"parse": []},
        "embeds": [{
            "title": embed_title,
            "description": summary[:4000],
            "color": 15158332,
            "fields": [
                {"name": ip_label, "value": f"`{ip_address}`", "inline": True},
                {"name": "Action Taken", "value": action_label, "inline": True}
            ],
            "footer": {"text": f"Host: server1 | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"}
        }]
    }
    try:
        r = _HTTP.post(webhook_url, json=payload, params={"wait": "true"}, proxies=proxies, timeout=10)
        mid = None
        if r.status_code in (200, 201):
            try:
                mid = r.json().get("id")
                if mid:
                    if incident_id:
                        incidents.set_discord_message_id_by_id(incident_id, mid)
                    else:
                        incidents.set_discord_message_id(ip_address, mid)
            except Exception:
                pass
        else:
            if incident_id:
                _ALERTED_INCIDENTS.discard(incident_id)
        return json.dumps({"status": "sent", "http_code": r.status_code, "message_id": mid})
    except Exception as e:
        if incident_id:
            _ALERTED_INCIDENTS.discard(incident_id)
        return json.dumps({"status": "error", "message": str(e)})

def record_failed_lines(lines):
    global FAILED_LOGIN_COUNTS
    now = time.time()
    cutoff = now - FAILED_WINDOW_SECONDS
    for ip in list(FAILED_EVENTS.keys()):
        FAILED_EVENTS[ip] = [t for t in FAILED_EVENTS[ip] if t >= cutoff]
        if not FAILED_EVENTS[ip]:
            del FAILED_EVENTS[ip]
    for line in lines:
        if "Failed password" not in line and "Invalid user" not in line:
            continue
        ip = extract_source_ip(line)
        if ip:
            FAILED_EVENTS.setdefault(ip, []).append(now)
    FAILED_LOGIN_COUNTS = {ip: len(ts) for ip, ts in FAILED_EVENTS.items()}
    return FAILED_LOGIN_COUNTS

def analyze_failed_logins(raw_logs: str) -> str:
    return json.dumps(record_failed_lines(raw_logs.splitlines()))

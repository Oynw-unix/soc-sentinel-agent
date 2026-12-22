#!/usr/bin/env python3
import os
import sys
import time
import requests
from dotenv import load_dotenv
import incidents
import intel

load_dotenv()

BOT_TOKEN = os.getenv("DISCORD_BOT_TOKEN", "").strip()
CHANNEL_ID = os.getenv("DISCORD_COMMAND_CHANNEL_ID", "").strip()
OWNER_ID = os.getenv("DISCORD_OWNER_ID", "").strip()
POLL_SECONDS = float(os.getenv("COMMAND_POLL_SECONDS", "3"))
API_BASE = "https://discord.com/api/v10"

HEADERS = {
    "Authorization": f"Bot {BOT_TOKEN}",
    "User-Agent": "SOC-Sentinel/1.1 (https://github.com/Oynw-unix/soc-sentinel-agent)"
}


def proxies():
    if os.getenv("USE_SOCKS_PROXY", "false").lower() == "true":
        p = os.getenv("SOCKS_PROXY_URL", "socks5h://127.0.0.1:1080")
        return {"http": p, "https": p}
    return None


def _request(method, url, **kwargs):
    last = None
    for _ in range(3):
        r = requests.request(method, url, **kwargs)
        if r.status_code == 429:
            retry = r.headers.get("Retry-After", "2")
            try:
                wait = min(float(retry), 10.0)
            except ValueError:
                wait = 2.0
            time.sleep(wait)
            last = r
            continue
        return r
    return last


def api_get_messages(limit=20):
    r = _request(
        "GET",
        f"{API_BASE}/channels/{CHANNEL_ID}/messages",
        headers=HEADERS,
        params={"limit": limit},
        proxies=proxies(),
        timeout=15
    )
    if r.status_code != 200:
        print(f"[!] Discord GET messages failed: {r.status_code} {r.text[:200]}")
        return []
    return r.json()


def api_send_message(content, reply_to=None):
    payload = {"content": content[:1900], "allowed_mentions": {"parse": []}}
    if reply_to:
        payload["message_reference"] = {"message_id": str(reply_to), "fail_if_not_exists": False}
    r = _request(
        "POST",
        f"{API_BASE}/channels/{CHANNEL_ID}/messages",
        headers=HEADERS,
        json=payload,
        proxies=proxies(),
        timeout=15
    )
    if r.status_code not in (200, 201):
        print(f"[!] Discord POST failed: {r.status_code} {r.text[:200]}")
    return r


def help_text():
    return (
        "SOC Sentinel commands:\n"
        "`status` - show config + incident stats\n"
        "`last` - last 5 incidents\n"
        "`unblock <ip>` - remove iptables DROP\n"
        "`block <ip> <reason>` - manual block (guardrails apply)\n"
        "Reply to an alert message with `unblock` to unblock that IP.\n"
        "`help` - this message"
    )


def handle_message(msg):
    content = (msg.get("content") or "").strip()
    if not content:
        return

    ref_id = (msg.get("message_reference") or {}).get("message_id")
    text = content
    for prefix in ("!soc", "soc", "!"):
        if text.lower().startswith(prefix):
            text = text[len(prefix):].strip()
            break

    parts = text.split()
    if not parts:
        return

    cmd = parts[0].lower()
    reply_to = msg.get("id")

    if cmd == "help":
        api_send_message(help_text(), reply_to)
        return

    if cmd == "status":
        st = incidents.stats()
        dry = os.getenv("DRY_RUN", "false")
        minf = os.getenv("MIN_FAILED_ATTEMPTS", "3")
        mins = os.getenv("MIN_ABUSE_SCORE", "75")
        lines = [
            "**SOC Sentinel status**",
            f"DRY_RUN=`{dry}` | MIN_FAILED_ATTEMPTS=`{minf}` | MIN_ABUSE_SCORE=`{mins}`"
        ]
        if st:
            lines.append("Incidents: " + ", ".join(f"{k}={v}" for k, v in st.items()))
        else:
            lines.append("Incidents: none")
        api_send_message("\n".join(lines), reply_to)
        return

    if cmd == "last":
        rows = incidents.recent_incidents(5)
        if not rows:
            api_send_message("No incidents yet.", reply_to)
            return
        lines = ["**Last incidents**"]
        for r in rows:
            reason = (r.get("reason") or "")[:80]
            lines.append(f"`{r['ts']}` | `{r['action']}` | `{r['ip']}` | {reason}")
        api_send_message("\n".join(lines), reply_to)
        return

    if cmd == "unblock":
        ip = parts[1] if len(parts) > 1 else None
        if not ip and ref_id:
            row = incidents.find_by_discord_message(ref_id)
            if row:
                ip = row.get("ip")
        if not ip:
            api_send_message("Usage: `unblock <ip>` or reply to an alert with `unblock`.", reply_to)
            return
        result = intel.unblock_ip_firewall(ip)
        api_send_message(f"Unblock result for `{ip}`: `{result}`", reply_to)
        return

    if cmd == "block":
        if len(parts) < 2:
            api_send_message("Usage: `block <ip> <reason>`", reply_to)
            return
        ip = parts[1]
        reason = " ".join(parts[2:]) or "manual block via Discord"
        result = intel.manual_block_ip(ip, reason)
        api_send_message(f"Manual block `{ip}`: `{result}`", reply_to)
        return

    api_send_message("Unknown command. Try `help`.", reply_to)


def bootstrap():
    msgs = api_get_messages(20)
    if incidents.count_processed() == 0:
        for m in msgs:
            incidents.mark_message_processed(m["id"])
        print(f"[*] Bootstrapped {len(msgs)} existing message(s); send new commands now.")


def poll_once():
    msgs = api_get_messages(20)
    for m in reversed(msgs):
        mid = str(m.get("id"))
        if incidents.is_message_processed(mid):
            continue
        author = m.get("author") or {}
        if str(author.get("id")) != OWNER_ID:
            incidents.mark_message_processed(mid)
            continue
        if author.get("bot"):
            incidents.mark_message_processed(mid)
            continue
        try:
            handle_message(m)
        except Exception as e:
            print(f"[!] Command error: {e}")
        finally:
            incidents.mark_message_processed(mid)


def main():
    if not BOT_TOKEN or not CHANNEL_ID or not OWNER_ID:
        print("[!] Missing DISCORD_BOT_TOKEN / DISCORD_COMMAND_CHANNEL_ID / DISCORD_OWNER_ID in .env")
        sys.exit(1)

    incidents.init_db()
    r = requests.get(f"{API_BASE}/users/@me", headers=HEADERS, proxies=proxies(), timeout=15)
    if r.status_code != 200:
        print(f"[!] Bot token check failed: {r.status_code} {r.text[:200]}")
        sys.exit(1)

    print(f"[*] Discord Commander online as {r.json().get('username')} | channel {CHANNEL_ID}")
    bootstrap()

    while True:
        try:
            poll_once()
        except Exception as e:
            print(f"[!] Poll error: {e}")
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()

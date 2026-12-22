# SOC Sentinel AI

Linux IDS/IPS: watches SSH login attempts, blocks confirmed brute-force IPs
with iptables via a fast deterministic Python path, stores incidents in
SQLite, alerts Discord. Uncertain events go to a background Tier-3 LLM
analyst (Ollama/Qwen3). Discord bot provides remote control.

## Architecture (v1.2)

- Watcher (1s loop): tracks inode + file size (logrotate safe)
- Extract real source IP: LAST `from <IP> port <N>` (anti username-IP injection)
- Sliding window FAILED_EVENTS (300s)
- Fast Path (Python, <1s): cache memory -> SQLite -> AbuseIPDB API (24h TTL);
  policy failed >= 3 OR abuse_score >= 75; iptables -w -I INPUT -s <IP> -j DROP;
  SQLite incident; Discord webhook alert
- Background Tier-3 Analyst (LLM): structured JSON only; deep report +
  human-review alert; optional auto-block (LLM_AUTO_BLOCK=false)
- Commander (Discord bot): obeys only DISCORD_OWNER_ID;
  !soc status|last|block|unblock ; reply unblock to alert

## Security Guardrails

- Last-match IP extraction (prevents username IP injection)
- Structured JSON to LLM only (no raw logs/usernames)
- Thresholds enforced in Python, not prompts
- ipaddress.is_global for private/reserved/CGNAT protection
- allowlist.txt / blocklist.txt files
- Discord allowed_mentions: {"parse": []}
- .env gitignored; DRY_RUN="true" in .env.example

## Files

- agent.py — watcher, fast-path worker, background analyst
- intel.py — IP parsing, reputation cache, iptables, SQLite, Discord webhook
- commander.py — Discord bot remote control
- incidents.py — SQLite schema/helpers
- soc-agent.service.example / soc-commander.service.example
- requirements.txt / .env.example / .gitignore

## Install

git clone <your-repo-url>
cd soc-sentinel-agent
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
cp .env.example .env
# set ABUSEIPDB_API_KEY, DISCORD_WEBHOOK_URL, OLLAMA_URL, DRY_RUN="false"
sudo ./venv/bin/python3 agent.py

## systemd

Copy soc-agent.service.example -> /etc/systemd/system/soc-agent.service
and soc-commander.service.example -> soc-commander.service, replace <USER>,
ensure ExecStart uses /home/<USER>/soc-agent/venv/bin/python3.
sudo systemctl daemon-reload
sudo systemctl enable --now soc-agent soc-commander

## Config (.env)

DRY_RUN, MIN_FAILED_ATTEMPTS=3, MIN_ABUSE_SCORE=75,
FAILED_WINDOW_SECONDS=300, ABUSE_CACHE_TTL=86400,
ALLOWLIST_FILE, BLOCKLIST_FILE, INCIDENTS_DB=incidents.db,
IP_COOLDOWN_SECONDS=3, OLLAMA_KEEP_ALIVE=24h,
ANALYST_ENABLED=true, ANALYST_ON_SKIPPED=true,
LLM_AUTO_BLOCK=false, LLM_AUTO_BLOCK_MIN_SCORE=40,
DISCORD_BOT_TOKEN, DISCORD_COMMAND_CHANNEL_ID, DISCORD_OWNER_ID,
USE_SOCKS_PROXY, SOCKS_PROXY_URL (Discord only).

## Troubleshooting

journalctl -u soc-agent -f
journalctl -u soc-commander -f
sudo timedatectl set-ntp true
sudo iptables -L INPUT -n --line-numbers
sudo iptables -F INPUT

Known limitation: bans permanent until unblock/flush/reboot (planned ipset TTL).

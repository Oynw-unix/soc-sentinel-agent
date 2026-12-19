# SOC Sentinel AI

A Linux intrusion-detection agent that watches SSH login attempts, uses a
local LLM to decide if an attacker is real, checks their reputation online,
blocks them at the kernel firewall level, and pings your Discord.

## How it works

```
auth.log → regex pre-filter → Qwen3 tool loop → AbuseIPDB → iptables DROP → Discord
```

1. **Watch** — `agent.py` runs as a systemd service as root (required for
   `/var/log/auth.log` and `iptables`). It reads `/var/log/auth.log` every
   5 seconds from the end of the file.
2. **Pre-filter** — plain string matching (`Failed password`,
   `Invalid user`) drops noise like CRON before the model is called.
3. **Extract IPs** — regex pulls the real IPv4s and failed-attempt counts
   into a set (`VALID_BATCH_IPS`) so the AI never invents an IP.
4. **Reason** — the filtered batch goes to your local LLM (any tool-calling
   model, e.g. `qwen3:14b`) over LAN or localhost. The model runs a
   tool-calling loop: `analyze_failed_logins → check_ip_reputation →
   block_ip_firewall → send_discord_alert`.
5. **Enforce + alert** — if AbuseIPDB score `>= 75` or failed attempts
   `>= 3`, the IP is blocked with `iptables -I INPUT -s <IP> -j DROP`,
   and a Discord webhook alert is sent (optionally through a local
   SOCKS5 proxy for ISPs that block Discord).

## Security guardrails

An LLM can hallucinate, so `block_ip_firewall()` refuses to ban any IP unless:

- it is a valid IPv4 address,
- it actually appears in `VALID_BATCH_IPS` (the real IPs from this batch),
- it is **not** private/local (`127.`, `10.`, `172.16-31.`, `192.168.`).

This also prevents the agent from banning your own local network.

## Prerequisites

- Debian or Ubuntu
- Python 3.10+
- root/sudo (required for `auth.log` and `iptables`)
- Ollama reachable locally or on LAN, with a tool-calling model
  (e.g. `qwen3:14b`, `llama3.1:8b`). Tested with `qwen3:14b`.
- AbuseIPDB API key (free tier)
- Discord webhook URL

### Optional: DPI-blocked ISPs (e.g. Türkiye)

If direct HTTPS to Discord fails (`SSLError` / `ConnectionResetError`),
run a local SOCKS5 DPI-bypass proxy such as
[ByeDPI](https://github.com/hufrea/byedpi) or `ciadpi` on `127.0.0.1:1080`,
then set in `.env`:

```env
USE_SOCKS_PROXY="true"
SOCKS_PROXY_URL="socks5h://127.0.0.1:1080"
```

Only the Discord webhook goes through the proxy — Ollama and AbuseIPDB stay direct.

## Installation

```bash
git clone <your-repo-url>
cd soc-sentinel-agent
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
cp .env.example .env
nano .env   # fill in your API key, webhook, Ollama URL
sudo ./venv/bin/python3 agent.py
```

`requirements.txt` contains only external packages: `openai`, `requests`,
`PySocks`, `python-dotenv`. Never add stdlib modules (`os`, `re`, `json`,
`time`, `ipaddress`, `subprocess`) — pip will crash trying to download them.

`.env` variables: `OLLAMA_URL`, `MODEL_NAME`, `ABUSEIPDB_API_KEY`,
`DISCORD_WEBHOOK_URL`, `USE_SOCKS_PROXY`, `SOCKS_PROXY_URL`.
`.env` and `blocked_ips.txt` must be in `.gitignore`.

## Run as a service

Copy `soc-agent.service.example` to `/etc/systemd/system/soc-agent.service`,
replace `<USER>` with your username. `ExecStart=` must call the venv python
explicitly:

```
ExecStart=/home/<USER>/soc-agent/venv/bin/python3 /home/<USER>/soc-agent/agent.py
```

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now soc-agent
```

## Troubleshooting & emergency reset

```bash
journalctl -u soc-agent -f          # follow agent logs
sudo timedatectl set-ntp true       # fix VM clock drift (breaks apt/TLS)
sudo iptables -F INPUT              # flush all firewall bans
```

## Repo layout

```
agent.py                    # log watcher + LLM tool loop
intel.py                    # AbuseIPDB, iptables, Discord webhook
soc-agent.service.example   # systemd unit template
requirements.txt
.env.example
.gitignore
```

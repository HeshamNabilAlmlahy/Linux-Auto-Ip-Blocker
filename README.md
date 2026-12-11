# Linux-Auto-Ip-Blocker (`iptables` + `ipset` + `AbuseIPDB`)

A lightweight, high-performance automated defense pipeline for Linux servers. It captures inbound connection attempts at the earliest packet-processing stage, enriches and evaluates source IP reputation via **AbuseIPDB** using round-robin API key rotation, and drops confirmed malicious traffic in the kernel using **`ipset`** and **`iptables` (`raw` table)**.

---

## Architecture & Workflow

1. **Early Packet Capture (`iptables` — `raw` / `PREROUTING`):** Logs inbound connection packets with the `IN_CONN_IP:` prefix before connection tracking (`conntrack`) or routing decisions occur.
2. **Ingestion & Pre-Filtering (`auto_pipeline.sh`):** Extracts unique source IPs from kernel logs (`journalctl` / `dmesg`) and filters out private/loopback ranges, allowlisted IPs (`allowlist.txt`), already-blocked IPs, and previously seen entries.
3. **Threat Intelligence & Reputation Check (`check_and_block.py`):**
   - **Round-Robin API Key Rotation:** Distributes queries evenly across multiple AbuseIPDB API keys (`abuse_api_keys.txt`), tracks daily usage in `abuse_tokens_state.json`, and automatically skips keys hitting daily or `429` rate limits.
   - **Local Caching:** Stores lookup results for `7` days in `checked_cache.json` to conserve API quotas.
   - **Verbose Threat Enrichment:** Queries with `verbose=true` to append country, domain, usage type, ISP, top attack categories (`cats`), and top reporter countries (`reporters`) alongside every blocked IP in `Malicious-Malicious.Server.txt`.
   - **Concurrency Protection:** Uses `fcntl.flock` to prevent overlapping cron executions from corrupting state or cache files.
4. **Kernel-Level Blocking (`ipset`):** Updates the `mal_ips` (`hash:ip`) set atomically via `ipset swap`, delivering $O(1)$ lookup performance with zero rule-reload gaps.

---

## Repository Structure

```text
Linux-Auto-Ip-Blocker/
├── README.md
├── .gitignore
├── auto_pipeline.sh
├── check_and_block.py
├── abuse_api_keys.txt.example
└── allowlist.txt.example
```

---

## Prerequisites

Install `ipset` and Python's `requests` library:

```bash
sudo apt update && sudo apt install -y ipset python3-requests
ipset --version
```

---

## Installation & Setup

### 1. Deploy Scripts & Configuration Templates
```bash
sudo mkdir -p /etc/ip-categories
sudo cp auto_pipeline.sh check_and_block.py /etc/ip-categories/
sudo cp abuse_api_keys.txt.example /etc/ip-categories/abuse_api_keys.txt
sudo cp allowlist.txt.example /etc/ip-categories/allowlist.txt
```

### 2. Configure AbuseIPDB API Keys & Permissions
Add your AbuseIPDB API keys to `/etc/ip-categories/abuse_api_keys.txt` (one key per line), then lock down file permissions:

```bash
sudo chmod 600 /etc/ip-categories/abuse_api_keys.txt
sudo chmod 700 /etc/ip-categories/auto_pipeline.sh /etc/ip-categories/check_and_block.py
python3 -m py_compile /etc/ip-categories/check_and_block.py
```

### 3. Configure `iptables` (`raw` / `PREROUTING`)
Ensure inbound connections are logged with `IN_CONN_IP:` in the `raw` table. The `DROP` rule referencing `mal_ips` is automatically inserted at position `1` by `check_and_block.py`:

```bash
# Example: Log new inbound TCP SYN packets on the public network interface (replace eth0 as needed)
sudo iptables -t raw -A PREROUTING -i eth0 -p tcp --syn -j LOG --log-prefix "IN_CONN_IP: " --log-level 4
```

### 4. Schedule Automated Execution via `cron`
Run the pipeline every 3 minutes as `root` and log output to `/var/log/auto-ip-pipeline.log`:

```bash
echo "*/3 * * * * root /etc/ip-categories/auto_pipeline.sh >> /var/log/auto-ip-pipeline.log 2>&1" | sudo tee /etc/cron.d/auto-ip-pipeline
sudo chmod 644 /etc/cron.d/auto-ip-pipeline
sudo systemctl enable --now cron
```

---

## Verification & Monitoring

```bash
# Inspect blocked IPs currently loaded in ipset
sudo ipset list mal_ips | head -n 25

# Monitor live packet/byte drop counters in iptables (raw table)
watch -n 2 "sudo iptables -t raw -L PREROUTING -n -v | grep mal_ips"

# Check daily AbuseIPDB API token distribution and usage
cat /etc/ip-categories/abuse_tokens_state.json

# Tail execution logs and view enriched blocked IP records
tail -n 30 /var/log/auto-ip-pipeline.log
tail -n 20 /etc/ip-categories/Malicious-Malicious.Server.txt
```

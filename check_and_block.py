#!/usr/bin/env python3
from collections import Counter
import datetime
import fcntl
import ipaddress
import json
import os
import subprocess
import sys
import requests

DAILY_LIMIT_PER_KEY = 1000
MIN_REPORTS = 10
MAX_AGE_DAYS = 90
CACHE_TTL_DAYS = 7

BASE_DIR = "/etc/ip-categories"
KEYS_FILE = f"{BASE_DIR}/abuse_api_keys.txt"
INPUT_FILE = f"{BASE_DIR}/input_ips.txt"
ALLOW_FILE = f"{BASE_DIR}/allowlist.txt"
MALICIOUS_FILE = f"{BASE_DIR}/Malicious-Malicious.Server.txt"
STATE_FILE = f"{BASE_DIR}/abuse_tokens_state.json"
CACHE_FILE = f"{BASE_DIR}/checked_cache.json"
LOCK_FILE = f"{BASE_DIR}/.check_and_block.lock"
IPSET_NAME = "mal_ips"

CATEGORY_MAP = {
    1: "DNS Compromise",
    2: "DNS Poisoning",
    3: "Fraud Orders",
    4: "DDoS Attack",
    5: "FTP Brute-Force",
    6: "Ping of Death",
    7: "Phishing",
    8: "Fraud VoIP",
    9: "Open Proxy",
    10: "Web Spam",
    11: "Email Spam",
    12: "Blog Spam",
    13: "VPN IP",
    14: "Port Scan",
    15: "Hacking",
    16: "SQL Injection",
    17: "Spoofing",
    18: "Brute-Force",
    19: "Bad Web Bot",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH",
    23: "IoT Targeted",
}


def parse_ip_and_comment(raw_line):
    if "#" in raw_line:
        ip_part, comment_part = raw_line.split("#", 1)
        comment = comment_part.strip()
    else:
        ip_part, comment = raw_line, ""

    ip_str = ip_part.strip()
    if not ip_str:
        return None, ""
    try:
        ipaddress.ip_address(ip_str)
        return ip_str, comment
    except ValueError:
        return None, ""


def is_public_ip(ip_str):
    try:
        return ipaddress.ip_address(ip_str).is_global
    except ValueError:
        return False


def load_api_keys(path):
    if not os.path.exists(path):
        return []
    keys = []
    seen = set()
    with open(path, "r") as f:
        for line in f:
            line_no_comment = line.split("#", 1)[0].strip()
            if not line_no_comment or line_no_comment.startswith("TOKEN_"):
                continue
            if line_no_comment not in seen:
                seen.add(line_no_comment)
                keys.append(line_no_comment)
    return keys


def load_ip_set(path):
    if not os.path.exists(path):
        return set()
    ips = set()
    with open(path, "r") as f:
        for line in f:
            ip_str, _ = parse_ip_and_comment(line)
            if ip_str:
                ips.add(ip_str)
    return ips


def load_malicious_map(path):
    entries = {}
    if not os.path.exists(path):
        return entries
    with open(path, "r") as f:
        for line in f:
            ip_str, comment = parse_ip_and_comment(line)
            if ip_str:
                if ip_str not in entries or (comment and not entries[ip_str]):
                    entries[ip_str] = comment
    return entries


def save_malicious_map(path, entries):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = path + ".tmp"
    sorted_ips = sorted(entries.keys(), key=lambda x: ipaddress.ip_address(x))
    with open(tmp_path, "w") as f:
        for ip in sorted_ips:
            comment = entries.get(ip, "").strip()
            if comment:
                f.write(f"{ip} # {comment}\n")
            else:
                f.write(f"{ip}\n")
    os.replace(tmp_path, path)


def clean_field(val, default="N/A"):
    if val is None:
        return default
    s = str(val).strip()
    return s if s else default


class AbuseKeyRotator:
    def __init__(self, keys, daily_limit=1000, state_path=STATE_FILE):
        self.keys = [k.strip() for k in keys if k and not k.startswith("TOKEN_")]
        if not self.keys:
            raise ValueError(f"No valid AbuseIPDB API keys found in {KEYS_FILE}.")
        self.daily_limit = daily_limit
        self.state_path = state_path
        self.today = datetime.date.today().isoformat()
        self.state = self._load_state()
        start_from = (self.state.get("last_idx", -1) + 1) % len(self.keys)
        self.idx = self._find_next_available_index(start_from)

    def _load_state(self):
        default_state = {
            "date": self.today,
            "last_idx": -1,
            "usage": {k: 0 for k in self.keys},
            "exhausted": [],
        }
        if not os.path.exists(self.state_path):
            return default_state

        try:
            with open(self.state_path, "r") as f:
                data = json.load(f)
        except Exception:
            return default_state

        if data.get("date") != self.today:
            return default_state

        usage = {k: int(data.get("usage", {}).get(k, 0)) for k in self.keys}
        exhausted = [k for k in data.get("exhausted", []) if k in self.keys]
        last_idx = int(data.get("last_idx", -1))
        if last_idx < -1 or last_idx >= len(self.keys):
            last_idx = -1
        return {"date": self.today, "last_idx": last_idx, "usage": usage, "exhausted": exhausted}

    def _save_state(self):
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        tmp_path = self.state_path + ".tmp"
        with open(tmp_path, "w") as f:
            json.dump(self.state, f, indent=2)
        os.replace(tmp_path, self.state_path)

    def _is_key_available(self, key):
        if key in self.state["exhausted"]:
            return False
        if self.state["usage"].get(key, 0) >= self.daily_limit:
            return False
        return True

    def _find_next_available_index(self, start_idx):
        n = len(self.keys)
        for offset in range(n):
            i = (start_idx + offset) % n
            if self._is_key_available(self.keys[i]):
                return i
        return None

    def _mark_current_exhausted(self):
        key = self.keys[self.idx]
        if key not in self.state["exhausted"]:
            self.state["exhausted"].append(key)
        self._save_state()
        self.idx = self._find_next_available_index((self.idx + 1) % len(self.keys))

    def check_ip(self, ip, max_age_days=MAX_AGE_DAYS, min_reports=MIN_REPORTS):
        while self.idx is not None:
            used_idx = self.idx
            key = self.keys[used_idx]
            headers = {"Key": key, "Accept": "application/json"}
            params = {"ipAddress": ip, "maxAgeInDays": max_age_days, "verbose": "true"}

            resp = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers=headers,
                params=params,
                timeout=15,
            )

            if resp.status_code == 429:
                print(f"[!] Token #{used_idx + 1} hit daily/rate limit (429). Switching token...")
                self._mark_current_exhausted()
                continue

            resp.raise_for_status()

            self.state["usage"][key] = self.state["usage"].get(key, 0) + 1
            self.state["last_idx"] = used_idx

            remaining_hdr = resp.headers.get("X-RateLimit-Remaining")
            if (remaining_hdr is not None and remaining_hdr.isdigit() and int(remaining_hdr) == 0) or (
                self.state["usage"][key] >= self.daily_limit
            ):
                if key not in self.state["exhausted"]:
                    self.state["exhausted"].append(key)

            self._save_state()
            self.idx = self._find_next_available_index((used_idx + 1) % len(self.keys))

            data = resp.json().get("data", {})
            total_reports = int(data.get("totalReports", 0) or 0)
            score = int(data.get("abuseConfidenceScore", 0) or 0)
            is_mal = total_reports > min_reports

            cat_counter = Counter()
            reporter_counter = Counter()
            for rep in data.get("reports") or []:
                for cid in rep.get("categories") or []:
                    cat_name = CATEGORY_MAP.get(int(cid), f"Cat-{cid}")
                    cat_counter[cat_name] += 1
                rep_country = clean_field(
                    rep.get("reporterCountryName") or rep.get("reporterCountryCode"),
                    default="",
                )
                if rep_country:
                    reporter_counter[rep_country] += 1

            top_cats = ", ".join(f"{name}:{cnt}" for name, cnt in cat_counter.most_common(3)) or "N/A"
            top_reporters = (
                ", ".join(f"{name}:{cnt}" for name, cnt in reporter_counter.most_common(3)) or "N/A"
            )

            meta = {
                "country": clean_field(data.get("countryName") or data.get("countryCode")),
                "domain": clean_field(data.get("domain")),
                "usage_type": clean_field(data.get("usageType")),
                "isp": clean_field(data.get("isp")),
                "top_categories": top_cats,
                "top_reporters": top_reporters,
            }
            return is_mal, total_reports, score, meta

        raise RuntimeError("All configured AbuseIPDB tokens reached their daily limit.")


def load_cache():
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "r") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("entries"), dict):
                return data
        except Exception:
            pass
    return {"entries": {}}


def save_cache(cache):
    tmp_path = CACHE_FILE + ".tmp"
    with open(tmp_path, "w") as f:
        json.dump(cache, f, indent=2)
    os.replace(tmp_path, CACHE_FILE)


def is_cache_valid(entry, ttl_days=CACHE_TTL_DAYS):
    if not isinstance(entry, dict):
        return False
    checked_at_str = entry.get("checked_at")
    if not checked_at_str:
        return False
    try:
        checked_at = datetime.date.fromisoformat(checked_at_str)
    except ValueError:
        return False
    age_days = (datetime.date.today() - checked_at).days
    return age_days < ttl_days


def sync_ipset_and_firewall(malicious_ips):
    tmp_set = f"{IPSET_NAME}_new"
    subprocess.run(["ipset", "create", tmp_set, "hash:ip", "-exist"], check=True)
    subprocess.run(["ipset", "flush", tmp_set], check=True)

    for ip in malicious_ips:
        subprocess.run(["ipset", "add", tmp_set, ip, "-exist"], check=True)

    subprocess.run(["ipset", "create", IPSET_NAME, "hash:ip", "-exist"], check=True)
    subprocess.run(["ipset", "swap", tmp_set, IPSET_NAME], check=True)
    subprocess.run(["ipset", "destroy", tmp_set], check=True)

    check_rule = subprocess.run(
        ["iptables", "-t", "raw", "-C", "PREROUTING", "-m", "set", "--match-set", IPSET_NAME, "src", "-j", "DROP"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if check_rule.returncode != 0:
        subprocess.run(
            ["iptables", "-t", "raw", "-I", "PREROUTING", "1", "-m", "set", "--match-set", IPSET_NAME, "src", "-j", "DROP"],
            check=True,
        )


def main():
    os.makedirs(BASE_DIR, exist_ok=True)
    lock_file = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("[*] Another instance of check_and_block.py is already running. Exiting.")
        sys.exit(0)

    allowlist = load_ip_set(ALLOW_FILE)
    input_ips = {ip for ip in load_ip_set(INPUT_FILE) if is_public_ip(ip)} - allowlist
    malicious_map = load_malicious_map(MALICIOUS_FILE)

    for allowed_ip in allowlist:
        malicious_map.pop(allowed_ip, None)

    candidates = sorted(
        (ip for ip in input_ips if ip not in malicious_map),
        key=lambda x: ipaddress.ip_address(x),
    )

    if not candidates:
        print("[*] No new candidate IPs to check.")
        save_malicious_map(MALICIOUS_FILE, malicious_map)
        sync_ipset_and_firewall(malicious_map.keys())
        return

    api_keys = load_api_keys(KEYS_FILE)
    cache = load_cache()
    rotator = None
    newly_added = 0
    today_str = datetime.date.today().isoformat()

    for ip in candidates:
        cached = cache["entries"].get(ip)
        if is_cache_valid(cached):
            is_mal = bool(cached.get("is_mal", False))
            total_reports = int(cached.get("reports", 0))
            score = int(cached.get("score", 0))
            meta = cached.get("meta") or {
                "country": "N/A",
                "domain": "N/A",
                "usage_type": "N/A",
                "isp": "N/A",
                "top_categories": "N/A",
                "top_reporters": "N/A",
            }
            print(f"{ip} -> Malicious: {is_mal} (cached, reports={total_reports}, date={cached.get('checked_at')})")
        else:
            try:
                if rotator is None:
                    rotator = AbuseKeyRotator(api_keys, daily_limit=DAILY_LIMIT_PER_KEY)
                is_mal, total_reports, score, meta = rotator.check_ip(ip)
                cache["entries"][ip] = {
                    "is_mal": is_mal,
                    "reports": total_reports,
                    "score": score,
                    "meta": meta,
                    "checked_at": today_str,
                }
                save_cache(cache)
                print(f"{ip} -> Malicious: {is_mal} (reports={total_reports}, score={score})")
            except RuntimeError as e:
                print(f"[STOP] {e}")
                break
            except Exception as e:
                print(f"[!] Error checking {ip}: {e}")
                continue

        if is_mal:
            if ip not in malicious_map:
                newly_added += 1
            if not malicious_map.get(ip):
                malicious_map[ip] = (
                    f"reports={total_reports} score={score} "
                    f"country={clean_field(meta.get('country'))} "
                    f"domain={clean_field(meta.get('domain'))} "
                    f"usage={clean_field(meta.get('usage_type'))} "
                    f"isp={clean_field(meta.get('isp'))} "
                    f"cats=[{clean_field(meta.get('top_categories'))}] "
                    f"reporters=[{clean_field(meta.get('top_reporters'))}] "
                    f"added={today_str}"
                )

    save_malicious_map(MALICIOUS_FILE, malicious_map)
    sync_ipset_and_firewall(malicious_map.keys())
    print(f"[+] Done. Newly added: {newly_added} | Total blocked IPs: {len(malicious_map)}")


if __name__ == "__main__":
    main()
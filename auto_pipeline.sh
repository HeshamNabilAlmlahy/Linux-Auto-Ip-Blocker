#!/usr/bin/env bash
set -euo pipefail

BASE_DIR="/etc/ip-categories"
INPUT_FILE="$BASE_DIR/input_ips.txt"
ALLOW_FILE="$BASE_DIR/allowlist.txt"
MAL_FILE="$BASE_DIR/Malicious-Malicious.Server.txt"
SEEN_FILE="$BASE_DIR/seen_incoming_ips.txt"
SCRIPT_PY="$BASE_DIR/check_and_block.py"

touch "$INPUT_FILE" "$ALLOW_FILE" "$MAL_FILE" "$SEEN_FILE"

if command -v journalctl >/dev/null 2>&1; then
  RAW_IPS=$(sudo journalctl -k --since "5 minutes ago" --no-pager 2>/dev/null | grep "IN_CONN_IP:" | grep -oE 'SRC=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | cut -d= -f2 | sort -u || true)
else
  RAW_IPS=$(dmesg | grep "IN_CONN_IP:" | grep -oE 'SRC=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | cut -d= -f2 | sort -u || true)
fi

[ -z "$RAW_IPS" ] && exit 0

ADDED=0
while IFS= read -r ip; do
  [ -z "$ip" ] && continue
  case "$ip" in
    10.*|127.*|192.168.*|172.16.*|172.17.*|172.18.*|172.19.*|172.2*.*|172.30.*|172.31.*) continue ;;
  esac
  awk '{print $1}' "$ALLOW_FILE" | grep -qxF "$ip" && continue
  awk '{print $1}' "$MAL_FILE"   | grep -qxF "$ip" && continue
  grep -qxF "$ip" "$SEEN_FILE" && continue

  echo "$ip" >> "$INPUT_FILE"
  echo "$ip" >> "$SEEN_FILE"
  ADDED=$((ADDED + 1))
done <<< "$RAW_IPS"

if [ "$ADDED" -gt 0 ] && [ -f "$SCRIPT_PY" ]; then
  /usr/bin/python3 "$SCRIPT_PY"
fi

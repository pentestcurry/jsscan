#!/bin/bash
# find the ollama the user says is running: WSL-internal process, localhost,
# WSL nameserver path (Windows host), default gateway.
probe() {
  local h="$1"
  local v
  v=$(curl -s -m 3 "http://${h}:11434/api/version" 2>/dev/null)
  if [ -n "$v" ]; then
    echo "FOUND host=${h} version=${v}"
    echo "$h" > /tmp/opencode/ollama_host.txt
  fi
}
pgrep -a -f "oll[ama]a" | grep -v grep | head -3 || echo "no ollama process inside WSL"
probe 127.0.0.1
NS=$(grep -E '^nameserver' /etc/resolv.conf | awk '{print $2}' | head -1)
GW=$(ip route show default | awk '{print $3}' | head -1)
for h in "$NS" "$GW"; do [ -n "$h" ] && probe "$h"; done
[ -s /tmp/opencode/ollama_host.txt ] && echo "win: host recorded" || echo "NOT FOUND on any probe"

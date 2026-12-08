#!/bin/bash
gw=$(ip route 2>/dev/null | awk '/default/ {print $3; exit}')
ns=$(awk '/nameserver/ {print $2; exit}' /etc/resolv.conf 2>/dev/null)
echo "gateway=$gw nameserver=$ns"
for h in 127.0.0.1 "$ns" "$gw"; do
  [ -z "$h" ] && continue
  printf "%s -> " "$h"
  curl -s -m 4 "http://$h:11434/api/version" || echo "DEAD"
  echo
done

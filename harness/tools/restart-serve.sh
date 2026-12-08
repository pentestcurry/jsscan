#!/bin/bash
# Restart the dashboard on the freshly built binary. Exact-pid kill only.
cd /mnt/d/Project_workspace/JS_SCANNER || exit 1
for pid in $(pgrep -x jsscan-server); do
  echo "killing jsscan-server pid=$pid"
  kill "$pid" 2>/dev/null
done
for i in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  if ! ss -ltn | grep -q ':8080'; then break; fi
done
if ss -ltn | grep -q ':8080'; then
  echo "FORCE killing listener"
  fuser -k 8080/tcp 2>/dev/null || true
  sleep 2
fi
nohup ./target/release/jsscan-server ./data/scans.db --addr 127.0.0.1:8080 --pi-auto-policy > /tmp/jsscan-serve.log 2>&1 &
echo "new_pid=$!"
sleep 4
tail -3 /tmp/jsscan-serve.log
ss -ltnp | grep ':8080' || echo 'NO LISTENER'

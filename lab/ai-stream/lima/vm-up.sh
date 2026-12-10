#!/usr/bin/env bash
# Inside the VM: (re)start the node (Xray: REALITY-TCP, XHTTP-H2-REALITY,
# XHTTP-H3-TLS; sing-box: Hysteria 2), segue-relay, fake home line, SSE target.
# Usage: vm-up.sh <lab dir written by lab.sh>
set -eu
L=$1; cd "$L"
pkill -x sing-box 2>/dev/null || true
pkill -f "sse_server.py|fake_decodo.py|segue-relay-linux|xray-linux" 2>/dev/null || true
[ -f nginx.pid ] && kill "$(cat nginx.pid)" 2>/dev/null || true
sleep 0.5
nginx -c "$L/nginx.conf" -p "$L"
nohup python3 -I sse_server.py 8091 > sse.log 2>&1 &
nohup python3 -I fake_decodo.py 1099 decodo.log lineuser linepass > /dev/null 2>&1 &
nohup ./segue-relay-linux run relay.json > relay.log 2>&1 &
nohup ./xray-linux run -c xray-server.json > xray.log 2>&1 &
nohup sing-box run -c sb-server.json > sing-box.log 2>&1 &
sleep 1; ss -ltnup | grep -E ':(7443|8091|1099|8443|8445|8446|8444|4443)\b' | awk '{print $1, $5}'

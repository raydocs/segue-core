#!/usr/bin/env bash
# Local lab for bench.py: node, relay and SSE target in a Lima Linux VM, shaped
# with netem; segue-kernel on the Mac. No root on the Mac.
#
#   LAB=/path/shared/with/vm VM=netlab KBIN=<dir with segue-kernel> \
#   RELAY_LINUX=<linux segue-relay> XRAY_LINUX=<linux xray 26.11.9> ./lab.sh
#
# Writes $LAB/run/{kernel-base.json,carriers.json,...}, starts the VM side and
# runs bench.py over 180 ms RTT at 0/1/3 % loss. Extra args go to bench.py.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd); AI=$(dirname "$HERE"); E2E=$(dirname "$AI")/e2e
LAB=${LAB:?}; VM=${VM:-netlab}; KBIN=${KBIN:?}
R=$LAB/run; mkdir -p "$R"
vm() { limactl shell "$VM" -- bash -lc "$*"; }
VMIP=$(vm "ip -4 -br addr show lima0 | awk '{print \$3}' | cut -d/ -f1")
cp "$RELAY_LINUX" "$R/segue-relay-linux"; cp "$XRAY_LINUX" "$R/xray-linux"
cp "$AI/sse_server.py" "$E2E/fake_decodo.py" "$HERE/shape.sh" "$HERE/vm-up.sh" "$R/"

cd "$R"; rm -f policy.key ticket.key policy.installed* *.accepted
UUID=152d5576-68f4-4214-87f3-51a8f3414a47 SID=a1b2c3d4
# REALITY fetches the dest's real handshake on every connection, so the dest's
# distance from the node is added to each REALITY handshake. The default dest is
# a TLS 1.3 nginx next to the node (a nearby dest); DEST=www.microsoft.com:443
# measures a far one over this machine's internet link.
DEST=${DEST:-127.0.0.1:4443}; SNI=${SNI:-www.example.com}
openssl ecparam -genkey -name prime256v1 -out dest.key 2>/dev/null
openssl req -new -x509 -key dest.key -out dest.crt -days 30 -subj "/CN=$SNI" -addext "subjectAltName=DNS:$SNI" 2>/dev/null
cat > nginx.conf <<N
pid $R/nginx.pid; error_log $R/nginx.log; worker_processes 1;
events {}
http { access_log off; server { listen 127.0.0.1:4443 ssl http2; ssl_protocols TLSv1.3;
  ssl_certificate $R/dest.crt; ssl_certificate_key $R/dest.key; return 200 ok; } }
N
read -r PRIV PUB < <(vm "$R/xray-linux x25519" | awk -F': ' '/Private/{p=$2} /Public|Password/{q=$2} END{print p, q}')
openssl ecparam -genkey -name prime256v1 -out tls.key 2>/dev/null
openssl req -new -x509 -key tls.key -out tls.crt -days 30 -subj /CN=node.segue.test \
  -addext subjectAltName=DNS:node.segue.test 2>/dev/null
CERT_SHA=$(openssl x509 -in tls.crt -outform der | shasum -a 256 | cut -d' ' -f1)

# Policy (localhost is an AI domain), relay ticket and config, as in lab/e2e.
"$KBIN/segue-kernel" policy-keygen policy.key > policy.pub
cat > policy-body.json <<J
{"version":1,"expires_at":$(( $(date +%s) + 30*86400 )),"ai_domains":["localhost"],
 "rules":[{"ip_cidr":"127.0.0.1/32","action":{"type":"proxy","outbound":"overseas"}}],"default":{"type":"reject"}}
J
"$KBIN/segue-kernel" sign-bundle --key policy.key --key-id 1 policy-body.json > policy.bundle
vm "cd $R && ./segue-relay-linux keygen ticket.key > ticket.pub && ./segue-relay-linux issue-ticket --key ticket.key --key-id 1 --device 42 --classes overseas,ai > device.ticket"
echo lineuser:linepass > line.cred; printf 'seq 1\nsynced_at %s\nend 0\n' "$(date +%s)" > revoked.txt
cat > relay.json <<J
{"listen":"127.0.0.1:7443","node_id":1,"metrics_listen":"127.0.0.1:7444",
 "ticket_keys":[{"key_id":1,"public_key":"$(cat ticket.pub)"}],
 "revocation_file":"revoked.txt",
 "policy":{"public_keys":[{"key_id":1,"public_key":"$(cat policy.pub)"}],"bundle":"policy.bundle"},
 "home_lines":[{"id":"L1","server":"127.0.0.1:1099","isp":"fake","credentials_file":"line.cred"}],
 "dev_allow_cidrs":["127.0.0.1/32","::1/128"]}
J

REALITY_IN='"security":"reality","realitySettings":{"dest":"'$DEST'","serverNames":["'$SNI'"],"privateKey":"'$PRIV'","shortIds":["'$SID'"]}'
cat > xray-server.json <<J
{"log":{"loglevel":"warning"},
 "inbounds":[
  {"listen":"0.0.0.0","port":8443,"protocol":"vless","settings":{"clients":[{"id":"$UUID","flow":"xtls-rprx-vision"}],"decryption":"none"},
   "streamSettings":{"network":"tcp",$REALITY_IN}},
  {"listen":"0.0.0.0","port":8445,"protocol":"vless","settings":{"clients":[{"id":"$UUID"}],"decryption":"none"},
   "streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/x","mode":"auto"},$REALITY_IN}},
  {"listen":"0.0.0.0","port":8446,"protocol":"vless","settings":{"clients":[{"id":"$UUID"}],"decryption":"none"},
   "streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/x","mode":"auto"},"security":"tls",
    "tlsSettings":{"alpn":["h3"],"certificates":[{"certificateFile":"tls.crt","keyFile":"tls.key"}]}}}],
 "outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":"7443"}]}}]}
J
cat > sb-server.json <<J
{"log":{"level":"warn"},
 "inbounds":[{"type":"hysteria2","listen":"0.0.0.0","listen_port":8444,
   "users":[{"password":"lab-hy2-pass"}],
   "tls":{"enabled":true,"alpn":["h3"],"certificate_path":"tls.crt","key_path":"tls.key"}}],
 "outbounds":[{"type":"direct"}]}
J

PINNED='"serverName":"node.segue.test","pinnedPeerCertSha256":"'$CERT_SHA'","verifyPeerCertByName":"node.segue.test"'
REALITY_OUT='"security":"reality","realitySettings":{"serverName":"'$SNI'","fingerprint":"chrome","publicKey":"'$PUB'","shortId":"'$SID'","spiderX":"/"}'
vless() { echo '{"vnext":[{"address":"'$VMIP'","port":'$1',"users":[{"id":"'$UUID'","encryption":"none"'${2:+,\"flow\":\"$2\"}'}]}]}'; }
cat > carriers.json <<J
{"reality-tcp":{"relay":"127.0.0.1:7443","outbound":{"role":"proxy","protocol":"vless","settings":$(vless 8443 xtls-rprx-vision),
   "streamSettings":{"network":"tcp",$REALITY_OUT}}},
 "hysteria2":{"relay":"127.0.0.1:7443","outbound":{"role":"proxy","protocol":"hysteria","settings":{"version":2,"address":"$VMIP","port":8444},
   "streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{$PINNED,"alpn":["h3"]},"hysteriaSettings":{"version":2,"auth":"lab-hy2-pass"}}}},
 "xhttp-h2-reality":{"relay":"127.0.0.1:7443","outbound":{"role":"proxy","protocol":"vless","settings":$(vless 8445),
   "streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/x","mode":"auto"},$REALITY_OUT}}},
 "xhttp-h3-tls":{"relay":"127.0.0.1:7443","outbound":{"role":"proxy","protocol":"vless","settings":$(vless 8446),
   "streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/x","mode":"auto"},"security":"tls","tlsSettings":{$PINNED,"alpn":["h3"]}}}}}
J
cat > kernel-base.json <<J
{"listen":"127.0.0.1:1090",
 "segue":{"overseas":{"ticket_file":"device.ticket","exit_class":"overseas"},
          "ai":{"ticket_file":"device.ticket","exit_class":"ai","role":"home"}},
 "policy":{"public_keys":[{"key_id":1,"public_key":"$(cat policy.pub)"}],
           "bundle":"policy.bundle","installed":"policy.installed","ai_route":"ai"},
 "control":{"listen":"127.0.0.1:7450","token_file":"control.json"},
 "udp":{"refuse":[]}}
J

vm "sudo $R/vm-up.sh $R"
# netem on lima0 adds ~16 ms of timer slack: 164 ms configured is ~180 ms by ping.
RTT=${RTT:-180}; NETEM_RTT=${NETEM_RTT:-$(( RTT > 16 ? RTT - 16 : 0 ))}; P=()
for loss in ${LOSSES:-0 1 3}; do P+=(--profile "rtt$RTT-loss$loss=limactl shell $VM -- sudo $R/shape.sh $NETEM_RTT $loss"); done
python3 "$AI/bench.py" --kernel "${KERNEL:-$KBIN/segue-kernel}" --base kernel-base.json --carriers carriers.json \
  --target localhost:8091 "${P[@]}" --out "$R/results.json" "$@"
vm "sudo $R/shape.sh off"

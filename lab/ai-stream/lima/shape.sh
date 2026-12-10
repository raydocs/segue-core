#!/usr/bin/env bash
# Inside the VM: shape traffic between the VM and the Mac on lima0.
# shape.sh <rtt_ms> <loss_pct>   delay rtt/2 and loss_pct each way; shape.sh off
set -eu
IF=${SHAPE_IF:-lima0}
tc qdisc del dev "$IF" root 2>/dev/null || true
tc qdisc del dev "$IF" ingress 2>/dev/null || true
tc qdisc del dev ifb0 root 2>/dev/null || true
[ "$1" = off ] && exit 0
half=$(( $1 / 2 )); loss=$2
modprobe ifb; ip link show ifb0 >/dev/null 2>&1 || ip link add ifb0 type ifb; ip link set ifb0 up
tc qdisc add dev "$IF" root netem delay ${half}ms loss ${loss}% limit 100000
tc qdisc add dev "$IF" handle ffff: ingress
tc filter add dev "$IF" parent ffff: matchall action mirred egress redirect dev ifb0
tc qdisc add dev ifb0 root netem delay ${half}ms loss ${loss}% limit 100000

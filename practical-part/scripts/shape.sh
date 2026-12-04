#!/bin/sh
# Impair inbound IPv4 traffic of the current network namespace with tc netem.
#
# Inbound packets are redirected through ifb0 and delayed or dropped there.
# Shaping ingress instead of egress keeps losses observable: a capture on eth0
# sees every packet the peer sent, including those netem then drops, so each
# retransmission shows up as a duplicate. Run it on both endpoints to impair
# both directions: each direction then gets the given delay and loss.
#
# Usage: shape <one-way-delay-ms> <loss-percent> | shape off | shape stats
set -eu
dev=${SHAPE_DEV:-eth0}

reset() {
	tc qdisc del dev "$dev" ingress 2>/dev/null || true
	tc qdisc del dev ifb0 root 2>/dev/null || true
}

case "${1:-}" in
off)
	reset
	;;
stats)
	tc -s qdisc show dev ifb0
	;;
*)
	if [ $# -ne 2 ]; then
		echo "usage: shape <one-way-delay-ms> <loss-percent> | off | stats" >&2
		exit 2
	fi
	reset
	# Segmentation/receive offloads would turn several segments into one
	# super-packet that netem drops as a unit and tcpdump records as one.
	ethtool -K "$dev" tso off gso off gro off
	ip link show ifb0 >/dev/null 2>&1 || ip link add ifb0 type ifb
	ip link set ifb0 up
	tc qdisc add dev "$dev" handle ffff: ingress
	# u32 rather than matchall: the OrbStack kernel lacks cls_matchall.
	tc filter add dev "$dev" parent ffff: protocol ip u32 match u32 0 0 \
		action mirred egress redirect dev ifb0
	tc qdisc add dev ifb0 root netem delay "${1}ms" loss "${2}%" limit 10000
	;;
esac

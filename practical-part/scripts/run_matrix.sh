#!/usr/bin/env bash
# Run the network-emulation matrix against the live CoreDNS containers.
#
# For every server configuration, one-way delay, and loss rate, this script
# impairs both directions of the client-server path with tc netem (see
# scripts/shape.sh), captures the client's packets, records CoreDNS CPU time
# and memory, and runs the bench client (cmd/bench). It then summarizes the
# run with cmd/netsummary. Results go to benchmarks/results/netem/<run-id>/.
#
# Usage: scripts/run_matrix.sh
#        CONFIGS=mldsa44 DELAYS="0 50" LOSSES="0 5" COUNT=20 scripts/run_matrix.sh
set -euo pipefail
cd "$(dirname "$0")/.."

CONFIGS=${CONFIGS:-"ecdsa mldsa44"}
DELAYS=${DELAYS:-"0 10 50 100"} # one-way delay in ms per direction; RTT = 2 x delay
LOSSES=${LOSSES:-"0 1 5 10"}    # loss in %, applied independently to each direction
COUNT=${COUNT:-200}             # measured queries per cell
QTYPES=${QTYPES:-A,DNSKEY}      # cycled in order
BENCH_FLAGS=${BENCH_FLAGS:-}    # extra cmd/bench flags, e.g. "-udp-timeout 2s"
RUN_ID=${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}

compose=(docker compose --profile netem)
read -ra bench_flags <<<"$BENCH_FLAGS"
shapers=()
for cfg in $CONFIGS; do shapers+=("netem-$cfg"); done
host_dir=benchmarks/results/netem/$RUN_ID
data_dir=/data/$RUN_ID # the same directory inside the netbench container

server_of() {
	case $1 in
	mldsa44) echo coredns:1053 ;;
	ecdsa) echo coredns-ecdsa:1053 ;;
	*) echo "unknown configuration: $1" >&2 && return 1 ;;
	esac
}
run() { "${compose[@]}" exec -T "$@"; }
# CPU time of the shaper's /proc/1, the CoreDNS process: ns summed over threads.
cpu() { run "$1" sh -c 'cat /proc/1/task/*/schedstat' | awk '{s += $1} END {printf "%d", s}'; }

cleanup() {
	run netbench sh -c 'pkill -INT -x tcpdump' >/dev/null 2>&1 || true
	for c in netbench "${shapers[@]}"; do
		run "$c" shape off >/dev/null 2>&1 || true
	done
}
trap cleanup EXIT

for cfg in $CONFIGS; do server_of "$cfg" >/dev/null; done

echo "Starting servers, shapers, and bench client..."
"${compose[@]}" up -d --build --wait coredns coredns-ecdsa
"${compose[@]}" up -d --build netbench "${shapers[@]}"

# The host side of each container's veth pair lives in the Docker VM's root
# namespace, where GRO merges consecutive TCP segments in transit. netem would
# then drop a whole multi-segment answer as one packet, and the capture would
# record it as one frame. Turn receive and segmentation offloads off there.
peers=()
for c in netbench "${shapers[@]}"; do peers+=("$(run "$c" cat /sys/class/net/eth0/iflink)"); done
docker run --rm --net host --cap-drop ALL --cap-add NET_ADMIN --entrypoint sh coredns-pqc:netem -c '
	for idx in "$@"; do
		found=
		for d in /sys/class/net/*; do
			if [ "$(cat "$d/ifindex")" = "$idx" ]; then
				ethtool -K "${d##*/}" gro off gso off tso off && found=1
			fi
		done
		[ -n "$found" ] || { echo "no host interface with ifindex $idx" >&2; exit 1; }
	done' sh "${peers[@]}"

mkdir -p "$host_dir"
{
	echo "Recorded UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "Matrix: CONFIGS='$CONFIGS' DELAYS='$DELAYS' LOSSES='$LOSSES' COUNT=$COUNT QTYPES=$QTYPES BENCH_FLAGS='$BENCH_FLAGS'"
	echo "Git: $(git rev-parse HEAD 2>/dev/null || echo unknown)$(git diff --quiet HEAD 2>/dev/null || echo ' (dirty)')"
	echo "Host: $(uname -srm)"
	echo "Docker: $(docker info --format '{{.ServerVersion}} kernel={{.KernelVersion}} {{.OSType}}/{{.Architecture}} CPUs={{.NCPU}} Memory={{.MemTotal}}')"
	echo "Client: $(run netbench sh -c 'uname -srm; tc -V; tcpdump --version 2>&1 | head -1' | paste -sd ' ' -)"
	echo "Client eth0 MTU: $(run netbench cat /sys/class/net/eth0/mtu)"
	echo "Offloads: TSO/GSO/GRO off on every container eth0 and on its host-side veth peer"
} >"$host_dir/environment.txt"

total=0
for cfg in $CONFIGS; do for d in $DELAYS; do for l in $LOSSES; do total=$((total + 1)); done; done; done
n=0
for cfg in $CONFIGS; do
	server=$(server_of "$cfg")
	shaper=netem-$cfg
	for d in $DELAYS; do
		for l in $LOSSES; do
			n=$((n + 1))
			cell=${cfg}_d${d}_l${l}
			out=$data_dir/$cell
			echo "=== [$n/$total] $cell: one-way delay ${d} ms, loss ${l} % per direction ==="
			run netbench mkdir -p "$out"

			# 1. Impair both directions: each side shapes what it receives.
			run netbench shape "$d" "$l"
			run "$shaper" shape "$d" "$l"
			# Path RTT as the kernel sees it (ICMP, no DNS server involved).
			run netbench ping -c 20 -i 0.05 -q "${server%:*}" >"$host_dir/$cell/ping.txt" 2>&1 || true

			# 2. Capture the client's DNS traffic (headers only). Immediate mode
			#    hands every packet to tcpdump at once instead of buffering it.
			"${compose[@]}" exec -d netbench tcpdump -i eth0 -p -n -s 128 --immediate-mode -U \
				-w "$out/capture.pcap" port 1053
			run netbench sh -c "for i in \$(seq 50); do [ -s '$out/capture.pcap' ] && exit 0; sleep 0.1; done; exit 1"
			sleep 0.5

			# 3. Measure, sampling CoreDNS CPU time (ns, all threads) around the run.
			before=$(cpu "$shaper")
			run netbench bench -config "$cfg" -server "$server" -trust-anchor "/trust/$cfg/trust-anchor.ds" \
				-qtypes "$QTYPES" -count "$COUNT" -delay "$d" -loss "$l" \
				-out "$out/queries.csv" -meta "$out/meta.json" ${bench_flags[@]+"${bench_flags[@]}"}
			after=$(cpu "$shaper")
			echo "$before $after" >"$host_dir/$cell/server-cpu.txt"
			run "$shaper" cat /proc/1/status | grep -E '^(VmRSS|VmHWM|Threads):' >"$host_dir/$cell/server-mem.txt"

			# 4. Let the last connection's teardown arrive, stop the capture, and
			#    keep the netem counters.
			sleep 1
			run netbench sh -c 'pkill -INT -x tcpdump; while pgrep -x tcpdump >/dev/null; do sleep 0.1; done'
			if [ "$(wc -c <"$host_dir/$cell/capture.pcap")" -le 24 ]; then
				echo "capture for $cell is empty" >&2
				exit 1
			fi
			run netbench shape stats >"$host_dir/$cell/tc-client.txt"
			run "$shaper" shape stats >"$host_dir/$cell/tc-server.txt"
		done
	done
	run netbench shape off
	run "$shaper" shape off
done

run netbench netsummary -dir "$data_dir"
echo "Done: $host_dir/summary.md"

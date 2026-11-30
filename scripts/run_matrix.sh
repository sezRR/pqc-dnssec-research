#!/usr/bin/env bash
set -euo pipefail

ALGO="${1:-ecdsa}"                 # Run with: ./scripts/run_matrix.sh ecdsa  OR  mldsa44
SERVER_IP="172.28.0.10:53"         # Update to CoreDNS container IP from docker-compose.yml
ZONE="example.test."               # Update to the test zone name from Step 1
CLIENT_CONT="pqc-client"           # Update to client container name
SERVER_CONT="pqc-coredns"          # Update to CoreDNS container name

DELAYS=(0 10 50 100)               # One-way delay in ms (RTT = 2x delay)
LOSSES=(0 0.5 1 3)                 # Packet loss %
COUNT=200

for d in "${DELAYS[@]}"; do
  for l in "${LOSSES[@]}"; do
    OUT_DIR="results/${ALGO}_d${d}_l${l}"
    mkdir -p "$OUT_DIR"
    echo "=== Running ${ALGO} | delay=${d}ms | loss=${l}% ==="

    # 1. Apply symmetric netem delay + loss on both containers
    for c in "$CLIENT_CONT" "$SERVER_CONT"; do
      docker exec "$c" tc qdisc del dev eth0 root 2>/dev/null || true
      if [ "$d" -gt 0 ] || [ "$l" != "0" ]; then
        docker exec "$c" tc qdisc add dev eth0 root netem delay "${d}ms" loss "${l}%" limit 10000
      fi
    done

    # 2. Start packet capture (pcap) in background
    docker exec -d "$CLIENT_CONT" tcpdump -i eth0 -w "/data/capture_${ALGO}_d${d}_l${l}.pcap" "port 53 or port 853"
    sleep 1

    # 3. Record CPU and memory usage every 0.5s
    (
      echo "timestamp,phase,algo,delay_ms,loss_pct,container_name,cpu_pct,mem_usage,net_io"
      while true; do
        ts=$(date -Iseconds)
        docker stats --no-stream --format "$ts,active,$ALGO,$d,$l,{{.Name}},{{.CPUPerc}},{{.MemUsage}},{{.NetIO}}" "$CLIENT_CONT" "$SERVER_CONT"
        sleep 0.5
      done
    ) > "$OUT_DIR/resources.csv" &
    STATS_PID=$!

    # 4. Run the Go benchmark binary
    docker exec "$CLIENT_CONT" /app/bench \
      --algo "$ALGO" \
      --server "$SERVER_IP" \
      --zone "$ZONE" \
      --delay "$d" \
      --loss "$l" \
      --count "$COUNT" \
      --out "/data/queries_${ALGO}_d${d}_l${l}.csv"

    # 5. Stop docker stats and tcpdump cleanly
    kill "$STATS_PID" 2>/dev/null || true
    docker exec "$CLIENT_CONT" pkill -INT tcpdump || true
    sleep 1

    # 6. Export packet-level summary from .pcap for Step 4
    mv "results/queries_${ALGO}_d${d}_l${l}.csv" "$OUT_DIR/queries.csv"
    mv "results/capture_${ALGO}_d${d}_l${l}.pcap" "$OUT_DIR/capture.pcap"
    tshark -r "$OUT_DIR/capture.pcap" -Y "dns" -T fields \
      -e frame.number -e frame.time_relative -e ip.proto -e frame.len \
      -e dns.id -e dns.flags.response -e dns.flags.truncated -e dns.qry.name -e dns.qry.type \
      -E header=y -E separator=, > "$OUT_DIR/dns_packets.csv"
  done
done

# Reset network rules when finished
for c in "$CLIENT_CONT" "$SERVER_CONT"; do
  docker exec "$c" tc qdisc del dev eth0 root 2>/dev/null || true
done
echo "All experiments complete!"
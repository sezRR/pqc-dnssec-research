---
tags:
  - dnssec
  - post-quantum-cryptography
  - benchmarks
created at: 2026-10-06
updated at:
---

# 000 - DNSSEC benchmark report

## Context

ECDSA P-256/SHA-256 (algorithm 13) is the classical baseline for ML-DSA-44
(algorithm 18). On this lab's UDP-first, fresh-TCP-connection path, ML-DSA-44
requires three modeled RTTs per signed lookup versus ECDSA's one. At a nominal
50 ms RTT, native median signed-A latency was 154.965 ms versus 51.580 ms;
cold DNSKEY+A validation was 310.680 ms versus 103.324 ms. OrbStack showed
the same pattern: 162.362 ms versus 53.523 ms for signed A, and 323.124 ms
versus 107.260 ms for cold validation.

This measures the lab's implementations and transport choices, not a universal
ranking of the algorithms. ECDSA is not post-quantum secure.

---

## Setup

Measurements were taken on 2026-10-06 with Go 1.26.6, an Apple M4 Pro (14 logical
CPUs, 48 GiB RAM), macOS 27.0.1, and OrbStack's Linux/arm64 VM. Docker Engine
29.4.0 and Compose 5.1.2 were used. Exact platform details and the base commit
are in [environment.txt](results/environment.txt); the implementation is the
working-tree additions to that commit.

Each case used `-benchtime=1s -count=3 -cpu=1 -benchmem`, without the race
detector. Cases and platform runs were sequential. `-cpu=1` sets GOMAXPROCS,
not CPU affinity. Tables show the median of three benchmark-level `ns/op`
averages, converted to milliseconds or microseconds; these are not individual
request percentiles or statistical confidence intervals.

Both algorithms use the same shared authoritative handler, `pqc.test.` zone,
300-second TTL, online signing, one combined signing/trust key, and 1,232-byte
EDNS UDP budget. Keys, anchors, and listeners are prepared outside timing.
Live loopback UDP/TCP sockets and the real `client.Exchange` implementation
are used; every signed answer is verified. The Docker benchmark runs isolated
in-process servers inside a network-disabled container, not queries through
the published Compose ports. CoreDNS's mux, scrub writer, logging, and Docker
bridge/host-port overhead are excluded from the timed harness.

| Scenario | Timed work |
| --- | --- |
| UnsignedA | One A query without DO; no signature or verification |
| A | Signed A query and verification with an already authenticated cached key |
| DNSKEY | DNSKEY query, pinned SHA-256 DS match, and RRset self-signature verification |
| Cold | DNSKEY authentication followed by signed A query and verification; no key cache |

One `time.Sleep(RTT)` represents request-plus-response propagation for each
DNS exchange. A connection wrapper charges another `time.Sleep(RTT)` before
the first TCP read, exactly once per connection, to model a fresh handshake.
The real loopback TCP handshake itself is not delayed. Tests check observed
exchange/connection counts, verification, minimum delay, and handshake reuse.

![DNSSEC transport costs](transport.svg)

---

## Problem

ML-DSA-44's 1,312-byte public key and 2,420-byte signatures exceed the lab's
UDP cap for signed A and DNSKEY answers. The client must receive TC=1, open a
fresh TCP connection, and repeat the DNS question. ECDSA's 64-byte key and
64-byte signatures fit over UDP. The shared online-signing handler signs the
ML-DSA answer twice: once before truncating UDP, and again for TCP.

The latency-only lower bounds are therefore `RTT` versus `3 × RTT` for a
signed lookup, and `2 × RTT` versus `6 × RTT` for cold validation. Real socket,
signing, verification, allocation, and scheduler costs are additional.

---

## Solution

Native signed lookup medians, in milliseconds:

| Target RTT | ECDSA A | ML-DSA A | ECDSA DNSKEY | ML-DSA DNSKEY | ECDSA cold | ML-DSA cold |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 ms | 0.197 | 0.958 | 0.196 | 1.035 | 0.385 | 2.015 |
| 5 ms | 6.298 | 19.425 | 6.124 | 19.535 | 12.397 | 38.722 |
| 20 ms | 21.719 | 65.750 | 21.535 | 65.635 | 43.810 | 130.680 |
| 50 ms | 51.580 | 154.965 | 51.477 | 155.753 | 103.324 | 310.680 |

OrbStack Linux/arm64 signed lookup medians, in milliseconds:

| Target RTT | ECDSA A | ML-DSA A | ECDSA DNSKEY | ML-DSA DNSKEY | ECDSA cold | ML-DSA cold |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 ms | 0.126 | 0.747 | 0.127 | 0.814 | 0.250 | 1.548 |
| 5 ms | 6.523 | 22.881 | 6.448 | 23.712 | 12.624 | 45.878 |
| 20 ms | 23.651 | 71.198 | 23.568 | 71.861 | 47.240 | 143.679 |
| 50 ms | 53.523 | 162.362 | 53.859 | 161.828 | 107.260 | 323.124 |

At 50 ms, native signed-A latency is 3.00× and cold validation 3.01× the
ECDSA baseline. The three native signed-A sample averages at this RTT ranged
from 51.541–51.816 ms for ECDSA and 154.738–155.853 ms for ML-DSA-44.
At zero injected delay, the signed-A difference is 4.87×, including cryptography,
the extra request, and fresh TCP setup. At higher RTTs, extra network turns
dominate the end-to-end gap.

At 50 ms on OrbStack, the corresponding ratios are 3.03× for signed A and
3.01× for cold validation. Signed-A sample averages ranged from 53.433–53.535 ms
for ECDSA and 162.088–162.600 ms for ML-DSA-44. At 5 ms, the OrbStack ratios
are larger (3.51× signed A, 3.63× cold); timer/scheduling and fresh-connection
overhead remain material at that smaller nominal delay. Do not interpret
native-versus-VM differences as algorithm improvements.

Unsigned-A control medians, in milliseconds:

| Platform | Target RTT | ECDSA environment | ML-DSA environment |
| --- | ---: | ---: | ---: |
| Native | 0 ms | 0.101 | 0.100 |
| Native | 5 ms | 6.050 | 5.954 |
| Native | 20 ms | 21.644 | 21.643 |
| Native | 50 ms | 51.477 | 51.394 |
| OrbStack | 0 ms | 0.018 | 0.018 |
| OrbStack | 5 ms | 6.017 | 6.016 |
| OrbStack | 20 ms | 22.671 | 22.947 |
| OrbStack | 50 ms | 53.264 | 53.305 |

The control follows the same one-RTT path in both environments. Sleep timer
overshoot is visible: a target 5 ms yields approximately 6 ms on macOS.
Multiple sleeps compound this effect, so the nominal RTT is not an exact
observed propagation time.

Native DNSSEC API medians, excluding network delay:

| RRset / operation | ECDSA µs/op | ML-DSA µs/op | ECDSA B/op | ML-DSA B/op | ECDSA allocs/op | ML-DSA allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A sign | 28.770 | 279.435 | 12,200 | 40,728 | 98 | 24 |
| A verify | 59.532 | 85.904 | 6,840 | 28,856 | 53 | 20 |
| DNSKEY sign | 29.280 | 289.018 | 12,328 | 44,840 | 97 | 24 |
| DNSKEY verify | 59.500 | 91.170 | 6,968 | 32,968 | 52 | 20 |

OrbStack DNSSEC API medians, excluding network delay; allocation bytes and
counts matched the native crypto table:

| RRset / operation | ECDSA µs/op | ML-DSA µs/op |
| --- | ---: | ---: |
| A sign | 29.862 | 283.042 |
| A verify | 60.413 | 87.454 |
| DNSKEY sign | 30.244 | 288.497 |
| DNSKEY verify | 60.897 | 91.737 |

These are complete DNSSEC Sign/Verify APIs, including key decoding, metadata
checks, RFC 4034 canonicalization, and Base64 encoding/decoding, not isolated
primitive benchmarks. Both signing paths are randomized. In the native A
case, ML-DSA signing is 9.71× slower and verification 1.44× slower; it allocates
more bytes but fewer objects. Results are specific to Go, CIRCL, miekg/dns,
and this lab's wrappers.

Observed transport metrics in the Go harness, independent of injected RTT:

| Scenario | ECDSA response bytes | ML-DSA response bytes | ECDSA / ML-DSA DNS exchanges | ECDSA / ML-DSA TCP fallbacks | ECDSA / ML-DSA modeled RTTs |
| --- | ---: | ---: | ---: | ---: | ---: |
| UnsignedA | 57 | 57 | 1 / 1 | 0 / 0 | 1 / 1 |
| A | 161 | 2,558 | 1 / 2 | 0 / 1 | 1 / 3 |
| DNSKEY | 221 | 3,862 | 1 / 2 | 0 / 1 | 1 / 3 |
| Cold | 382 | 6,420 | 2 / 4 | 0 / 2 | 2 / 6 |

`response-B/op` includes all received DNS payloads, including the truncated
UDP reply before TCP fallback. It excludes query payloads, TCP length prefixes,
IP/transport headers, handshakes, and retransmissions. Go `B/op` and
`allocs/op` are allocations across the timed in-process client/server path,
not network traffic. The signed-A received-payload difference is 15.89×.

Separately, both real Compose environments were built, started, and verified
against their dedicated local DS anchors. Both rejected tampering:

| Compose query | ECDSA | ML-DSA-44 |
| --- | --- | --- |
| Signed A | UDP 185 bytes, TC=0 | UDP 41 bytes, TC=1 → TCP 2,541 bytes |
| Signed DNSKEY | UDP 237 bytes, TC=0 | UDP 37 bytes, TC=1 → TCP 3,841 bytes |

These payloads differ slightly from the harness because CoreDNS's scrub writer
reconsiders compression before sending.[^1] They are functional deployment
checks, not the source of the latency timings. Logs are preserved in
[compose-ecdsa.txt](results/compose-ecdsa.txt) and
[compose-mldsa44.txt](results/compose-mldsa44.txt).

Both platform runs passed all 40 benchmark cases with three samples per case:
8 crypto cases plus 32 lookup cases. Validation also passed
`go test -race ./...`, `go vet ./...`, and Compose configuration checks.

---

## Network emulation with packet loss

The in-process model above has no packet loss. The netem matrix
(`make netem-matrix`; see the README) measures the live CoreDNS containers over
the Compose network, with tc netem impairing both directions: one-way delay
0/10/50/100 ms × loss 0/1/5/10 % per direction, 200 verified queries per cell
(A and DNSKEY alternating), UDP timeout 1 s × 3 tries, TCP timeout 5 s. Run
[20261204T193925Z](results/netem/20261204T193925Z/summary.md) has the full
tables; each cell directory holds the per-query CSVs.

- **Size (RQ1).** Without loss, an ECDSA lookup took 2 packets and 310–358
  wire bytes. An ML-DSA-44 lookup took 14–16 packets and 3,560–4,980 wire
  bytes (TC=1 reply, TCP handshake, 2–3 answer segments, teardown): 11–14×
  the bytes. CoreDNS used 489 µs of CPU per ML-DSA-44 query versus 51 µs for
  ECDSA; each ML-DSA-44 answer is signed online twice, for UDP and for TCP.
- **Round trips, eq. (latency).** Loss-free ML-DSA-44 medians were
  2.94–3.04× the ECDSA medians on the same path (e.g., 620.5 ms versus
  207.9 ms at 200 ms nominal RTT), matching the model's *k* = 3 for TCP
  fallback.
- **Loss, eq. (loss).** A lookup was hit by loss when it needed a UDP retry or
  a TCP retransmission before the answer. With *n* = 2 critical packets for
  ECDSA and 7–8 for ML-DSA-44, P = 1 − (1 − p)^n predicted 30.2–33.7 % of
  ML-DSA-44 lookups at 5 % loss and 52.2–57.0 % at 10 %. Measured: 32.0–33.2 %
  and 56.0 %. For ECDSA, it predicted 9.8 % and 19.0 %; measured 7.8–9.5 % and
  16.0–18.5 %.
- **Latency under loss (RQ2).** Each hit costs a timeout: a 1 s UDP retry, a
  1 s SYN retransmission, or a TCP retransmission timeout of at least 200 ms.
  At 10 % loss, ML-DSA-44 medians at 100–200 ms RTT rose by 42–45 % (e.g.,
  620.5 → 879.5 ms), because more than half of the lookups were hit. ECDSA
  medians did not move. 98–100 % of lookups succeeded in every cell.

Inside the OrbStack VM, timers fire late and process wake-ups add time, so an
emulated round trip took a few milliseconds more than nominal (106.7 ms ICMP
and 107.6 ms for an ECDSA lookup at 100 ms nominal). The summary therefore
reports *k* against both the nominal RTT and the measured UDP exchange.

`make plots` draws these results (`analysis/plots.R`) into
[figures/](results/netem/20261204T193925Z/figures/), as PDF and PNG, with the
plotted numbers in `figures/data/`:

| Figure | Finding |
| --- | --- |
| [fig1_size](results/netem/20261204T193925Z/figures/fig1_size.png) | 11.5–13.9× the wire bytes, 7–8× the packets |
| [fig2_cpu](results/netem/20261204T193925Z/figures/fig2_cpu.png) | 9.6× the CoreDNS CPU, 2.6× the client CPU per query |
| [fig3_latency_model](results/netem/20261204T193925Z/figures/fig3_latency_model.png) | ML-DSA-44 follows k = 3, ECDSA k = 1 |
| [fig4_latency_loss](results/netem/20261204T193925Z/figures/fig4_latency_loss.png) | loss lifts ML-DSA-44 medians; ECDSA medians stay flat |
| [fig5_latency_ecdf](results/netem/20261204T193925Z/figures/fig5_latency_ecdf.png) | timeout steps at 100 ms RTT, per loss rate |
| [fig6_loss_model](results/netem/20261204T193925Z/figures/fig6_loss_model.png) | model prediction inside the 95 % interval in all 12 loss cells |

---

## Tip

Reproduce from the repository root:

```bash
make test
make vet
make demo
make demo-ecdsa
mkdir -p benchmarks/results
go test ./benchmarks -run='^$' -bench=. -benchmem -benchtime=1s -count=3 -cpu=1 > benchmarks/results/native.txt 2>&1
docker compose run --rm --build -T benchmarks -benchtime=1s -count=3 -cpu=1 > benchmarks/results/orbstack.txt 2>&1
```

For interactive output, use `make bench` or `make bench-docker`; override
`BENCH_TIME`, `BENCH_COUNT`, or `BENCH_CPU` as needed. Raw measurements
are in [native.txt](results/native.txt) and [orbstack.txt](results/orbstack.txt).
The services are exposed only on
localhost: ML-DSA at port 1053 and ECDSA at 1054. `make down` stops both without
deleting keys or trust anchors.

This model has no bandwidth/serialization limit, packet loss, jitter,
retransmissions, congestion, IP fragmentation, CPU pinning, or parallel client
load. It is a sequential wall-time comparison, not maximum QPS. It does not
measure recursion, a public-root delegation chain, negative answers, or a
production pre-signed authoritative deployment. Three repetitions describe
this run, not a robust statistical population.

TCP-first queries, connection pooling, and cached/precomputed signatures could
reduce the current penalties, but are not implemented or measured here. Keep
them separate from this UDP-first, fresh-connection, online-signing baseline;
raising the UDP cap would introduce different fragmentation assumptions.

[^1]: [CoreDNS v1.14.7 ScrubWriter](https://github.com/coredns/coredns/blob/v1.14.7/request/writer.go) and [Request.Scrub](https://github.com/coredns/coredns/blob/v1.14.7/request/request.go).

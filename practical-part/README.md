# CoreDNS DNSSEC lab: ML-DSA-44 and ECDSA

A Go demo for OrbStack / Docker Compose: a custom CoreDNS plugin signs real
DNSKEY and data RRsets with Cloudflare CIRCL's **ML-DSA-44** implementation,
and a custom verifier authenticates them against a locally provisioned DS.
An isolated **ECDSA P-256/SHA-256** environment provides a classical baseline,
using the same zone, online signing, TTLs, and UDP cap.

See the [system design and architecture](docs/architecture.svg) for deployment,
key provisioning, verification, and benchmark flows.

**A lab, not a production authoritative server.** This uses IANA-assigned
algorithm **18 (`MLDSA44`)**, following the wire format in
`draft-westerbaan-dnssec-mldsa-03`. Validators need explicit ML-DSA-44 support;
an assigned number alone does not add support to older resolvers or libraries.
`dig` can display records and demonstrate fallback, but does not verify these
signatures. The included Go verifier performs that verification.

## Run on OrbStack

With OrbStack running and its Docker context selected:

```sh
docker context show                         # normally: orbstack
make demo
```

Or without Make:

```sh
docker compose up --build -d --wait coredns
docker compose run --rm verifier
```

This builds a lean CoreDNS distribution, provisions a random key once, exposes
**both UDP and TCP on `127.0.0.1:1053`**, and runs verification plus a tampering
check. Go is only needed on the host if you want to run the tests or host tools;
the container build supplies Go 1.26.6.

The verifier reports:

```text
pqc.test. DNSKEY: UDP ... bytes TC=1 -> TCP ... bytes TC=0
DNSKEY verified against local SHA-256 DS: algorithm=18 key-tag=...
www.pqc.test. A: UDP ... bytes TC=1 -> TCP ... bytes TC=0
VALID: www.pqc.test. A, ML-DSA-44 (1312-byte key, 2420-byte signature)
PASS: tampered signed data rejected
```

Use another host port if 1053 is occupied:

```sh
DNS_PORT=5300 make demo
```

`make down` stops this project but preserves its key and trust-anchor volumes.
Do not delete just one volume: the private key and public anchor must match.
Keygen refuses to silently overwrite mismatched trust material.

### ECDSA baseline environment

```sh
make demo-ecdsa
```

This starts `keygen-ecdsa`, `coredns-ecdsa`, and `verifier-ecdsa` under the
`ecdsa` Compose profile. It uses algorithm **13 (`ECDSAP256SHA256`)**, dedicated
private-key/trust-anchor volumes, and localhost UDP/TCP port **1054**. Both
environments can run together; override `ECDSA_DNS_PORT` if needed.

```sh
dig @127.0.0.1 -p 1054 www.pqc.test A +dnssec +bufsize=1232
docker compose --profile ecdsa run --rm verifier-ecdsa
```

Its 64-byte public key and 64-byte signatures let both signed A and DNSKEY
answers fit over UDP, even with a 512-byte budget. The verifier authenticates
the DNSKEY against the local SHA-256 DS, checks signature times, verifies both
RRsets, and rejects tampering, just as in the PQC environment. ECDSA is not
post-quantum secure. This baseline uses the lab's shared authoritative handler,
not CoreDNS's production `dnssec` plugin or a pre-signed zone.

For native ECDSA mode, with port 1054 free:

```sh
make keys-ecdsa
go run ./cmd/coredns -conf Corefile.ecdsa.local
# In another terminal:
make verify-ecdsa
```

Native ECDSA keys live in `keys/native-ecdsa/`, separate from all other keys.

### Upgrade an existing algorithm-253 demo

The private seed can stay the same, but changing the DNSKEY algorithm and
encoding changes its key tag and DS digest. Upgrade the public records before
starting the new server:

```sh
docker compose build
docker compose stop coredns
docker compose run --rm --no-deps keygen -private-dir /private -public-dir /public -migrate-from-253
make demo
```

Migration checks that **both** old public records match the existing private
key and zone before changing either file. It preserves the seed and saves the
old records as `dnskey.zone.algorithm253.bak` and
`trust-anchor.ds.algorithm253.bak`. It is safe to repeat after migration.
Unrelated anchors are refused, not replaced. Any host copies of the Compose
trust anchor must be copied again using the command below.

For existing native-mode keys, run this once before `make keys`:

```sh
go run ./cmd/keygen -private-dir keys/native/private -public-dir keys/native/public -migrate-from-253
```

## See UDP → TCP fallback with dig

```sh
# Keep the truncated UDP response instead of retrying.
dig @127.0.0.1 -p 1053 www.pqc.test A +dnssec +bufsize=1232 +ignore

# Normal retry: dig prints "Truncated, retrying in TCP mode".
dig @127.0.0.1 -p 1053 www.pqc.test A +dnssec +bufsize=1232

# A DNSKEY plus its RRSIG is larger still.
dig @127.0.0.1 -p 1053 pqc.test DNSKEY +dnssec +tcp

# Without DO, this small A response fits over UDP and has no RRSIG.
dig @127.0.0.1 -p 1053 www.pqc.test A +nodnssec
```

ML-DSA-44's raw public key is **1,312 bytes** and its signature **2,420 bytes**.
They are encoded directly, without an algorithm-253 identifier prefix. A signed
answer therefore exceeds the conservative **1,232-byte EDNS UDP budget**. Some larger
UDP datagrams are technically possible; the cap avoids relying on IP
fragmentation. TCP carries the full DNS message with standard DNS framing.

The server respects a smaller client budget (512 bytes without EDNS), never
exceeds its configured cap even when the client advertises 4096, and returns
`TC=1` without partial RRsets when the answer would be too large.

## Trust and signing

```text
keygen (OS entropy)
  ├── signing_keys volume: private 32-byte seed → CoreDNS only
  └── trust_anchors volume: DNSKEY + SHA-256 DS → verifier only

verifier --UDP/DO--> CoreDNS --TC=1--> verifier
verifier ----TCP---> CoreDNS --DNSKEY/RRSIG--> verifier
  1. Match DNSKEY to the local DS, including its digest, not just key tag.
  2. Verify the DNSKEY RRset's self-signature using the authenticated key.
  3. Fetch and verify the requested data RRset, checking signature times.
```

The DS is provisioned locally, **not fetched over the same DNS connection**.
A self-signed key fetched from an untrusted server would not establish trust.
This is a single-zone trust anchor, not a delegation chain from the public root.

DNSKEY Public Key contains exactly **1,312 raw bytes**, and RRSIG Signature
contains exactly **2,420 raw bytes**. DNSKEY, RRSIG, and DS all use algorithm
**18**. There is no private-algorithm domain-name prefix. `.test` remains the
reserved domain used for the isolated demo zone.

Signatures cover the canonical RRSIG metadata followed by canonical, sorted
RRset wire bytes (RFC 4034). CIRCL uses pure ML-DSA-44 with an empty context and
randomized signing; there is no extra external prehash. This is the FIPS 204
ML-DSA implementation, not CIRCL's older Dilithium package.

## Demo zone and limits

| Owner | Types |
| --- | --- |
| `pqc.test.` | DNSKEY, SOA, NS |
| `ns.pqc.test.` | A (`192.0.2.53`) |
| `www.pqc.test.` | A (`192.0.2.44`) |

The documentation-range IPs are answer data; they are not upstream resolvers.
Set DO (`+dnssec`) to request RRSIGs. DNSKEY itself is available without DO.
The authoritative server never asserts AD; the custom client verifies locally.

Scope is **positive signed answers**. There is no recursion, delegation-chain
validation, NSEC/NSEC3 authenticated denial, wildcard expansion, key rollover,
AXFR, or production key management. Unsupported names/types (including ANY and
direct RRSIG queries) return REFUSED rather than insecure NXDOMAIN/NODATA.
Signing is online per request, suitable for a small lab, not a public service.
The Compose ports bind only to localhost; keep them that way.

## Other verification queries

Overriding a Compose command replaces its defaults, so include the server and
trust-anchor flags:

```sh
docker compose run --rm verifier -server coredns:1053 -trust-anchor /trust/trust-anchor.ds -name pqc.test. -type SOA -tamper
docker compose run --rm verifier -server coredns:1053 -trust-anchor /trust/trust-anchor.ds -udp-size 512
```

To use the host Go verifier against the Compose server, copy **only the public
anchor** from this project's local keygen container:

```sh
mkdir -p keys/public
docker compose cp keygen:/public/trust-anchor.ds keys/public/trust-anchor.ds
go run ./cmd/verify -server 127.0.0.1:1053 -tamper
```

Do not run `make keys` for this mode: it generates a separate host key, which
will not match the Compose server. For a separate native-Go run:

```sh
make down  # free port 1053 first; Compose keys are preserved
make keys
go run ./cmd/coredns -conf Corefile.local
# In another terminal:
make verify
```

Native mode uses `keys/native/`, separate from the Compose anchor copy in
`keys/public/`. `Corefile.local` binds only to `127.0.0.1` and uses the
host-generated seed. Host keys are gitignored and
excluded from Docker builds. Neither host nor Compose keys are rotated on
ordinary restarts.

## Tests and files

```sh
make test    # full suite with the race detector
make vet
```

### Benchmarks with simulated network latency

```sh
make bench          # native Go; 1 second per case, 3 repetitions, GOMAXPROCS=1
make bench-docker   # same suite in OrbStack's Linux/arm64 VM
make bench BENCH_TIME=100ms BENCH_COUNT=1  # quick smoke run
```

`benchmarks/` compares both algorithms at **0, 5, 20, and 50 ms RTT** using live
UDP/TCP sockets on ephemeral loopback ports. Each DNS exchange adds one RTT;
the first read on each fresh TCP connection adds one synthetic handshake RTT.
Thus UDP-only answers cost one modeled RTT, while UDP → TCP retry costs three.
These are controlled application-level delays, not kernel network emulation.
The suite does not require running Compose DNS services, modify their network,
or use their provisioned keys; it creates isolated servers and temporary keys.

Scenarios cover unsigned A (control), signed A with an already authenticated
key, DNSKEY authentication, and a cold DNSKEY + A validation. All signed answers
are actually verified. Separate crypto benchmarks measure DNSSEC Sign/Verify
APIs, including canonicalization and encoding, without network latency.
`ns/op` is sequential wall time, not parallel server throughput. Custom metrics
report actual received DNS payload bytes (including TC replies), DNS exchanges,
TCP fallbacks, and modeled RTT counts. Bytes exclude queries, TCP framing, and
IP/transport headers. `B/op` is Go allocation data, not network bytes.

See [the benchmark report](benchmarks/REPORT.md) and
[`benchmarks/results/`](benchmarks/results/) for measured results and commands.

### Network emulation: real delay and packet loss

```sh
make netem-smoke    # 2 configs x 2 delays x 2 loss rates x 20 queries; a few minutes
make netem-matrix   # delay 0/10/50/100 ms x loss 0/1/5/10 %, 200 queries per cell
make netem-matrix CONFIGS=mldsa44 DELAYS="0 50" LOSSES="0 5" COUNT=100
make down
```

The matrix measures the real CoreDNS containers over the Compose bridge
network (MTU 1500) instead of in-process sleeps. For each configuration
(`ecdsa`, `mldsa44`), one-way delay, and loss rate, `scripts/run_matrix.sh`:

1. **Impairs both directions** with tc netem. `scripts/shape.sh` redirects an
   endpoint's inbound IPv4 traffic through an `ifb` device and applies
   `delay d loss p` there, on the client (`netbench`) and on the server (a
   `netem-*` sidecar in the CoreDNS container's network namespace). Each
   direction gets delay *d* and independent loss *p*, so RTT = 2*d*. Shaping
   inbound rather than outbound traffic keeps losses visible: the client
   capture records every packet as sent, so a retransmission shows up as a
   duplicate.
2. **Turns off TSO, GSO, and GRO** on both container interfaces and on their
   host-side veth peers in the Docker VM. Otherwise GRO merges a multi-segment
   answer in transit, netem drops it as one packet, and the capture records one
   frame.
3. **Captures** the client's DNS packets with tcpdump (headers only), pings the
   server for the shaped ICMP RTT, and records CoreDNS CPU time (summed over
   `/proc/1/task/*/schedstat` through the sidecar's shared PID namespace) and
   memory.
4. **Runs `cmd/bench`**, which authenticates the DNSKEY against the pinned DS
   once, then sends sequential queries (A and DNSKEY, alternating) with a 1 s
   UDP timeout x 3 tries and a 5 s TCP fallback timeout, and verifies every
   answer. Every query becomes a CSV row, including timeouts and failures.
5. **Summarizes** with `cmd/netsummary`, which matches packets to queries by
   client port and time, counts packets, wire bytes, and TCP retransmissions
   per query, and writes `summary.csv` and `summary.md`: response sizes (RQ1),
   latency against the round-trip model, latency and success under loss (RQ2),
   the packet-loss model P = 1 - (1 - p)^n, and netem calibration.

Results go to `benchmarks/results/netem/<run-id>/`, one directory per cell
(`queries.csv`, `query_packets.csv`, `meta.json`, `ping.txt`,
`server-cpu.txt`, `server-mem.txt`, `tc-*.txt`) plus `environment.txt` and
the two summaries. Raw `capture.pcap` files are gitignored.

**Figures.** `make plots` (R with ggplot2, dplyr, tidyr, readr, scales and
jsonlite) draws the newest run into `<run-id>/figures/`; `make plots
RUN=benchmarks/results/netem/<run-id>` picks another. Each figure comes as a
vector PDF for LaTeX and a 300 dpi PNG, sized for IEEE columns (3.5 or
7.16 in), and `figures/data/` holds the numbers plotted in each one as CSV:

| Figure | Shows |
| --- | --- |
| `fig1_size` | wire bytes and packets per lookup, no loss (RQ1) |
| `fig2_cpu` | CoreDNS and client CPU per query, back-to-back queries |
| `fig3_latency_model` | median latency vs nominal RTT, with T = k · RTT |
| `fig4_latency_loss` | median and p95 latency vs loss, one panel per RTT (RQ2) |
| `fig5_latency_ecdf` | share of lookups completed vs latency at 100 ms RTT |
| `fig6_loss_model` | lookups hit by loss vs P = 1 - (1 - p)^n, 95 % intervals |

**Testbed caveat.** Inside the OrbStack VM, timers fire 1-4 ms late and waking
a process adds more, so each emulated round trip takes a few milliseconds more
than 2*d*: at a nominal 50 ms RTT, about 55 ms for ICMP and 58 ms for a DNS
exchange. The summary therefore also reports the ICMP RTT and compares
ML-DSA-44 latency with the measured UDP exchange on the same path, not only
with 2*d*.

Tests exercise the two public boundaries: DNSSEC signing/verification and live
DNS transport. They cover wire round trips, tampering, substituted keys,
signature validity and metadata, canonicalization checked independently against
miekg/dns, UDP budgets, DO behavior, and complete signed answers after TCP retry.

- `plugin/pqc/`: custom authoritative plugin and Corefile setup.
- `pqc/`: algorithm-18 DNSKEY/RRSIG encoding, signing, verification, DS matching.
- `ecdsa/`: algorithm-13 DNSSEC using Go P-256 and miekg/dns.
- `benchmarks/`: crypto and live transport benchmarks with controlled latency.
- `client/`: explicit UDP-first/TCP-fallback client with UDP retry, and
  signed-RRset extraction.
- `cmd/coredns/`, `cmd/keygen/`, `cmd/verify/`: runnable Go tools.
- `cmd/bench/`, `cmd/netsummary/`, `scripts/`: network-emulation matrix
  (bench client, summary, netem shaping and orchestration).
- `analysis/plots.R`: report figures and their data for a matrix run.
- `compose.yaml`, `Dockerfile`, `Corefile`: OrbStack-compatible container demo.

References: [CIRCL](https://github.com/cloudflare/circl),
[CoreDNS external plugins](https://coredns.io/explugins/),
[IANA DNSSEC algorithm registry](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml),
[ML-DSA DNSSEC specification (work in progress)](https://www.ietf.org/archive/id/draft-westerbaan-dnssec-mldsa-03.html),
[RFC 4034](https://www.rfc-editor.org/rfc/rfc4034),
[RFC 4035](https://www.rfc-editor.org/rfc/rfc4035),
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

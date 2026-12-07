# Evaluating the Transport Impact of Large Post-Quantum DNSSEC Signatures

Group project for the course **Network and Information Systems Security** at
ISCTE – Instituto Universitário de Lisboa.

Post-quantum signature schemes such as ML-DSA-44 (FIPS 204) produce signatures
and public keys that are one to two orders of magnitude larger than the ECDSA
signatures used in DNSSEC today. Signed DNS responses therefore exceed the
1,232-byte EDNS(0) UDP payload recommendation and the typical Internet MTU,
and have to rely on IP fragmentation, truncation with TCP fallback, or
alternative transports. This project studies how these transports behave for
post-quantum DNSSEC.

## Authors

| Name            | Student no. |
|-----------------|-------------|
| Justin Kasper   | 145971      |
| Mert Duman      | 145872      |
| Efim Shchegolev | 144376      |
| Sezer Tetik     | 145873      |

## Research questions

- **RQ1:** How much do ML-DSA-44 signatures increase DNSSEC response sizes,
  packet sizes, and bandwidth consumption, and how often do they trigger
  truncation and TCP fallback, compared with an ECDSA baseline?
- **RQ2:** How do the end-to-end query latency and resource utilization of
  post-quantum DNSSEC with TCP fallback change as path latency and packet loss
  increase?
- **RQ3:** (Time permitting.) To what extent can ARRF or DNS over QUIC reduce
  the overhead identified in RQ1 and RQ2? Not measured in Part 2; left as
  future work.

## Results (Part 2)

The testbed in [`practical-part/`](practical-part/) runs CoreDNS with a custom
plugin that signs answers online with ML-DSA-44 (algorithm 18, Cloudflare
CIRCL) or ECDSA P-256 (algorithm 13). Both use the same zone, server code, and
1,232-byte UDP limit. A Go client authenticates the DNSKEY against a local DS
and verifies every answer. tc netem impairs both directions with one-way delay
0/10/50/100 ms and loss 0/1/5/10 %: 32 cells of 200 verified queries each,
6,400 lookups in total.

- **RQ1 – size.** Every signed ML-DSA-44 answer exceeded the UDP limit, came
  back truncated (TC=1), and was retried over TCP; no ECDSA answer was. Without
  loss, an ML-DSA-44 lookup took 14–16 packets and 3,560–4,980 wire bytes,
  versus 2 packets and 310–358 bytes for ECDSA (11.5–13.9× the bytes). CoreDNS
  used 489 µs of CPU per ML-DSA-44 query versus 51 µs, because it signs each
  answer twice, for UDP and for TCP.
- **RQ2 – latency.** Without loss, ML-DSA-44 latency follows T ≈ 3 · RTT and
  ECDSA T ≈ 1 · RTT: measured k = 2.93–3.02 against a UDP exchange on the same
  path, e.g. a 620.5 ms versus 207.9 ms median at 200 ms RTT.
- **RQ2 – loss.** An ML-DSA-44 lookup has 7–8 critical packets, an ECDSA
  lookup 2, and P = 1 − (1 − p)^n predicts the share of lookups hit by loss.
  At 10 % loss, 56 % of ML-DSA-44 lookups were hit (predicted 52–57 %), versus
  16–18.5 % for ECDSA (predicted 19 %). ML-DSA-44 medians at 100–200 ms RTT
  rose by 42–45 %; ECDSA medians did not move. At least 98 % of lookups
  succeeded in every cell.

Details and the in-process Go benchmarks are in the
[benchmark report](practical-part/benchmarks/REPORT.md); the full tables are in
the [run summary](practical-part/benchmarks/results/netem/20261204T193925Z/summary.md)
and the plots in
[`figures/`](practical-part/benchmarks/results/netem/20261204T193925Z/figures/).
The [video presentation](https://www.youtube.com/watch?v=RKEiQUwypyg) is on
YouTube; its slides are in
[`practical-part/docs/presentation.pdf`](practical-part/docs/presentation.pdf).

## Repository structure

```
.
├── README.md
├── theoretical-part/                     # Project – Part 1 (report)
│   ├── DNSSEC_Theoretical_Part_IEEE.tex  # report source (IEEE conference template)
│   ├── DNSSEC_Theoretical_Part_IEEE.pdf  # compiled report
│   ├── figures/                          # figures used in the report
│   ├── IEEEtran.cls                      # IEEE LaTeX class
│   └── IEEEtran_HOWTO.pdf                # IEEE template documentation
└── practical-part/                       # Project – Part 2 (testbed and measurements)
    ├── README.md                         # how to run the testbed and the benchmarks
    ├── plugin/pqc/, pqc/, ecdsa/         # CoreDNS plugin, ML-DSA-44 and ECDSA P-256 DNSSEC
    ├── client/, cmd/                     # DNS client, keygen, verifier, bench, netsummary
    ├── scripts/                          # tc netem shaping and the measurement matrix
    ├── benchmarks/                       # Go benchmarks, report, and measured results
    ├── analysis/                         # R script that draws the report figures
    ├── docs/                             # architecture diagram and presentation slides
    └── compose.yaml, Dockerfile          # OrbStack / Docker Compose testbed
```

See [`practical-part/README.md`](practical-part/README.md) for running the
testbed, the Go benchmarks, and the network-emulation matrix.

## Building the report

Requires a TeX distribution (e.g. TeX Live or MacTeX) with `latexmk`:

```sh
cd theoretical-part
latexmk -pdf DNSSEC_Theoretical_Part_IEEE.tex
latexmk -c   # optional: remove auxiliary files
```

## Report contents (Part 1)

1. **Introduction** – motivation, problem statement, research questions.
2. **Theoretical Foundations** – DNS and DNSSEC, classical and post-quantum
   signature algorithms, DNS message-size limits (EDNS(0), IP fragmentation,
   truncation and TCP fallback, response sizes, amplification), and transport
   mechanisms (TCP fallback, ARRF, DNS over QUIC), with a round-trip latency
   model.
3. **State of the Art and Related Work** – related work grouped by algorithm
   suitability, TCP fallback alternatives (TurboDNS, QBF, double signatures),
   application-layer fragmentation security, encrypted transports (DoQ), and
   signature-size reduction (MTL mode, differentiated KSK/ZSK), followed by a
   comparative synthesis and the research gap.
4. **Conclusions and Future Work** – summary of findings and the plan for the
   practical part.

.PHONY: up demo up-ecdsa demo-ecdsa down test vet keys keys-ecdsa verify verify-ecdsa bench bench-docker netem-up netem-matrix netem-smoke plots

BENCH_TIME ?= 1s
BENCH_COUNT ?= 3
BENCH_CPU ?= 1

up:
	docker compose up --build -d --wait coredns

demo: up
	docker compose run --rm verifier

up-ecdsa:
	docker compose --profile ecdsa up --build -d --wait coredns-ecdsa

demo-ecdsa: up-ecdsa
	docker compose --profile ecdsa run --rm verifier-ecdsa

down:
	docker compose --profile ecdsa --profile netem down

test:
	go test -race ./...

vet:
	go vet ./...

keys:
	go run ./cmd/keygen -private-dir keys/native/private -public-dir keys/native/public

keys-ecdsa:
	go run ./cmd/keygen -algorithm ecdsa -private-dir keys/native-ecdsa/private -public-dir keys/native-ecdsa/public

# Native mode has separate keys from the Compose volumes/public anchor copy.
verify:
	go run ./cmd/verify -trust-anchor keys/native/public/trust-anchor.ds -tamper

verify-ecdsa:
	go run ./cmd/verify -server 127.0.0.1:1054 -trust-anchor keys/native-ecdsa/public/trust-anchor.ds -tamper

bench:
	go test ./benchmarks -run='^$$' -bench=. -benchmem -benchtime=$(BENCH_TIME) -count=$(BENCH_COUNT) -cpu=$(BENCH_CPU)

bench-docker:
	docker compose run --rm --build benchmarks -benchtime=$(BENCH_TIME) -count=$(BENCH_COUNT) -cpu=$(BENCH_CPU)

# Network-emulation matrix against the live servers (scripts/run_matrix.sh).
# Override CONFIGS, DELAYS, LOSSES, COUNT, QTYPES, BENCH_FLAGS, or RUN_ID.
netem-up:
	docker compose --profile netem up -d --build --wait coredns coredns-ecdsa
	docker compose --profile netem up -d --build netbench netem-mldsa44 netem-ecdsa

netem-matrix:
	scripts/run_matrix.sh

netem-smoke:
	RUN_ID=smoke DELAYS="0 25" LOSSES="0 5" COUNT=20 scripts/run_matrix.sh

# Figures for a netem run: make plots [RUN=benchmarks/results/netem/<run-id>]
plots:
	Rscript analysis/plots.R $(RUN)

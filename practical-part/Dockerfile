FROM golang:1.26.6-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/coredns ./cmd/coredns
RUN CGO_ENABLED=0 go build -trimpath -o /out/keygen ./cmd/keygen
RUN CGO_ENABLED=0 go build -trimpath -o /out/verify ./cmd/verify
RUN CGO_ENABLED=0 go build -trimpath -o /tools/bench ./cmd/bench
RUN CGO_ENABLED=0 go build -trimpath -o /tools/netsummary ./cmd/netsummary

FROM build AS benchmarks
ENTRYPOINT ["go", "test", "./benchmarks", "-run=^$", "-bench=.", "-benchmem"]

# Network shaper: joins a container's network namespace and runs tc netem.
FROM alpine:3.22 AS netem
RUN apk add --no-cache iproute2-tc ethtool
COPY scripts/shape.sh /usr/local/bin/shape
ENTRYPOINT ["sleep", "infinity"]

# Measurement client: shaper plus bench client, packet capture, and summary.
FROM netem AS netbench
RUN apk add --no-cache tcpdump
COPY --from=build /tools/ /usr/local/bin/

FROM scratch
COPY --from=build /out/ /usr/local/bin/
COPY Corefile /Corefile
EXPOSE 1053/udp 1053/tcp
ENTRYPOINT ["/usr/local/bin/coredns"]
CMD ["-conf", "/Corefile"]

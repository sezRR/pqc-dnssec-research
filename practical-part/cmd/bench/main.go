// Command bench measures DNSSEC lookups against a live authoritative server
// over a real network path, typically one impaired with tc netem by
// scripts/run_matrix.sh. It authenticates the zone's DNSKEY against a pinned
// DS once, then sends sequential queries with UDP retry and TCP fallback and
// cryptographically verifies every answer. Each query becomes one CSV row,
// including failed ones, so loss never silently removes slow samples.
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"coredns-pqc/client"
	"coredns-pqc/internal/dnssec"
	"github.com/miekg/dns"
)

var header = []string{
	"query_id", "config", "qtype", "delay_ms", "loss_pct",
	"start_unix_ns", "end_unix_ns", "outcome", "error",
	"latency_ms", "udp_ms", "tcp_ms", "udp_attempts", "tcp_fallback",
	"udp_bytes", "tcp_bytes", "verify_us", "udp_ports", "tcp_port",
}

// Outcomes recorded per query.
const (
	outcomeOK         = "ok"
	outcomeTimeout    = "timeout"     // all UDP tries, or the TCP fallback, timed out
	outcomeError      = "error"       // other transport or response error
	outcomeVerifyFail = "verify_fail" // answer arrived but did not validate
)

type config struct {
	label      string
	server     string
	zone       string
	qtypes     []uint16
	udpSize    uint16
	opts       client.Options
	delayMS    float64
	lossPct    float64
	count      int
	warmup     int
	anchorPath string
}

type meta struct {
	Config         string    `json:"config"`
	Server         string    `json:"server"`
	Zone           string    `json:"zone"`
	QTypes         []string  `json:"qtypes"`
	Count          int       `json:"count"`
	Warmup         int       `json:"warmup"`
	DelayMS        float64   `json:"delay_ms"`
	LossPct        float64   `json:"loss_pct"`
	UDPSize        uint16    `json:"udp_size"`
	UDPTimeoutMS   float64   `json:"udp_timeout_ms"`
	UDPTries       int       `json:"udp_tries"`
	TCPTimeoutMS   float64   `json:"tcp_timeout_ms"`
	Algorithm      uint8     `json:"dnskey_algorithm"`
	KeyTag         uint16    `json:"dnskey_key_tag"`
	KeyAttempts    int       `json:"key_auth_attempts"`
	Started        time.Time `json:"started"`
	Finished       time.Time `json:"finished"`
	OK             int       `json:"ok"`
	ClientUserNS   int64     `json:"client_cpu_user_ns"`
	ClientSystemNS int64     `json:"client_cpu_system_ns"`
	ClientMaxRSS   int64     `json:"client_maxrss_kb"` // Linux reports KiB
	GoVersion      string    `json:"go_version"`
}

func main() {
	var c config
	flag.StringVar(&c.label, "config", "mldsa44", "configuration label written to every row (e.g. ecdsa, mldsa44)")
	flag.StringVar(&c.server, "server", "coredns:1053", "authoritative server host:port; resolved once at start")
	flag.StringVar(&c.zone, "zone", "pqc.test.", "signed zone")
	flag.StringVar(&c.anchorPath, "trust-anchor", "/trust/mldsa44/trust-anchor.ds", "DS record pinned as trust anchor")
	qtypes := flag.String("qtypes", "A,DNSKEY", "comma-separated query types, cycled in order (A, NS, SOA, DNSKEY)")
	flag.IntVar(&c.count, "count", 200, "measured queries")
	flag.IntVar(&c.warmup, "warmup", 3, "unrecorded queries sent before measuring")
	udpSize := flag.Uint("udp-size", 1232, "advertised EDNS UDP size (512..65535)")
	flag.DurationVar(&c.opts.UDPTimeout, "udp-timeout", time.Second, "timeout per UDP attempt")
	flag.IntVar(&c.opts.UDPTries, "udp-tries", 3, "UDP attempts before giving up")
	flag.DurationVar(&c.opts.TCPTimeout, "tcp-timeout", 5*time.Second, "timeout for the whole TCP fallback, including the handshake")
	flag.Float64Var(&c.delayMS, "delay", 0, "configured one-way delay in ms (label only; netem applies it)")
	flag.Float64Var(&c.lossPct, "loss", 0, "configured per-direction loss in % (label only; netem applies it)")
	outFile := flag.String("out", "results/queries.csv", "output CSV file")
	metaFile := flag.String("meta", "", "optional JSON file for run metadata and client CPU usage")
	flag.Parse()
	log.SetFlags(0)

	if *udpSize < 512 || *udpSize > 65535 {
		log.Fatal("udp-size must be in 512..65535")
	}
	c.udpSize = uint16(*udpSize)
	c.zone = dns.Fqdn(c.zone)
	for _, name := range strings.Split(*qtypes, ",") {
		kind, ok := dns.StringToType[strings.ToUpper(strings.TrimSpace(name))]
		if !ok || !slices.Contains([]uint16{dns.TypeA, dns.TypeNS, dns.TypeSOA, dns.TypeDNSKEY}, kind) {
			log.Fatalf("unsupported query type %q", name)
		}
		c.qtypes = append(c.qtypes, kind)
	}
	if c.count < 1 || c.opts.UDPTries < 1 {
		log.Fatal("count and udp-tries must be positive")
	}
	if err := run(c, *outFile, *metaFile); err != nil {
		log.Fatal(err)
	}
}

func run(c config, outFile, metaFile string) error {
	ctx := context.Background()
	// Resolve once: per-query name lookups would add Docker DNS latency.
	host, port, err := net.SplitHostPort(c.server)
	if err != nil {
		return err
	}
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("resolve %s: %v", host, err)
	}
	c.server = net.JoinHostPort(addrs[0], port)

	anchor, err := readAnchor(c.anchorPath)
	if err != nil {
		return err
	}
	if dns.CanonicalName(anchor.Hdr.Name) != dns.CanonicalName(c.zone) {
		return fmt.Errorf("trust anchor is for %s, not %s", anchor.Hdr.Name, c.zone)
	}
	// Authenticate the key outside the measurement. Under heavy loss a
	// single lookup can fail, so allow a few attempts.
	var key *dns.DNSKEY
	attempts := 0
	for attempts < 10 && key == nil {
		attempts++
		var r *client.Result
		r, err = c.exchange(ctx, c.zone, dns.TypeDNSKEY)
		if err == nil {
			key, err = authenticate(r.Message, anchor)
		}
	}
	if key == nil {
		return fmt.Errorf("authenticate DNSKEY after %d attempts: %w", attempts, err)
	}

	for i := range c.warmup {
		kind := c.qtypes[i%len(c.qtypes)]
		c.exchange(ctx, c.name(kind), kind) // results deliberately ignored
	}

	if err := os.MkdirAll(filepath.Dir(outFile), 0o755); err != nil {
		return err
	}
	file, err := os.Create(outFile)
	if err != nil {
		return err
	}
	defer file.Close()
	writer := csv.NewWriter(file)
	if err := writer.Write(header); err != nil {
		return err
	}

	m := meta{
		Config: c.label, Server: c.server, Zone: c.zone, Count: c.count, Warmup: c.warmup,
		DelayMS: c.delayMS, LossPct: c.lossPct, UDPSize: c.udpSize,
		UDPTimeoutMS: ms(c.opts.UDPTimeout), UDPTries: c.opts.UDPTries, TCPTimeoutMS: ms(c.opts.TCPTimeout),
		Algorithm: key.Algorithm, KeyTag: key.KeyTag(), KeyAttempts: attempts, GoVersion: runtime.Version(),
	}
	for _, kind := range c.qtypes {
		m.QTypes = append(m.QTypes, dns.TypeToString[kind])
	}
	before := usage()
	m.Started = time.Now().UTC()
	var fallbacks int
	var latencies []float64
	for i := range c.count {
		kind := c.qtypes[i%len(c.qtypes)]
		name := c.name(kind)
		start := time.Now()
		r, err := c.exchange(ctx, name, kind)
		end := time.Now()
		outcome, verifyTime := outcomeOK, time.Duration(0)
		if err != nil {
			outcome = outcomeError
			if client.IsTimeout(err) {
				outcome = outcomeTimeout
			}
		} else {
			verifyStart := time.Now()
			err = verifyAnswer(r.Message, name, kind, key, anchor)
			verifyTime = time.Since(verifyStart)
			if err != nil {
				outcome = outcomeVerifyFail
			}
		}
		if outcome == outcomeOK {
			m.OK++
			latencies = append(latencies, ms(end.Sub(start)))
		}
		if r.UsedTCP {
			fallbacks++
		}
		errText := ""
		if err != nil {
			errText = err.Error()
		}
		tcpBytes := 0 // WireBytes stays 0 unless the TCP answer arrived
		if r.UsedTCP {
			tcpBytes = r.WireBytes
		}
		ports := make([]string, len(r.UDPPorts))
		for j, p := range r.UDPPorts {
			ports[j] = strconv.Itoa(p)
		}
		if err := writer.Write([]string{
			strconv.Itoa(i + 1), c.label, dns.TypeToString[kind],
			fmtFloat(c.delayMS), fmtFloat(c.lossPct),
			strconv.FormatInt(start.UnixNano(), 10), strconv.FormatInt(end.UnixNano(), 10),
			outcome, errText,
			fmt.Sprintf("%.3f", ms(end.Sub(start))), fmt.Sprintf("%.3f", ms(r.UDPTime)), fmt.Sprintf("%.3f", ms(r.TCPTime)),
			strconv.Itoa(r.UDPAttempts), strconv.FormatBool(r.UsedTCP),
			strconv.Itoa(r.UDPBytes), strconv.Itoa(tcpBytes),
			strconv.FormatInt(verifyTime.Microseconds(), 10),
			strings.Join(ports, ";"), strconv.Itoa(r.TCPPort),
		}); err != nil {
			return err
		}
	}
	m.Finished = time.Now().UTC()
	after := usage()
	m.ClientUserNS = after.Utime.Nano() - before.Utime.Nano()
	m.ClientSystemNS = after.Stime.Nano() - before.Stime.Nano()
	m.ClientMaxRSS = int64(after.Maxrss)
	writer.Flush()
	if err := writer.Error(); err != nil {
		return err
	}
	if metaFile != "" {
		data, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(metaFile, append(data, '\n'), 0o644); err != nil {
			return err
		}
	}
	slices.Sort(latencies)
	median := 0.0
	if len(latencies) > 0 {
		median = latencies[(len(latencies)-1)/2]
	}
	fmt.Printf("%s delay=%sms loss=%s%%: ok %d/%d, TCP fallback %d, median %.1f ms -> %s\n",
		c.label, fmtFloat(c.delayMS), fmtFloat(c.lossPct), m.OK, c.count, fallbacks, median, outFile)
	return nil
}

func (c config) name(kind uint16) string {
	if kind == dns.TypeA {
		return "www." + c.zone
	}
	return c.zone
}

func (c config) exchange(ctx context.Context, name string, kind uint16) (*client.Result, error) {
	q := new(dns.Msg)
	q.SetQuestion(name, kind)
	q.RecursionDesired = false
	q.SetEdns0(c.udpSize, true)
	return client.ExchangeWith(ctx, c.server, q, c.opts)
}

func readAnchor(path string) (*dns.DS, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trust anchor: %w", err)
	}
	rr, err := dns.NewRR(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("parse trust anchor: %w", err)
	}
	anchor, ok := rr.(*dns.DS)
	if !ok {
		return nil, errors.New("trust anchor must be a DS record")
	}
	return anchor, nil
}

// authenticate returns the DNSKEY that matches the DS and self-signs its RRset.
func authenticate(message *dns.Msg, anchor *dns.DS) (*dns.DNSKEY, error) {
	keys, sig, err := client.RRSet(message, anchor.Hdr.Name, dns.TypeDNSKEY)
	if err != nil {
		return nil, err
	}
	for _, rr := range keys {
		key := rr.(*dns.DNSKEY)
		if dnssec.MatchDS(key, anchor) == nil {
			if err := dnssec.Verify(key, sig, keys, time.Now()); err != nil {
				return nil, fmt.Errorf("DNSKEY RRset: %w", err)
			}
			return key, nil
		}
	}
	return nil, errors.New("no DNSKEY matches the pinned DS")
}

// verifyAnswer validates one answer. A DNSKEY answer is re-authenticated
// against the DS (a cold validation); other types use the cached key.
func verifyAnswer(message *dns.Msg, name string, kind uint16, key *dns.DNSKEY, anchor *dns.DS) error {
	if !message.Authoritative || message.AuthenticatedData {
		return errors.New("expected an authoritative answer without AD")
	}
	if kind == dns.TypeDNSKEY {
		got, err := authenticate(message, anchor)
		if err == nil && got.KeyTag() != key.KeyTag() {
			err = errors.New("DNSKEY changed during the run")
		}
		return err
	}
	rrset, sig, err := client.RRSet(message, name, kind)
	if err != nil {
		return err
	}
	return dnssec.Verify(key, sig, rrset, time.Now())
}

func usage() syscall.Rusage {
	var u syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return u
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func fmtFloat(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

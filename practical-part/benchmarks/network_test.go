package benchmarks

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"coredns-pqc/client"
	"coredns-pqc/internal/dnssec"
	"github.com/miekg/dns"
)

type networkStats struct {
	queries    atomic.Int64
	handshakes atomic.Int64
}

// Delay the first read once per accepted connection to charge a synthetic TCP
// handshake RTT. The real loopback SYN/SYN-ACK is NOT delayed by this model.
type handshakeConn struct {
	net.Conn
	once  sync.Once
	rtt   time.Duration
	stats *networkStats
}

func (c *handshakeConn) Read(p []byte) (int, error) {
	c.once.Do(func() {
		c.stats.handshakes.Add(1)
		time.Sleep(c.rtt)
	})
	return c.Conn.Read(p)
}

type latencyListener struct {
	net.Listener
	rtt   time.Duration
	stats *networkStats
}

func (l *latencyListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &handshakeConn{Conn: conn, rtt: l.rtt, stats: l.stats}, nil
}

func startServer(tb testing.TB, f *fixture, rtt time.Duration) (string, *networkStats) {
	tb.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		tcp.Close()
		tb.Fatal(err)
	}
	stats := new(networkStats)
	serve := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		stats.queries.Add(1)
		// One RTT represents outbound question + inbound answer propagation.
		// Applying it before the shared handler leaves real signing/IO in timing.
		time.Sleep(rtt)
		if code, err := f.handler.ServeDNS(context.Background(), w, r); err != nil {
			tb.Errorf("ServeDNS: %v", err)
		} else if code != dns.RcodeSuccess {
			tb.Errorf("unexpected handler status %d", code)
		}
	})
	for _, server := range []*dns.Server{
		{Listener: &latencyListener{Listener: tcp, rtt: rtt, stats: stats}, Handler: serve},
		{PacketConn: udp, Handler: serve},
	} {
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		tb.Cleanup(func() {
			if err := server.Shutdown(); err != nil {
				tb.Error(err)
			}
		})
		go func() {
			if err := server.ActivateAndServe(); err != nil {
				tb.Errorf("DNS server: %v", err)
			}
		}()
		select {
		case <-ready:
		case <-time.After(5 * time.Second):
			tb.Fatal("DNS server did not start")
		}
	}
	return tcp.Addr().String(), stats
}

type measurements struct {
	responseBytes int // received DNS payloads, including truncated UDP responses
	exchanges     int // UDP + TCP DNS request/response exchanges
	fallbacks     int
}

func (m *measurements) add(r *client.Result) {
	m.responseBytes += r.UDPBytes
	m.exchanges++
	if r.UsedTCP {
		m.responseBytes += r.WireBytes
		m.exchanges++
		m.fallbacks++
	}
}

// runLookup uses the real UDP-first client and verifies every signed answer.
// Cold performs DNSKEY/DS/self-signature validation, then a signed A lookup.
func runLookup(ctx context.Context, server string, f *fixture, scenario string) (measurements, error) {
	var m measurements
	trusted := f.key
	query := func(name string, kind uint16, do bool) (*dns.Msg, error) {
		q := new(dns.Msg)
		q.SetQuestion(name, kind)
		q.RecursionDesired = false
		q.SetEdns0(1232, do)
		r, err := client.Exchange(ctx, server, q)
		if err != nil {
			return nil, err
		}
		if !r.Message.Authoritative || r.Message.AuthenticatedData {
			return nil, fmt.Errorf("expected authoritative answer without AD")
		}
		m.add(r)
		return r.Message, nil
	}
	if scenario == "DNSKEY" || scenario == "Cold" {
		message, err := query(zone, dns.TypeDNSKEY, true)
		if err != nil {
			return m, err
		}
		rrset, sig, err := client.RRSet(message, zone, dns.TypeDNSKEY)
		if err != nil {
			return m, err
		}
		trusted = nil
		for _, rr := range rrset {
			key := rr.(*dns.DNSKEY)
			if dnssec.MatchDS(key, f.anchor) == nil {
				trusted = key
				break
			}
		}
		if trusted == nil {
			return m, fmt.Errorf("DNSKEY does not match pinned DS")
		}
		if err := dnssec.Verify(trusted, sig, rrset, time.Now()); err != nil {
			return m, err
		}
		if scenario == "DNSKEY" {
			return m, nil
		}
	}
	message, err := query("www."+zone, dns.TypeA, scenario != "UnsignedA")
	if err != nil {
		return m, err
	}
	if scenario == "UnsignedA" {
		if len(message.Answer) != 1 || message.Answer[0].Header().Rrtype != dns.TypeA {
			return m, fmt.Errorf("expected a single unsigned A answer")
		}
		return m, nil
	}
	rrset, sig, err := client.RRSet(message, "www."+zone, dns.TypeA)
	if err != nil {
		return m, err
	}
	return m, dnssec.Verify(trusted, sig, rrset, time.Now())
}

// BenchmarkLookup measures sequential wall time, not parallel server capacity.
// Fresh TCP connections cost: UDP RTT + TCP handshake RTT + TCP DNS RTT.
func BenchmarkLookup(b *testing.B) {
	for _, algorithm := range algorithms {
		b.Run(algorithm, func(b *testing.B) {
			for _, rtt := range []time.Duration{0, 5 * time.Millisecond, 20 * time.Millisecond, 50 * time.Millisecond} {
				b.Run(fmt.Sprintf("RTT_%dms", rtt.Milliseconds()), func(b *testing.B) {
					for _, scenario := range []string{"UnsignedA", "A", "DNSKEY", "Cold"} {
						b.Run(scenario, func(b *testing.B) {
							f := newFixture(b, algorithm)
							server, _ := startServer(b, f, rtt)
							ctx := context.Background()
							m, err := runLookup(ctx, server, f, scenario)
							if err != nil {
								b.Fatal(err)
							}
							b.ReportAllocs()
							for b.Loop() {
								if _, err := runLookup(ctx, server, f, scenario); err != nil {
									b.Fatal(err)
								}
							}
							b.ReportMetric(float64(m.responseBytes), "response-B/op")
							b.ReportMetric(float64(m.exchanges), "exchanges/op")
							b.ReportMetric(float64(m.fallbacks), "TCP-fallbacks/op")
							b.ReportMetric(float64(m.exchanges+m.fallbacks), "modeled-RTTs/op")
						})
					}
				})
			}
		})
	}
}

func TestLatencyModelAndVerifiedTransports(t *testing.T) {
	for _, algorithm := range algorithms {
		for _, scenario := range []string{"UnsignedA", "A", "DNSKEY", "Cold"} {
			t.Run(algorithm+"/"+scenario, func(t *testing.T) {
				f := newFixture(t, algorithm)
				rtt := 3 * time.Millisecond
				server, stats := startServer(t, f, rtt)
				start := time.Now()
				m, err := runLookup(context.Background(), server, f, scenario)
				if err != nil {
					t.Fatal(err)
				}
				elapsed := time.Since(start)
				lookups, fallbacks := 1, 0
				if scenario == "Cold" {
					lookups = 2
				}
				if algorithm == "MLDSA44" && scenario != "UnsignedA" {
					fallbacks = lookups
				}
				if m.fallbacks != fallbacks || m.exchanges != lookups+fallbacks {
					t.Fatalf("wrong transport path: %+v", m)
				}
				if stats.queries.Load() != int64(m.exchanges) || stats.handshakes.Load() != int64(fallbacks) {
					t.Fatal("modeled RTT counts differ from observed server activity")
				}
				if minimum := time.Duration(m.exchanges+m.fallbacks) * rtt; elapsed < minimum {
					t.Fatalf("elapsed %v is less than modeled propagation %v", elapsed, minimum)
				}
				if m.responseBytes <= 0 {
					t.Fatal("missing wire-byte measurements")
				}
			})
		}
	}
}

func TestTCPHandshakeDelayChargedOncePerConnection(t *testing.T) {
	f := newFixture(t, "ECDSAP256SHA256")
	server, stats := startServer(t, f, time.Millisecond)
	transport := &dns.Client{Net: "tcp", Timeout: time.Second}
	conn, err := transport.Dial(server)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	q := new(dns.Msg)
	q.SetQuestion("www."+zone, dns.TypeA)
	for range 2 {
		if _, _, err := transport.ExchangeWithConn(q, conn); err != nil {
			t.Fatal(err)
		}
	}
	if stats.queries.Load() != 2 || stats.handshakes.Load() != 1 {
		t.Fatal("handshake delay must be charged once, not once per DNS request")
	}
}

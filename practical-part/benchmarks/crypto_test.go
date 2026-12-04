package benchmarks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"testing"
	"time"

	ecdsadns "coredns-pqc/ecdsa"
	"coredns-pqc/internal/dnssec"
	pqcplugin "coredns-pqc/plugin/pqc"
	"coredns-pqc/pqc"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/miekg/dns"
)

const zone = "pqc.test."

var algorithms = []string{"MLDSA44", "ECDSAP256SHA256"}

type fixture struct {
	key     *dns.DNSKEY
	anchor  *dns.DS
	handler *pqcplugin.Handler
	sign    func([]dns.RR, time.Time) (*dns.RRSIG, error)
}

func newFixture(tb testing.TB, algorithm string) *fixture {
	tb.Helper()
	f := new(fixture)
	var err error
	switch algorithm {
	case "MLDSA44":
		public, private, keyErr := mldsa44.GenerateKey(nil)
		if keyErr != nil {
			tb.Fatal(keyErr)
		}
		f.key = pqc.DNSKEY(zone, public)
		f.handler, err = pqcplugin.New(zone, private, 1232)
		f.sign = func(rrset []dns.RR, now time.Time) (*dns.RRSIG, error) { return pqc.Sign(private, f.key, rrset, now) }
	case "ECDSAP256SHA256":
		private, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if keyErr != nil {
			tb.Fatal(keyErr)
		}
		f.key = ecdsadns.DNSKEY(zone, private)
		f.handler, err = pqcplugin.NewECDSA(zone, private, 1232)
		f.sign = func(rrset []dns.RR, now time.Time) (*dns.RRSIG, error) {
			return ecdsadns.Sign(private, f.key, rrset, now)
		}
	default:
		tb.Fatalf("unknown algorithm %q", algorithm)
	}
	if err != nil {
		tb.Fatal(err)
	}
	f.anchor = f.key.ToDS(dns.SHA256)
	// Model an already authenticated key for cached-key A benchmarks.
	if err := dnssec.MatchDS(f.key, f.anchor); err != nil {
		tb.Fatal(err)
	}
	sig, err := f.sign([]dns.RR{f.key}, time.Now())
	if err != nil {
		tb.Fatal(err)
	}
	if err := dnssec.Verify(f.key, sig, []dns.RR{f.key}, time.Now()); err != nil {
		tb.Fatal(err)
	}
	return f
}

func aRRSet() []dns.RR {
	return []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: "www." + zone, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.ParseIP("192.0.2.44"),
	}}
}

// BenchmarkCrypto measures the complete DNSSEC Sign/Verify API, including
// encoding, metadata checks, and canonicalization; it is not a primitive-only test.
func BenchmarkCrypto(b *testing.B) {
	for _, algorithm := range algorithms {
		b.Run(algorithm, func(b *testing.B) {
			for _, kind := range []string{"A", "DNSKEY"} {
				b.Run(kind, func(b *testing.B) {
					f := newFixture(b, algorithm)
					rrset := aRRSet()
					if kind == "DNSKEY" {
						rrset = []dns.RR{f.key}
					}
					now := time.Now()
					sig, err := f.sign(rrset, now)
					if err != nil {
						b.Fatal(err)
					}
					b.Run("Sign", func(b *testing.B) {
						b.ReportAllocs()
						for b.Loop() {
							if _, err := f.sign(rrset, now); err != nil {
								b.Fatal(err)
							}
						}
					})
					b.Run("Verify", func(b *testing.B) {
						b.ReportAllocs()
						for b.Loop() {
							if err := dnssec.Verify(f.key, sig, rrset, now); err != nil {
								b.Fatal(err)
							}
						}
					})
				})
			}
		})
	}
}

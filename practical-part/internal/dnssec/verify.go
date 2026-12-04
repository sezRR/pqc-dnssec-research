// Package dnssec dispatches verification for the two algorithms in the lab.
package dnssec

import (
	"fmt"
	"time"

	"coredns-pqc/ecdsa"
	"coredns-pqc/pqc"
	"github.com/miekg/dns"
)

func MatchDS(key *dns.DNSKEY, anchor *dns.DS) error {
	if key != nil {
		switch key.Algorithm {
		case pqc.Algorithm:
			return pqc.MatchDS(key, anchor)
		case ecdsa.Algorithm:
			return ecdsa.MatchDS(key, anchor)
		}
	}
	return fmt.Errorf("unsupported DNSKEY algorithm")
}

func Verify(key *dns.DNSKEY, sig *dns.RRSIG, rrset []dns.RR, now time.Time) error {
	if key != nil {
		switch key.Algorithm {
		case pqc.Algorithm:
			return pqc.Verify(key, sig, rrset, now)
		case ecdsa.Algorithm:
			return ecdsa.Verify(key, sig, rrset, now)
		}
	}
	return fmt.Errorf("unsupported DNSKEY algorithm")
}

package ecdsa_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"net"
	"testing"
	"time"

	ecdsadns "coredns-pqc/ecdsa"
	"github.com/miekg/dns"
)

func TestSignedRRSetWireFormatAndStandardVerification(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := ecdsadns.DNSKEY("pqc.test.", private)
	public, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil || len(public) != 64 || key.Algorithm != 13 {
		t.Fatalf("incorrect RFC 6605 DNSKEY: %v", key)
	}
	for _, text := range []string{
		"www.pqc.test. 300 IN A 192.0.2.44",
		"pqc.test. 300 IN NS ns.pqc.test.",
		"pqc.test. 300 IN SOA ns.pqc.test. hostmaster.pqc.test. 1 3600 600 86400 300",
		key.String(),
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(dns.TypeToString[rr.Header().Rrtype], func(t *testing.T) {
			now := time.Now()
			sig, err := ecdsadns.Sign(private, key, []dns.RR{rr}, now)
			if err != nil {
				t.Fatal(err)
			}
			signature, err := base64.StdEncoding.DecodeString(sig.Signature)
			if err != nil || len(signature) != 64 || sig.Algorithm != 13 {
				t.Fatal("incorrect RFC 6605 RRSIG")
			}
			wire, err := (&dns.Msg{Answer: []dns.RR{rr, sig, key}}).Pack()
			if err != nil {
				t.Fatal(err)
			}
			decoded := new(dns.Msg)
			if err := decoded.Unpack(wire); err != nil {
				t.Fatal(err)
			}
			decodedKey := decoded.Answer[2].(*dns.DNSKEY)
			decodedSig := decoded.Answer[1].(*dns.RRSIG)
			if err := ecdsadns.MatchDS(decodedKey, key.ToDS(dns.SHA256)); err != nil {
				t.Fatal(err)
			}
			if err := ecdsadns.Verify(decodedKey, decodedSig, decoded.Answer[:1], now); err != nil {
				t.Fatal(err)
			}
			if err := decodedSig.Verify(decodedKey, decoded.Answer[:1]); err != nil {
				t.Fatalf("standard miekg/dns verifier rejected signature: %v", err)
			}
		})
	}
}

func TestVerificationRejectsTamperingAndInvalidMetadata(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := ecdsadns.DNSKEY("pqc.test.", private)
	rr := &dns.A{Hdr: dns.RR_Header{Name: "www.pqc.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.0.2.44")}
	now := time.Now()
	sig, err := ecdsadns.Sign(private, key, []dns.RR{rr}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*dns.DNSKEY, *dns.RRSIG, *dns.A) time.Time
	}{
		{"answer", func(_ *dns.DNSKEY, _ *dns.RRSIG, r *dns.A) time.Time { r.A = net.ParseIP("192.0.2.99"); return now }},
		{"algorithm", func(_ *dns.DNSKEY, s *dns.RRSIG, _ *dns.A) time.Time { s.Algorithm = 18; return now }},
		{"key tag", func(_ *dns.DNSKEY, s *dns.RRSIG, _ *dns.A) time.Time { s.KeyTag++; return now }},
		{"signer", func(_ *dns.DNSKEY, s *dns.RRSIG, _ *dns.A) time.Time { s.SignerName = "other.test."; return now }},
		{"labels", func(_ *dns.DNSKEY, s *dns.RRSIG, _ *dns.A) time.Time { s.Labels--; return now }},
		{"class", func(_ *dns.DNSKEY, s *dns.RRSIG, _ *dns.A) time.Time { s.Hdr.Class = dns.ClassCHAOS; return now }},
		{"original TTL", func(_ *dns.DNSKEY, s *dns.RRSIG, _ *dns.A) time.Time { s.OrigTtl++; return now }},
		{"revoked", func(k *dns.DNSKEY, _ *dns.RRSIG, _ *dns.A) time.Time { k.Flags |= dns.REVOKE; return now }},
		{"expired", func(_ *dns.DNSKEY, _ *dns.RRSIG, _ *dns.A) time.Time { return now.Add(25 * time.Hour) }},
		{"not yet valid", func(_ *dns.DNSKEY, _ *dns.RRSIG, _ *dns.A) time.Time { return now.Add(-time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, s, r := dns.Copy(key).(*dns.DNSKEY), dns.Copy(sig).(*dns.RRSIG), dns.Copy(rr).(*dns.A)
			at := tc.mutate(k, s, r)
			if err := ecdsadns.Verify(k, s, []dns.RR{r}, at); err == nil {
				t.Fatal("invalid signature accepted")
			}
		})
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := ecdsadns.MatchDS(ecdsadns.DNSKEY("pqc.test.", other), key.ToDS(dns.SHA256)); err == nil {
		t.Fatal("substituted key accepted")
	}
	if _, err := ecdsadns.Sign(other, key, []dns.RR{rr}, now); err == nil {
		t.Fatal("mismatched signing key accepted")
	}
}

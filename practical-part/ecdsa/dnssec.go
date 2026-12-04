// Package ecdsa implements the lab's ECDSA P-256/SHA-256 DNSSEC baseline.
package ecdsa

import (
	cryptoecdsa "crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	Algorithm     = dns.ECDSAP256SHA256
	PublicKeySize = 64
	SignatureSize = 64
	TTL           = 300
)

// DNSKEY encodes the RFC 6605 public key as the fixed-width X and Y coordinates.
func DNSKEY(zone string, private *cryptoecdsa.PrivateKey) *dns.DNSKEY {
	public := make([]byte, PublicKeySize)
	private.X.FillBytes(public[:32])
	private.Y.FillBytes(public[32:])
	return &dns.DNSKEY{
		Hdr:   dns.RR_Header{Name: dns.CanonicalName(dns.Fqdn(zone)), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: TTL},
		Flags: dns.ZONE | dns.SEP, Protocol: 3, Algorithm: Algorithm,
		PublicKey: base64.StdEncoding.EncodeToString(public),
	}
}

func validateKey(key *dns.DNSKEY) error {
	if key == nil || key.Algorithm != Algorithm || key.Protocol != 3 || key.Flags&dns.ZONE == 0 || key.Flags&dns.REVOKE != 0 || key.Hdr.Rrtype != dns.TypeDNSKEY {
		return errors.New("invalid ECDSA P-256 zone DNSKEY")
	}
	public, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil || len(public) != PublicKeySize {
		return errors.New("ECDSA P-256 public key must contain 64 bytes")
	}
	// Unmarshal validates that the point is on P-256, not just its length.
	if x, _ := elliptic.Unmarshal(elliptic.P256(), append([]byte{4}, public...)); x == nil {
		return errors.New("invalid ECDSA P-256 public point")
	}
	return nil
}

// MatchDS authenticates the key against a locally provisioned SHA-256 DS.
func MatchDS(key *dns.DNSKEY, anchor *dns.DS) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if anchor == nil || anchor.Hdr.Rrtype != dns.TypeDS || anchor.DigestType != dns.SHA256 ||
		anchor.Hdr.Class != key.Hdr.Class || dns.CanonicalName(anchor.Hdr.Name) != dns.CanonicalName(key.Hdr.Name) {
		return errors.New("invalid or mismatched DS trust anchor")
	}
	ds := key.ToDS(dns.SHA256)
	if ds == nil || ds.KeyTag != anchor.KeyTag || ds.Algorithm != anchor.Algorithm || !strings.EqualFold(ds.Digest, anchor.Digest) {
		return errors.New("DNSKEY does not match pinned DS trust anchor")
	}
	return nil
}

// Sign uses miekg/dns's RFC 4034 canonicalization and RFC 6605 ECDSA encoding.
func Sign(private *cryptoecdsa.PrivateKey, key *dns.DNSKEY, rrset []dns.RR, now time.Time) (*dns.RRSIG, error) {
	if private == nil || private.Curve != elliptic.P256() || len(rrset) == 0 {
		return nil, errors.New("P-256 private key and nonempty RRset required")
	}
	if err := validateKey(key); err != nil {
		return nil, err
	}
	if DNSKEY(key.Hdr.Name, private).PublicKey != key.PublicKey {
		return nil, errors.New("DNSKEY does not match private key")
	}
	h := rrset[0].Header()
	sig := &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: h.Class, Ttl: h.Ttl},
		TypeCovered: h.Rrtype, Algorithm: Algorithm, Labels: uint8(dns.CountLabel(h.Name)),
		OrigTtl: h.Ttl, Inception: uint32(now.Add(-5 * time.Minute).Unix()),
		Expiration: uint32(now.Add(24 * time.Hour).Unix()), KeyTag: key.KeyTag(), SignerName: key.Hdr.Name,
	}
	if err := validateRRSet(key, sig, rrset); err != nil {
		return nil, err
	}
	if err := sig.Sign(private, rrset); err != nil {
		return nil, err
	}
	return sig, nil
}

// Verify checks validity and lab metadata restrictions as well as cryptography.
// The caller must authenticate key against an out-of-band trust anchor first.
func Verify(key *dns.DNSKEY, sig *dns.RRSIG, rrset []dns.RR, now time.Time) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if sig == nil || !sig.ValidityPeriod(now) {
		return errors.New("missing, expired, or not-yet-valid RRSIG")
	}
	if err := validateRRSet(key, sig, rrset); err != nil {
		return err
	}
	return sig.Verify(key, rrset)
}

func validateRRSet(key *dns.DNSKEY, sig *dns.RRSIG, rrset []dns.RR) error {
	if len(rrset) == 0 {
		return errors.New("empty RRset")
	}
	owner := dns.CanonicalName(rrset[0].Header().Name)
	if sig.Algorithm != Algorithm || sig.KeyTag != key.KeyTag() || sig.Hdr.Rrtype != dns.TypeRRSIG ||
		dns.CanonicalName(sig.SignerName) != dns.CanonicalName(key.Hdr.Name) ||
		!dns.IsSubDomain(key.Hdr.Name, owner) || sig.Hdr.Class != key.Hdr.Class ||
		dns.CanonicalName(sig.Hdr.Name) != owner || sig.Labels != uint8(dns.CountLabel(owner)) ||
		strings.HasPrefix(owner, "*.") {
		return errors.New("RRSIG/DNSKEY metadata mismatch (wildcards are unsupported)")
	}
	for _, rr := range rrset {
		h := rr.Header()
		if dns.CanonicalName(h.Name) != owner || h.Class != sig.Hdr.Class || h.Rrtype != sig.TypeCovered {
			return errors.New("inconsistent RRset")
		}
	}
	return nil
}

package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	ecdsadns "coredns-pqc/ecdsa"
	"github.com/miekg/dns"
)

const ECDSAFile = "ecdsa-p256.pem"

func LoadECDSA(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errors.New("expected a single PKCS#8 private key PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	private, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || private.Curve != elliptic.P256() {
		return nil, errors.New("expected an ECDSA P-256 private key")
	}
	return private, nil
}

// EnsureECDSA preserves existing keys and refuses to replace mismatched anchors.
func EnsureECDSA(privateDir, publicDir, zone string) (*dns.DNSKEY, error) {
	for _, dir := range []string{privateDir, publicDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	path := filepath.Join(privateDir, ECDSAFile)
	private, err := LoadECDSA(path)
	if errors.Is(err, os.ErrNotExist) {
		private, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		data, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			return nil, err
		}
		if err := writeNew(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: data}), 0600); err != nil {
			return nil, err
		}
	}
	if err != nil {
		return nil, err
	}
	key := ecdsadns.DNSKEY(zone, private)
	if err := ensurePublic(publicDir, key); err != nil {
		return nil, err
	}
	return key, nil
}

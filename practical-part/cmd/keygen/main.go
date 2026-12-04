package main

import (
	"flag"
	"fmt"
	"log"

	ecdsadns "coredns-pqc/ecdsa"
	"coredns-pqc/internal/keys"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/miekg/dns"
)

func main() {
	privateDir := flag.String("private-dir", "keys/private", "directory for the private key")
	publicDir := flag.String("public-dir", "keys/public", "directory for DNSKEY and DS trust anchor")
	zone := flag.String("zone", "pqc.test.", "demo zone")
	algorithm := flag.String("algorithm", "mldsa44", "signing algorithm: mldsa44 or ecdsa")
	migrate := flag.Bool("migrate-from-253", false, "upgrade matching legacy public records to algorithm 18; preserve seed and back up old records")
	flag.Parse()
	var key *dns.DNSKEY
	var err error
	label, publicSize, signatureSize := "ML-DSA-44", mldsa44.PublicKeySize, mldsa44.SignatureSize
	if *algorithm != "mldsa44" && *algorithm != "ecdsa" {
		log.Fatal("algorithm must be mldsa44 or ecdsa")
	}
	if *migrate && *algorithm != "mldsa44" {
		log.Fatal("migrate-from-253 only applies to mldsa44")
	}
	if _, ok := dns.IsDomainName(dns.Fqdn(*zone)); !ok || dns.Fqdn(*zone) == "." {
		log.Fatal("valid non-root zone required")
	}
	if *algorithm == "ecdsa" {
		key, err = keys.EnsureECDSA(*privateDir, *publicDir, *zone)
		label, publicSize, signatureSize = "ECDSA P-256/SHA-256", ecdsadns.PublicKeySize, ecdsadns.SignatureSize
	} else if *migrate {
		key, err = keys.MigrateFrom253(*privateDir, *publicDir, *zone)
	} else {
		key, err = keys.Ensure(*privateDir, *publicDir, *zone)
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s key ready: zone=%s algorithm=%d key-tag=%d public-key=%d signature=%d bytes\n",
		label, key.Hdr.Name, key.Algorithm, key.KeyTag(), publicSize, signatureSize)
	fmt.Printf("Trust anchor: %s/trust-anchor.ds (provision locally, not from DNS)\n", *publicDir)
}

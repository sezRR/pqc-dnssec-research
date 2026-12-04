package keys_test

import (
	"os"
	"path/filepath"
	"testing"

	"coredns-pqc/internal/keys"
)

func TestECDSAProvisioningIsPersistentAndRefusesMismatchedAnchors(t *testing.T) {
	root := t.TempDir()
	privateDir, publicDir := filepath.Join(root, "private"), filepath.Join(root, "public")
	key, err := keys.EnsureECDSA(privateDir, publicDir, "pqc.test.")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateDir, keys.ECDSAFile)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private key permissions: %v, %v", info, err)
	}
	private, err := keys.LoadECDSA(path)
	if err != nil || private == nil {
		t.Fatalf("load private key: %v", err)
	}
	again, err := keys.EnsureECDSA(privateDir, publicDir, "pqc.test.")
	if err != nil || key.String() != again.String() {
		t.Fatalf("key changed on repeat provisioning: %v", err)
	}
	anchorPath := filepath.Join(publicDir, "trust-anchor.ds")
	if err := os.WriteFile(anchorPath, []byte("unrelated trust material\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.EnsureECDSA(privateDir, publicDir, "pqc.test."); err == nil {
		t.Fatal("mismatched trust anchor overwritten")
	}
	unchanged, err := os.ReadFile(anchorPath)
	if err != nil || string(unchanged) != "unrelated trust material\n" {
		t.Fatal("existing trust material changed")
	}
}

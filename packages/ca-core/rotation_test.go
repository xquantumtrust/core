package ca

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestTwoIssuerTransition(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key := func(p mldsa.Parameters) *mldsa.PrivateKey {
		k, e := mldsa.GenerateKey(p)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	offline := key(mldsa.MLDSA87())
	root, err := NewOfflineRoot("Rotation root", offline, now.Add(-time.Hour), 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	online := []*mldsa.PrivateKey{key(mldsa.MLDSA87()), key(mldsa.MLDSA87())}
	var issuers, leaves []*x509.Certificate
	dir := t.TempDir()
	export := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	public := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	export("root.pem", public(root))
	for i, name := range []string{"Issuer A", "Issuer B"} {
		request, e := IntermediateRequest(name, online[i])
		if e != nil {
			t.Fatal(e)
		}
		cert, e := SignIntermediate(root, offline, request, now.Add(-time.Hour), 24*time.Hour)
		if e != nil {
			t.Fatal(e)
		}
		issuers = append(issuers, cert)
	}
	offline = nil
	export("overlap.pem", append(public(issuers[0]), public(issuers[1])...))
	names := []string{"old.pem", "new.pem"}
	for i := range online {
		csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"rotation.qt.test"}}, key(mldsa.MLDSA65()))
		if e != nil {
			t.Fatal(e)
		}
		leaf, _, e := SignManagedService(ServiceProfile{ManagedProfileV1, []string{"rotation.qt.test"}, 12 * time.Hour}, root, issuers[i], online[i], csr, "rotation.qt.test", now)
		if e != nil {
			t.Fatal(e)
		}
		leaves = append(leaves, leaf)
		export(names[i], public(leaf))
		_, selected, e := VerifyTransition(root, issuers, leaf, "rotation.qt.test", now)
		if e != nil || !selected.Equal(issuers[i]) {
			t.Fatal("incorrect overlap selection", e)
		}
	}
	if _, _, e := VerifyTransition(root, issuers[1:], leaves[0], "rotation.qt.test", now); e == nil {
		t.Fatal("retired issuer accepted")
	}
	if bin := os.Getenv("QT_OPENSSL_PQ"); bin != "" {
		for _, name := range names {
			cmd := exec.Command(bin, "verify", "-x509_strict", "-CAfile", "root.pem", "-untrusted", "overlap.pem", "-purpose", "sslserver", "-verify_hostname", "rotation.qt.test", name)
			cmd.Dir = dir
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("client rejected overlap: %s", out)
			}
		}
	}
	t.Log("Both leaf serials validated in overlap; removing the old intermediate excludes its leaf")
}

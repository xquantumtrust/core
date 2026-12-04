package ca

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIssuerCRLWithPilotClient(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key := func(p mldsa.Parameters) *mldsa.PrivateKey {
		k, e := mldsa.GenerateKey(p)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	offline, online, wrong := key(mldsa.MLDSA87()), key(mldsa.MLDSA87()), key(mldsa.MLDSA87())
	root, e := NewOfflineRoot("CRL fixture root", offline, now.Add(-time.Hour), 4*24*time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	issue := func(k *mldsa.PrivateKey) *x509.Certificate {
		req, e := IntermediateRequest("Pilot issuer", k)
		if e != nil {
			t.Fatal(e)
		}
		cert, e := SignIntermediate(root, offline, req, now.Add(-time.Hour), 2*24*time.Hour)
		if e != nil {
			t.Fatal(e)
		}
		return cert
	}
	issuer, foreign := issue(online), issue(wrong)
	service := key(mldsa.MLDSA65())
	const dns = "service.qt.test"
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{dns}}, service)
	if e != nil {
		t.Fatal(e)
	}
	leaf := func(n int64) *x509.Certificate {
		c, _, e := SignReservedService(ServiceProfile{ManagedProfileV1, []string{dns}, 24 * time.Hour}, root, issuer, online, csr, dns, now, big.NewInt(n), now)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	old, good := leaf(1), leaf(2)
	event := Revocation{IssuerFingerprint(issuer), "1", 1, now}
	list, e := SignCRL(root, issuer, online, 1, now, now.Add(time.Hour), []Revocation{event, event})
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseRevocationList(list)
	if e != nil || len(parsed.RevokedCertificateEntries) != 1 {
		t.Fatal(parsed, e)
	}
	if !errors.Is(CheckRevocation(issuer, old, list, now), ErrRevoked) || CheckRevocation(issuer, good, list, now) != nil {
		t.Fatal("wrong certificate status")
	}
	if CheckRevocation(foreign, good, list, now) == nil || CheckRevocation(issuer, good, list, now.Add(time.Hour)) == nil {
		t.Fatal("unusable list accepted")
	}
	event.Issuer = IssuerFingerprint(foreign)
	if _, e = SignCRL(root, issuer, online, 2, now, now.Add(time.Hour), []Revocation{event}); e == nil {
		t.Fatal("mixed issuer accepted")
	}
	other, e := SignCRL(root, foreign, wrong, 1, now, now.Add(time.Hour), nil)
	if e != nil {
		t.Fatal(e)
	}
	if CheckRevocation(issuer, good, other, now) == nil {
		t.Fatal("foreign CRL accepted")
	}
	if bin := os.Getenv("QT_OPENSSL_PQ"); bin != "" {
		d := t.TempDir()
		for name, m := range map[string]struct {
			kind string
			raw  []byte
		}{"root": {"CERTIFICATE", root.Raw}, "issuer": {"CERTIFICATE", issuer.Raw}, "good": {"CERTIFICATE", good.Raw}, "old": {"CERTIFICATE", old.Raw}, "crl": {"X509 CRL", list}, "foreign": {"X509 CRL", other}} {
			if e = os.WriteFile(filepath.Join(d, name+".pem"), pem.EncodeToMemory(&pem.Block{Type: m.kind, Bytes: m.raw}), 0600); e != nil {
				t.Fatal(e)
			}
		}
		run := func(cert, list string, extra ...string) (string, error) {
			args := []string{"verify", "-CAfile", "root.pem", "-untrusted", "issuer.pem", "-purpose", "sslserver", "-verify_hostname", dns, "-crl_check", "-CRLfile", list + ".pem"}
			args = append(args, extra...)
			cmd := exec.Command(bin, append(args, cert+".pem")...)
			cmd.Dir = d
			b, e := cmd.CombinedOutput()
			return string(b), e
		}
		if out, e := run("good", "crl"); e != nil {
			t.Fatal(out, e)
		}
		if out, e := run("old", "crl"); e == nil || !strings.Contains(out, "certificate revoked") {
			t.Fatal(out, e)
		}
		if out, e := run("good", "crl", "-attime", big.NewInt(now.Add(2*time.Hour).Unix()).String()); e == nil || !strings.Contains(out, "CRL has expired") {
			t.Fatal(out, e)
		}
		if out, e := run("good", "foreign"); e == nil {
			t.Fatal(out)
		}
		t.Log("OpenSSL -crl_check accepted the active leaf and rejected a revoked leaf, expired list and wrong issuer")
	}
}

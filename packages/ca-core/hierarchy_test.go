package ca

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestManagedOfflineHierarchy(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key := func(p mldsa.Parameters) *mldsa.PrivateKey {
		k, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	offline := key(mldsa.MLDSA87())
	online := key(mldsa.MLDSA87())
	service := key(mldsa.MLDSA65())
	root, err := NewOfflineRoot("Offline fixture root", offline, now.Add(-time.Minute), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := IntermediateRequest("Online fixture issuer", online)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, err := SignIntermediate(root, offline, csr, now.Add(-time.Minute), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	offline = nil
	const name = "service.qt.test"
	request := func(template x509.CertificateRequest) []byte {
		b, err := x509.CreateCertificateRequest(rand.Reader, &template, service)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	leafCSR := request(x509.CertificateRequest{DNSNames: []string{name}})
	profile := ServiceProfile{Version: ManagedProfileV1, AllowedNames: []string{name}, Lifetime: time.Hour * 24}
	leaf, evidence, err := SignManagedService(profile, root, intermediate, online, leafCSR, name, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, retry := range []time.Time{now, now.Add(time.Minute)} {
		result, _, err := SignReservedService(profile, root, intermediate, online, leafCSR, name, now, big.NewInt(5331), retry)
		if err != nil || result.SerialNumber.Int64() != 5331 || !result.NotAfter.Equal(leaf.NotAfter) {
			t.Fatal("reservation changed on retry", err)
		}
	}
	if _, _, err := SignReservedService(profile, root, intermediate, online, leafCSR, name, now, big.NewInt(0), now); err == nil {
		t.Fatal("invalid reservation accepted")
	}
	other, _, err := SignManagedService(profile, root, intermediate, online, leafCSR, name, now)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.SerialNumber.Cmp(other.SerialNumber) == 0 || leaf.NotAfter.After(intermediate.NotAfter) || root.MaxPathLen != 1 || !intermediate.MaxPathLenZero || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature || evidence.Profile != ManagedProfileV1 || evidence.IssuerSignature == evidence.ServiceKey {
		t.Fatal("incorrect managed profile")
	}
	if _, _, err := SignManagedService(profile, root, intermediate, online, leafCSR, "other.qt.test", now); err == nil {
		t.Fatal("unassigned name")
	}
	asksCA := request(x509.CertificateRequest{DNSNames: []string{name}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 3, 1, 1, 0xff}}}})
	if _, _, err := SignManagedService(profile, root, intermediate, online, asksCA, name, now); err == nil {
		t.Fatal("escalation to CA")
	}
	if _, err := VerifyManaged(root, intermediate, leaf, name, intermediate.NotAfter.Add(time.Hour)); err == nil {
		t.Fatal("expired authority")
	}
	if _, err := SignIntermediate(intermediate, online, csr, now, time.Hour); err == nil {
		t.Fatal("subordinate issued another CA")
	}
	if bin := os.Getenv("QT_OPENSSL_PQ"); bin != "" {
		dir := t.TempDir()
		for name, cert := range map[string]*x509.Certificate{"root": root, "intermediate": intermediate, "leaf": leaf} {
			if err := os.WriteFile(filepath.Join(dir, name+".pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
				t.Fatal(err)
			}
		}
		verify := func(host string) ([]byte, error) {
			c := exec.Command(bin, "verify", "-x509_strict", "-CAfile", "root.pem", "-untrusted", "intermediate.pem", "-purpose", "sslserver", "-verify_hostname", host, "leaf.pem")
			c.Dir = dir
			return c.CombinedOutput()
		}
		if out, err := verify(name); err != nil {
			t.Fatalf("OpenSSL verify: %s %v", out, err)
		}
		if _, err := verify("other.qt.test"); err == nil {
			t.Fatal("OpenSSL accepted incorrect DNS name")
		}
		t.Logf("OpenSSL verified offline root, intermediate and service, profile=%s issuer=%s leaf=%s", evidence.Profile, evidence.IssuerSignature, evidence.ServiceKey)
	}
}

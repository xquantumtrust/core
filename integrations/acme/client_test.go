package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"testing"
)

func TestPilotServiceCSR(t *testing.T) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"one.pilot.test", "two.pilot.test"}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, want, err := requestProfile(der); err != nil || len(want) != 2 {
		t.Fatal(err)
	}
	for _, set := range [][]string{{"one.pilot.test", "one.pilot.test"}, {"*.pilot.test"}, {"127.0.0.1"}, {"x..test"}, {}} {
		if _, err := serviceNames(set); err == nil {
			t.Fatal("invalid DNS identifier accepted")
		}
	}
	der[len(der)-1] ^= 1
	if _, _, err := requestProfile(der); err == nil {
		t.Fatal("bad proof of possession accepted")
	}
	classic, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, classic)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := requestProfile(der); err == nil {
		t.Fatal("incorrect service key accepted")
	}
}

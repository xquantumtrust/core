package ca

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func TestNarrowProfile(t *testing.T) {
	const dns = "allowed.qt.test"
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	makeCSR := func(template x509.CertificateRequest) []byte {
		der, err := x509.CreateCertificateRequest(rand.Reader, &template, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	good := makeCSR(x509.CertificateRequest{DNSNames: []string{dns}})
	corrupt := append([]byte(nil), good...)
	corrupt[len(corrupt)-1] ^= 1
	caRequest := makeCSR(x509.CertificateRequest{DNSNames: []string{dns}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 3, 1, 1, 0xff}}}})
	for _, der := range [][]byte{corrupt, makeCSR(x509.CertificateRequest{DNSNames: []string{"different.qt.test"}}), makeCSR(x509.CertificateRequest{DNSNames: []string{dns, "other.qt.test"}}), caRequest} {
		if _, err := ValidateServiceCSR(der, dns); err == nil {
			t.Fatal("unauthorized profile accepted")
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable service root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(6 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := IssueService(good, dns, root, rootKey, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: dns, CurrentTime: now}); err != nil {
		t.Fatal(err)
	}
	if cert.IsCA || len(cert.ExtKeyUsage) != 1 || !cert.NotAfter.Equal(root.NotAfter) || cert.SerialNumber.Sign() <= 0 {
		t.Fatal("unsafe certificate profile")
	}
	if _, err := IssueService(good, dns, root, rootKey, root.NotAfter, time.Hour); err == nil {
		t.Fatal("expired issuer")
	}
}

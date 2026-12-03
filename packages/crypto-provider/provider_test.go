package provider

import (
	"bytes"
	"crypto/x509"
	"os"
	"os/exec"
	"testing"
)

func TestGoAndOpenSSL(t *testing.T) {
	tests := []Provider{Go{}}
	if bin := os.Getenv("QT_OPENSSL_PQ"); bin != "" {
		v, err := exec.Command(bin, "version").Output()
		if err != nil {
			t.Fatal(err)
		}
		t.Log(string(v))
		tests = append(tests, OpenSSL{Binary: bin})
	}
	for _, profile := range []string{MLDSA65, MLDSA87} {
		for _, source := range tests {
			key, err := source.Generate(t.Context(), profile)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := Public(key)
			if err != nil {
				t.Fatal(err)
			}
			message := []byte("QuantumTrust provider interoperation")
			for _, signer := range tests {
				der, err := signer.CSR(t.Context(), key, "service.qt.test")
				if err != nil {
					t.Fatal(err)
				}
				csr, err := x509.ParseCertificateRequest(der)
				if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != "service.qt.test" || !bytes.Equal(csr.RawSubjectPublicKeyInfo, pub) {
					t.Fatal("CSR validation failed", err)
				}
				sig, err := signer.Sign(t.Context(), key, message)
				if err != nil {
					t.Fatal(err)
				}
				for _, verifier := range tests {
					if err := verifier.Verify(t.Context(), pub, message, sig); err != nil {
						t.Fatal(err)
					}
					if verifier.Verify(t.Context(), pub, []byte("changed"), sig) == nil {
						t.Fatal("accepted changed data")
					}
				}
			}
			if _, err := source.Generate(t.Context(), "RSA"); err == nil {
				t.Fatal("unrequested fallback")
			}
		}
	}
	if _, err := Select("unavailable", ""); err == nil {
		t.Fatal("unknown provider accepted")
	}
}

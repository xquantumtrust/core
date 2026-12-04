// Package ca validates the narrow service certificate profile before issuance.
package ca

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"strings"
	"time"
)

func validServiceName(dns string) bool {
	if dns == "" || len(dns) > 253 || strings.ToLower(dns) != dns || !strings.Contains(dns, ".") || net.ParseIP(dns) != nil {
		return false
	}
	for _, label := range strings.Split(dns, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

// ValidateServiceCSR accepts a signed ML-DSA-65 CSR with exactly its assigned DNS SAN.
func ValidateServiceCSR(der []byte, dns string) (*x509.CertificateRequest, error) {
	if !validServiceName(dns) || len(der) > 48<<10 {
		return nil, errors.New("invalid authorized DNS name or CSR size")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("invalid CSR signature")
	}
	key, ok := csr.PublicKey.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("ML-DSA-65 service key required")
	}
	if csr.Subject.CommonName != "" && csr.Subject.CommonName != dns {
		return nil, errors.New("unexpected subject name")
	}
	if len(csr.DNSNames) != 1 || csr.DNSNames[0] != dns || len(csr.Extensions) != 1 || !csr.Extensions[0].Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
		return nil, errors.New("a single authorized DNS SAN is required")
	}
	// Check raw GeneralNames too. Higher-level parsers may skip an unsupported SAN choice.
	var names []asn1.RawValue
	trailing, err := asn1.Unmarshal(csr.Extensions[0].Value, &names)
	if err != nil || len(trailing) != 0 || len(names) != 1 || names[0].Class != asn1.ClassContextSpecific || names[0].Tag != 2 || names[0].IsCompound || string(names[0].Bytes) != dns {
		return nil, errors.New("invalid service SAN")
	}
	return csr, nil
}

// IssueService constructs the certificate from the authorized name and verified public key.
func IssueService(der []byte, dns string, issuer *x509.Certificate, key crypto.Signer, now time.Time, lifetime time.Duration) (*x509.Certificate, error) {
	return issueService(der, dns, issuer, key, now, lifetime, nil)
}

func issueService(der []byte, dns string, issuer *x509.Certificate, key crypto.Signer, now time.Time, lifetime time.Duration, serial *big.Int) (*x509.Certificate, error) {
	csr, err := ValidateServiceCSR(der, dns)
	if err != nil {
		return nil, err
	}
	if issuer == nil || key == nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(issuer.NotBefore) || !now.Before(issuer.NotAfter) || lifetime <= 0 || lifetime > 30*24*time.Hour {
		return nil, errors.New("invalid issuer or service lifetime")
	}
	if serial == nil {
		serial, err = positiveSerial()
		if err != nil {
			return nil, err
		}
	} else if serial.Sign() <= 0 || serial.BitLen() > 159 {
		return nil, errors.New("invalid reserved service serial")
	}
	start := now.Add(-time.Minute)
	if start.Before(issuer.NotBefore) {
		start = issuer.NotBefore
	}
	end := now.Add(lifetime)
	if end.After(issuer.NotAfter) {
		end = issuer.NotAfter
	}
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns}, NotBefore: start, NotAfter: end, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, issuer, csr.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(raw)
}

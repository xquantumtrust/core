// Package provider implements key, CSR and signature operations for explicit ML-DSA profiles.
package provider

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net"
	"strings"
)

const MLDSA65 = "ML-DSA-65"
const MLDSA87 = "ML-DSA-87"

// Keys use PKCS #8 DER, public keys use SubjectPublicKeyInfo DER and CSRs use DER.
type Provider interface {
	Generate(context.Context, string) ([]byte, error)
	CSR(context.Context, []byte, string) ([]byte, error)
	Sign(context.Context, []byte, []byte) ([]byte, error)
	Verify(context.Context, []byte, []byte, []byte) error
}
type Go struct{}
type OpenSSL struct{ Binary string }

func Select(name, binary string) (Provider, error) {
	switch name {
	case "go":
		return Go{}, nil
	case "openssl":
		if binary == "" {
			binary = "openssl"
		}
		return OpenSSL{binary}, nil
	}
	return nil, fmt.Errorf("unsupported crypto provider %q", name)
}
func parameters(profile string) (mldsa.Parameters, error) {
	switch profile {
	case MLDSA65:
		return mldsa.MLDSA65(), nil
	case MLDSA87:
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, fmt.Errorf("unsupported signature profile %q", profile)
}
func privateKey(der []byte) (*mldsa.PrivateKey, error) {
	v, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("invalid PKCS #8 key")
	}
	k, ok := v.(*mldsa.PrivateKey)
	if !ok {
		return nil, errors.New("expected ML-DSA private key")
	}
	_, err = parameters(k.PublicKey().Parameters().String())
	return k, err
}
func publicKey(der []byte) (*mldsa.PublicKey, error) {
	v, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("invalid SubjectPublicKeyInfo")
	}
	k, ok := v.(*mldsa.PublicKey)
	if !ok {
		return nil, errors.New("expected ML-DSA public key")
	}
	_, err = parameters(k.Parameters().String())
	return k, err
}
func Public(der []byte) ([]byte, error) {
	k, err := privateKey(der)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(k.Public())
}
func nameOK(s string) bool {
	if len(s) == 0 || len(s) > 253 || net.ParseIP(s) != nil || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}
func (Go) Generate(ctx context.Context, profile string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := parameters(profile)
	if err != nil {
		return nil, err
	}
	k, err := mldsa.GenerateKey(p)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKCS8PrivateKey(k)
}
func (Go) CSR(ctx context.Context, key []byte, dns string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !nameOK(dns) {
		return nil, errors.New("invalid service DNS name")
	}
	k, err := privateKey(key)
	if err != nil {
		return nil, err
	}
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns}}, k)
}
func (Go) Sign(ctx context.Context, key, msg []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	k, err := privateKey(key)
	if err != nil {
		return nil, err
	}
	return k.Sign(rand.Reader, msg, crypto.Hash(0))
}
func (Go) Verify(ctx context.Context, key, msg, sig []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	k, err := publicKey(key)
	if err != nil {
		return err
	}
	return mldsa.Verify(k, msg, sig, nil)
}

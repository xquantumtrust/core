package ca

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"slices"
	"time"
)

const ManagedProfileV1 = "managed-mldsa/1"

type ServiceProfile struct {
	Version      string
	AllowedNames []string
	Lifetime     time.Duration
}
type Evidence struct {
	Profile         string    `json:"profile"`
	Serial          string    `json:"serial"`
	IssuerSignature string    `json:"issuerSignature"`
	ServiceKey      string    `json:"serviceKey"`
	Name            string    `json:"name"`
	NotAfter        time.Time `json:"notAfter"`
}

func is87(k crypto.PublicKey) bool {
	p, ok := k.(*mldsa.PublicKey)
	return ok && p.Parameters() == mldsa.MLDSA87()
}
func positiveSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1)))
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}
func caTemplate(name string, now, end time.Time, pathLen int) (*x509.Certificate, error) {
	if len(name) == 0 || len(name) > 128 || !end.After(now) {
		return nil, errors.New("invalid authority name or validity")
	}
	serial, err := positiveSerial()
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now.UTC(), NotAfter: end.UTC(), BasicConstraintsValid: true, IsCA: true, MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}, nil
}
func create(template, parent *x509.Certificate, public crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// NewOfflineRoot uses the caller's offline signer. The returned object contains only a certificate.
func NewOfflineRoot(name string, signer crypto.Signer, now time.Time, lifetime time.Duration) (*x509.Certificate, error) {
	if signer == nil || !is87(signer.Public()) || lifetime <= 0 || lifetime > 10*365*24*time.Hour {
		return nil, errors.New("invalid offline root profile")
	}
	cert, err := caTemplate(name, now, now.Add(lifetime), 1)
	if err != nil {
		return nil, err
	}
	return create(cert, cert, signer.Public(), signer)
}

// IntermediateRequest creates a proof of possession for the separately generated online key.
func IntermediateRequest(name string, key crypto.Signer) ([]byte, error) {
	if key == nil || !is87(key.Public()) || name == "" || len(name) > 128 {
		return nil, errors.New("invalid intermediate identity")
	}
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
}
func isRoot(root *x509.Certificate) bool {
	return root != nil && root.IsCA && root.BasicConstraintsValid && root.MaxPathLen == 1 && root.KeyUsage == x509.KeyUsageCertSign|x509.KeyUsageCRLSign && is87(root.PublicKey) && root.CheckSignatureFrom(root) == nil
}
func SignIntermediate(root *x509.Certificate, offline crypto.Signer, request []byte, now time.Time, lifetime time.Duration) (*x509.Certificate, error) {
	if !isRoot(root) || offline == nil || !is87(offline.Public()) || now.Before(root.NotBefore) || !now.Before(root.NotAfter) || lifetime <= 0 || lifetime > 365*24*time.Hour || len(request) > 48<<10 {
		return nil, errors.New("invalid intermediate issuance profile")
	}
	csr, err := x509.ParseCertificateRequest(request)
	if err != nil || csr.CheckSignature() != nil || !is87(csr.PublicKey) || len(csr.Extensions) != 0 {
		return nil, errors.New("invalid intermediate CSR")
	}
	end := now.Add(lifetime)
	if end.After(root.NotAfter) {
		end = root.NotAfter
	}
	cert, err := caTemplate(csr.Subject.CommonName, now, end, 0)
	if err != nil {
		return nil, err
	}
	return create(cert, root, csr.PublicKey, offline)
}
func checkAuthority(root, issuer *x509.Certificate, now time.Time) error {
	if !isRoot(root) || issuer == nil || !issuer.BasicConstraintsValid || !issuer.IsCA || !issuer.MaxPathLenZero || issuer.MaxPathLen != 0 || !is87(issuer.PublicKey) || issuer.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || issuer.Equal(root) || issuer.NotAfter.After(root.NotAfter) || issuer.NotBefore.Before(root.NotBefore) {
		return errors.New("unexpected managed CA profile")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	chains, err := issuer.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil || len(chains) == 0 || len(chains[0]) != 2 {
		return errors.New("intermediate is not signed by the authorized root")
	}
	return nil
}

// SignManagedService needs only the public root and the online intermediate signing handle.
func SignManagedService(profile ServiceProfile, root, issuer *x509.Certificate, online crypto.Signer, csr []byte, name string, now time.Time) (*x509.Certificate, Evidence, error) {
	return signManaged(profile, root, issuer, online, csr, name, now, now, nil)
}

// SignReservedService uses an immutable serial and issuance time allocated by the order store.
// A replay signs the same certificate identity and validity period with fresh signing randomness.
func SignReservedService(profile ServiceProfile, root, issuer *x509.Certificate, online crypto.Signer, csr []byte, name string, reserved time.Time, serial *big.Int, now time.Time) (*x509.Certificate, Evidence, error) {
	if serial == nil || reserved.After(now) {
		return nil, Evidence{}, errors.New("invalid order reservation")
	}
	return signManaged(profile, root, issuer, online, csr, name, reserved, now, serial)
}
func signManaged(profile ServiceProfile, root, issuer *x509.Certificate, online crypto.Signer, csr []byte, name string, issued, now time.Time, serial *big.Int) (*x509.Certificate, Evidence, error) {
	var empty Evidence
	if profile.Version != ManagedProfileV1 || !slices.Contains(profile.AllowedNames, name) {
		return nil, empty, errors.New("service not authorized by this profile")
	}
	if err := checkAuthority(root, issuer, now); err != nil {
		return nil, empty, err
	}
	if online == nil || !is87(online.Public()) {
		return nil, empty, errors.New("ML-DSA-87 intermediate signer required")
	}
	cert, err := issueService(csr, name, issuer, online, issued, profile.Lifetime, serial)
	if err != nil {
		return nil, empty, err
	}
	receipt, err := VerifyManaged(root, issuer, cert, name, now)
	return cert, receipt, err
}
func VerifyManaged(root, issuer, leaf *x509.Certificate, name string, now time.Time) (Evidence, error) {
	var empty Evidence
	if err := checkAuthority(root, issuer, now); err != nil {
		return empty, err
	}
	if leaf == nil || leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || leaf.NotAfter.After(issuer.NotAfter) || leaf.NotBefore.Before(issuer.NotBefore) || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != name || !validServiceName(name) {
		return empty, errors.New("unexpected managed service profile")
	}
	key, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA65() {
		return empty, errors.New("unexpected leaf public key")
	}
	roots, pool := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	pool.AddCert(issuer)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, DNSName: name, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err != nil || len(chains) == 0 || len(chains[0]) != 3 || !chains[0][1].Equal(issuer) {
		return empty, errors.New("invalid service certificate chain")
	}
	return Evidence{ManagedProfileV1, leaf.SerialNumber.Text(16), leaf.SignatureAlgorithm.String(), key.Parameters().String(), name, leaf.NotAfter.UTC()}, nil
}

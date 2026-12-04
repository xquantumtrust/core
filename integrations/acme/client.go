// Package acme enrolls a pilot service through an RFC 8555 DNS-01 directory.
package acme

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	wire "golang.org/x/crypto/acme"
)

// DNS writes a single TXT value and returns a cleanup that removes only that value.
type DNS interface {
	Present(ctx context.Context, record, value string) (func(context.Context) error, error)
}

type Issued struct {
	OrderURL, CertificateURL string
	Chain                    [][]byte
}

func serviceNames(in []string) ([]string, error) {
	if len(in) == 0 || len(in) > 16 {
		return nil, errors.New("one to sixteen DNS names required")
	}
	names := slices.Clone(in)
	slices.Sort(names)
	for i, name := range names {
		if len(name) > 253 || strings.ToLower(name) != name || !strings.Contains(name, ".") || net.ParseIP(name) != nil || (i > 0 && names[i-1] == name) {
			return nil, errors.New("invalid service DNS name")
		}
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, errors.New("invalid DNS label")
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return nil, errors.New("invalid DNS label")
				}
			}
		}
	}
	return names, nil
}

func requestProfile(der []byte) (*x509.CertificateRequest, []string, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		return nil, nil, errors.New("invalid signed CSR")
	}
	pub, ok := csr.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() || len(csr.IPAddresses)+len(csr.URIs)+len(csr.EmailAddresses) != 0 {
		return nil, nil, errors.New("pilot requires an ML-DSA-65 DNS service CSR")
	}
	names, err := serviceNames(csr.DNSNames)
	if err != nil {
		return nil, nil, err
	}
	if csr.Subject.CommonName != "" && !slices.Contains(names, csr.Subject.CommonName) {
		return nil, nil, errors.New("common name is not an authorized identifier")
	}
	return csr, names, nil
}

// Issue creates a fresh order for the CSR. Renewal uses the same account and a new order.
// The caller supplies the registered ACME client with its HTTPS trust, the service trust roots,
// and a DNS publisher scoped to the caller's own zone.
func Issue(ctx context.Context, client *wire.Client, dns DNS, roots *x509.CertPool, der []byte) (Issued, error) {
	var issued Issued
	if client == nil || dns == nil || roots == nil {
		return issued, errors.New("ACME account, DNS provider and private trust required")
	}
	csr, names, err := requestProfile(der)
	if err != nil {
		return issued, err
	}
	order, err := client.AuthorizeOrder(ctx, wire.DomainIDs(names...))
	if err != nil {
		return issued, err
	}
	expected := map[string]bool{}
	for _, url := range order.AuthzURLs {
		auth, err := client.GetAuthorization(ctx, url)
		if err != nil {
			return issued, err
		}
		name := auth.Identifier.Value
		if auth.Identifier.Type != "dns" || auth.Wildcard || !slices.Contains(names, name) || expected[name] {
			return issued, errors.New("ACME authorization set differs from CSR")
		}
		expected[name] = true
		if auth.Status == wire.StatusValid {
			continue
		}
		if err = authorize(ctx, client, dns, auth); err != nil {
			return issued, err
		}
	}
	if len(expected) != len(names) {
		return issued, errors.New("ACME server omitted a DNS authorization")
	}
	ready, err := client.WaitOrder(ctx, order.URI)
	if err != nil {
		return issued, err
	}
	chain, certURL, err := client.CreateOrderCert(ctx, ready.FinalizeURL, der, true)
	if err != nil {
		return issued, err
	}
	if len(chain) == 0 {
		return issued, errors.New("ACME directory returned an empty chain")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return issued, err
	}
	actual, err := serviceNames(leaf.DNSNames)
	if err != nil || !slices.Equal(actual, names) || leaf.IsCA || len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return issued, errors.New("issued leaf differs from approved CSR")
	}
	pool := x509.NewCertPool()
	for _, raw := range chain[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return issued, err
		}
		pool.AddCert(cert)
	}
	for _, name := range names {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, DNSName: name, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			return issued, err
		}
	}
	return Issued{order.URI, certURL, chain}, nil
}

func authorize(ctx context.Context, client *wire.Client, dns DNS, auth *wire.Authorization) (err error) {
	for _, offer := range auth.Challenges {
		if offer.Type != "dns-01" {
			continue
		}
		var value string
		value, err = client.DNS01ChallengeRecord(offer.Token)
		if err != nil {
			return err
		}
		var cleanup func(context.Context) error
		cleanup, err = dns.Present(ctx, "_acme-challenge."+auth.Identifier.Value+".", value)
		if err != nil {
			return err
		}
		if cleanup == nil {
			return errors.New("DNS publisher did not return cleanup")
		}
		defer func() {
			finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			err = errors.Join(err, cleanup(finish))
		}()
		if _, err = client.Accept(ctx, offer); err != nil {
			return err
		}
		_, err = client.WaitAuthorization(ctx, auth.URI)
		return err
	}
	return errors.New("DNS-01 challenge unavailable")
}

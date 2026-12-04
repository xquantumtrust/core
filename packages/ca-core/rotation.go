package ca

import (
	"crypto/x509"
	"errors"
	"time"
)

// VerifyTransition checks a service against the one or two explicitly distributed
// intermediates. The offline root remains the only trust anchor.
func VerifyTransition(root *x509.Certificate, issuers []*x509.Certificate, leaf *x509.Certificate, name string, now time.Time) (Evidence, *x509.Certificate, error) {
	if leaf == nil || len(issuers) < 1 || len(issuers) > 2 {
		return Evidence{}, nil, errors.New("expected a service leaf and one or two rotation candidates")
	}
	for _, issuer := range issuers {
		if issuer == nil {
			continue
		}
		if evidence, err := VerifyManaged(root, issuer, leaf, name, now); err == nil {
			return evidence, issuer, nil
		}
	}
	return Evidence{}, nil, errors.New("no distributed issuer verifies the managed service")
}

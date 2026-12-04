package ca

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"sort"
	"time"
)

type Revocation struct {
	Issuer string
	Serial string
	Reason int
	At     time.Time
}

func IssuerFingerprint(issuer *x509.Certificate) string {
	if issuer == nil {
		return ""
	}
	digest := sha256.Sum256(issuer.Raw)
	return hex.EncodeToString(digest[:])
}

// SignCRL issues a complete, numbered list for one managed online intermediate.
func SignCRL(root, issuer *x509.Certificate, key crypto.Signer, number int64, now, next time.Time, events []Revocation) ([]byte, error) {
	if err := checkAuthority(root, issuer, now); err != nil {
		return nil, err
	}
	if key == nil || number < 1 || !next.After(now) || next.After(issuer.NotAfter) || next.Sub(now) > 7*24*time.Hour {
		return nil, errors.New("invalid CRL validity or number")
	}
	pub, e := x509.MarshalPKIXPublicKey(key.Public())
	if e != nil || !bytes.Equal(pub, issuer.RawSubjectPublicKeyInfo) {
		return nil, errors.New("wrong CRL signing key")
	}
	seen := map[string]x509.RevocationListEntry{}
	fingerprint := IssuerFingerprint(issuer)
	for _, r := range events {
		serial, ok := new(big.Int).SetString(r.Serial, 16)
		if !ok || serial.Sign() <= 0 || serial.BitLen() > 159 || r.Issuer != fingerprint || r.At.IsZero() || r.At.After(now) || (r.Reason != 0 && r.Reason != 1 && r.Reason != 4 && r.Reason != 5) {
			return nil, errors.New("invalid issuer revocation")
		}
		id := serial.Text(16)
		at := r.At.UTC().Truncate(time.Second)
		if old, ok := seen[id]; ok && (old.ReasonCode != r.Reason || !old.RevocationTime.Equal(at)) {
			return nil, errors.New("conflicting revocation for serial")
		}
		seen[id] = x509.RevocationListEntry{SerialNumber: serial, RevocationTime: at, ReasonCode: r.Reason}
	}
	entries := make([]x509.RevocationListEntry, 0, len(seen))
	for _, r := range seen {
		entries = append(entries, r)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].SerialNumber.Cmp(entries[j].SerialNumber) < 0 })
	return x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: now.UTC().Truncate(time.Second), NextUpdate: next.UTC().Truncate(time.Second), RevokedCertificateEntries: entries}, issuer, key)
}

var ErrRevoked = errors.New("certificate is revoked")

// CheckRevocation applies an authenticated, current full CRL after normal chain validation.
func CheckRevocation(issuer, leaf *x509.Certificate, der []byte, now time.Time) error {
	if issuer == nil || leaf == nil || leaf.CheckSignatureFrom(issuer) != nil || !bytes.Equal(leaf.RawIssuer, issuer.RawSubject) {
		return errors.New("certificate issuer mismatch")
	}
	list, e := x509.ParseRevocationList(der)
	if e != nil || list.CheckSignatureFrom(issuer) != nil || !bytes.Equal(list.RawIssuer, issuer.RawSubject) || !bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId) || list.Number == nil || list.Number.Sign() <= 0 {
		return errors.New("invalid issuer CRL")
	}
	if now.Before(list.ThisUpdate) || !now.Before(list.NextUpdate) || list.NextUpdate.After(issuer.NotAfter) {
		return errors.New("CRL outside validity period")
	}
	for _, ext := range list.Extensions {
		if ext.Critical || ext.Id.String() == "2.5.29.27" || ext.Id.String() == "2.5.29.28" {
			return errors.New("unsupported CRL scope")
		}
	}
	for _, r := range list.RevokedCertificateEntries {
		if r.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			return ErrRevoked
		}
	}
	return nil
}

package discovery

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"regexp"
	"sort"
	"time"

	"github.com/xquantumtrust/core/packages/protocol"
)

// Source binds a private local path to the public references used in reports.
type Source struct {
	Reference string `json:"reference"`
	Path      string `json:"path"`
	Root      string `json:"root,omitempty"`
	Service   string `json:"service"`
	Usage     string `json:"usage"`
}
type Certificate struct {
	Fingerprint string    `json:"fingerprint"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	Signature   string    `json:"signature"`
	PublicKey   string    `json:"publicKey"`
	Validity    string    `json:"validity"`
}
type Use struct {
	Fingerprint string `json:"fingerprint"`
	Source      string `json:"source"`
	Service     string `json:"service"`
	Usage       string `json:"usage"`
}
type Problem struct {
	Source string `json:"source"`
	Code   string `json:"code"`
}
type Inventory struct {
	SchemaVersion string        `json:"schemaVersion"`
	ReportID      string        `json:"reportId"`
	ObservedAt    time.Time     `json:"observedAt"`
	Certificates  []Certificate `json:"certificates"`
	Uses          []Use         `json:"uses"`
	Errors        []Problem     `json:"errors"`
}

var reference = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

const maxSourceSize = 2 << 20

func ValidReference(s string) bool { return reference.MatchString(s) }

func readCertificates(source Source) ([]*x509.Certificate, string) {
	stat, open := os.Stat, os.Open
	if source.Root != "" {
		root, err := os.OpenRoot(source.Root)
		if err != nil {
			return nil, "unreadable"
		}
		defer root.Close()
		stat, open = root.Stat, root.Open
	}
	path := source.Path
	info, err := stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, "unreadable"
	}
	if info.Size() > maxSourceSize {
		return nil, "too_large"
	}
	f, err := open(path)
	if err != nil {
		return nil, "unreadable"
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSourceSize+1))
	if err != nil {
		return nil, "unreadable"
	}
	if len(b) > maxSourceSize {
		return nil, "too_large"
	}
	var certs []*x509.Certificate
	rest := b
	bad := false
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			bad = true
			continue
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		if der, err := x509.ParseCertificate(b); err == nil {
			return []*x509.Certificate{der}, ""
		}
		return nil, "no_certificate"
	}
	if bad {
		return certs, "invalid_certificate"
	}
	return certs, ""
}

func Discover(ctx context.Context, sources []Source, now time.Time) (Inventory, error) {
	out := Inventory{SchemaVersion: "1.0.0", ReportID: protocol.NewRequestID(), ObservedAt: now.UTC(), Certificates: []Certificate{}, Uses: []Use{}, Errors: []Problem{}}
	if len(sources) > 1024 {
		return out, errors.New("too many configured sources")
	}
	ids := map[string]bool{}
	for _, s := range sources {
		if !reference.MatchString(s.Reference) || !reference.MatchString(s.Service) || !reference.MatchString(s.Usage) || s.Path == "" || ids[s.Reference] {
			return out, errors.New("invalid or duplicate source reference")
		}
		ids[s.Reference] = true
	}
	known := map[string]bool{}
	for _, s := range sources {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		certs, code := readCertificates(s)
		if code != "" {
			out.Errors = append(out.Errors, Problem{s.Reference, code})
		}
		seen := map[string]bool{}
		for _, c := range certs {
			sum := sha256.Sum256(c.Raw)
			fp := hex.EncodeToString(sum[:])
			if !known[fp] {
				validity := "valid"
				if now.Before(c.NotBefore) {
					validity = "not_yet_valid"
				} else if !now.Before(c.NotAfter) {
					validity = "expired"
				}
				out.Certificates = append(out.Certificates, Certificate{fp, c.Subject.String(), c.Issuer.String(), c.NotBefore.UTC(), c.NotAfter.UTC(), c.SignatureAlgorithm.String(), c.PublicKeyAlgorithm.String(), validity})
				known[fp] = true
			}
			if !seen[fp] {
				out.Uses = append(out.Uses, Use{fp, s.Reference, s.Service, s.Usage})
				seen[fp] = true
			}
		}
	}
	sort.Slice(out.Certificates, func(i, j int) bool { return out.Certificates[i].Fingerprint < out.Certificates[j].Fingerprint })
	sort.Slice(out.Uses, func(i, j int) bool {
		if out.Uses[i].Source == out.Uses[j].Source {
			return out.Uses[i].Fingerprint < out.Uses[j].Fingerprint
		}
		return out.Uses[i].Source < out.Uses[j].Source
	})
	sort.Slice(out.Errors, func(i, j int) bool { return out.Errors[i].Source < out.Errors[j].Source })
	return out, nil
}

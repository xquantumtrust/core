// Package tlsscanner observes a single TLS handshake without sending an application request.
package tlsscanner

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	policy "github.com/xquantumtrust/core/packages/policy-engine"
	"github.com/xquantumtrust/core/packages/protocol"
)

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func Domain(input string) (string, error) {
	domain := strings.ToLower(strings.TrimSuffix(input, "."))
	parts := strings.Split(domain, ".")
	if len(domain) > 253 || len(parts) < 2 || net.ParseIP(domain) != nil {
		return "", errors.New("expected one DNS name")
	}
	for _, part := range parts {
		if !dnsLabel.MatchString(part) {
			return "", errors.New("invalid DNS label")
		}
	}
	if _, err := strconv.Atoi(parts[len(parts)-1]); err == nil {
		return "", errors.New("numeric top-level label")
	}
	return domain, nil
}

// Resolver uses absolute DNS names. All answers are checked before a numeric address is dialed.
type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type Options struct {
	Roots       *x509.CertPool
	Resolver    Resolver
	Port        int
	Timeout     time.Duration
	Concurrency int
	PublicOnly  bool
}
type Scanner struct {
	config Options
	slots  chan struct{}
}

func New(opt Options) (*Scanner, error) {
	if opt.Resolver == nil {
		opt.Resolver = net.DefaultResolver
	}
	if opt.Port == 0 {
		opt.Port = 443
	}
	if opt.Timeout == 0 {
		opt.Timeout = 5 * time.Second
	}
	if opt.Concurrency == 0 {
		opt.Concurrency = 4
	}
	if opt.Port < 1 || opt.Port > 65535 || opt.Concurrency < 1 || opt.Concurrency > 64 || opt.Timeout <= 0 || opt.Timeout > 30*time.Second {
		return nil, errors.New("invalid scan limits")
	}
	if opt.PublicOnly && opt.Port != 443 {
		return nil, errors.New("public observations require TCP 443")
	}
	return &Scanner{config: opt, slots: make(chan struct{}, opt.Concurrency)}, nil
}

var blockedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"), netip.MustParsePrefix("168.63.129.16/32"),
}
var globalV6 = netip.MustParsePrefix("2000::/3")

func PublicAddress(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" || a.Is6() && !globalV6.Contains(a) {
		return false
	}
	for _, p := range blockedNetworks {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func chain(certs []*x509.Certificate) []protocol.Certificate {
	out := make([]protocol.Certificate, 0, len(certs))
	for _, c := range certs {
		sum := sha256.Sum256(c.Raw)
		key := c.PublicKeyAlgorithm.String()
		if c.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
			key = protocol.Unknown
		}
		sig := c.SignatureAlgorithm.String()
		if c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
			sig = protocol.Unknown
		}
		out = append(out, protocol.Certificate{Subject: c.Subject.String(), Issuer: c.Issuer.String(), SHA256: hex.EncodeToString(sum[:]), NotAfter: c.NotAfter.UTC(), SignatureAlgorithm: sig, PublicKeyAlgorithm: key})
	}
	return out
}

func failure(err error) string {
	var hostname x509.HostnameError
	var trust x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var verify *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &hostname):
		return "hostname_mismatch"
	case errors.As(err, &trust):
		return "unknown_authority"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "expired"
	case errors.As(err, &verify):
		return "verification_error"
	default:
		return "connection_error"
	}
}

func (s *Scanner) Scan(ctx context.Context, input string) (report protocol.Report, err error) {
	defer func() {
		if err == nil {
			policy.Evaluate(&report)
		}
	}()
	host, err := Domain(input)
	if err != nil {
		return protocol.Report{}, err
	}
	r := protocol.NewReport(host, time.Now())
	ctx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		r.Status = failure(ctx.Err())
		return r, nil
	}
	addresses, err := s.config.Resolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		r.Status = failure(err)
		return r, nil
	}
	if len(addresses) == 0 {
		return r, nil
	}
	if s.config.PublicOnly {
		for _, a := range addresses {
			if !PublicAddress(a) {
				return r, fmt.Errorf("target has a non-public address")
			}
		}
	}
	// Keep SNI and certificate validation bound to the input, while pinning the numeric TCP peer.
	addr := net.JoinHostPort(addresses[0].Unmap().String(), strconv.Itoa(s.config.Port))
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		r.Status = failure(err)
		return r, nil
	}
	defer raw.Close()
	if s.config.PublicOnly {
		peer, ok := raw.RemoteAddr().(*net.TCPAddr)
		if !ok || !PublicAddress(peer.AddrPort().Addr()) || peer.AddrPort().Addr().Unmap() != addresses[0].Unmap() {
			return r, errors.New("target address changed")
		}
	}
	conn := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: s.config.Roots, MinVersion: tls.VersionTLS12})
	if err = conn.HandshakeContext(ctx); err != nil {
		var verify *tls.CertificateVerificationError
		if errors.As(err, &verify) {
			r.Chain = chain(verify.UnverifiedCertificates)
		}
		r.Status = failure(err)
		return r, nil
	}
	state := conn.ConnectionState()
	r.Status = "ok"
	r.Protocol = tls.VersionName(state.Version)
	r.Chain = chain(state.PeerCertificates)
	if state.CurveID != 0 {
		r.KeyExchange = state.CurveID.String()
	}
	return r, nil
}

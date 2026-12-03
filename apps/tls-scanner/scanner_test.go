package tlsscanner

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/xquantumtrust/core/packages/protocol"
)

type resolver []netip.Addr

func (r resolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) { return r, nil }

func TestObservedTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, tc := range []struct {
		name, host, status string
		roots              *x509.CertPool
	}{
		{"trusted", "example.com", "ok", roots}, {"untrusted", "example.com", "unknown_authority", x509.NewCertPool()},
		{"wrong-name", "other.example", "hostname_mismatch", roots},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(Options{Roots: tc.roots, Port: server.Listener.Addr().(*net.TCPAddr).Port, Resolver: resolver{netip.MustParseAddr("127.0.0.1")}})
			if err != nil {
				t.Fatal(err)
			}
			r, err := s.Scan(t.Context(), tc.host)
			if err != nil || r.Status != tc.status || len(r.Chain) == 0 {
				t.Fatalf("got %s chain %d err %v", r.Status, len(r.Chain), err)
			}
			if r.CertificateVerify != protocol.Unknown {
				t.Fatal("unexpected signature inference")
			}
			if tc.status == "ok" && (r.Protocol == protocol.Unknown || r.KeyExchange == protocol.Unknown) {
				t.Fatal("missing negotiation")
			}
		})
	}
}

func TestTimeoutAndQueueLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	s, _ := New(Options{Port: ln.Addr().(*net.TCPAddr).Port, Resolver: resolver{netip.MustParseAddr("127.0.0.1")}, Timeout: 300 * time.Millisecond, Concurrency: 1})
	result := make(chan string, 1)
	go func() { r, _ := s.Scan(t.Context(), "one.test"); result <- r.Status }()
	select {
	case c := <-accepted:
		defer c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("missing first connection")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
	defer cancel()
	second, _ := s.Scan(ctx, "two.test")
	if second.Status != "timeout" || <-result != "timeout" {
		t.Fatal("deadline failed")
	}
}
func TestPublicAddress(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "100.65.0.1", "169.254.169.254", "10.1.2.3", "::ffff:127.0.0.1", "fd00::1", "2002:7f00:1::", "2001:db8::1", "64:ff9b::7f00:1", "224.0.0.1"} {
		if PublicAddress(netip.MustParseAddr(host)) {
			t.Fatal(host)
		}
	}
	if !PublicAddress(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("public IP rejected")
	}
	s, _ := New(Options{PublicOnly: true, Resolver: resolver{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("127.0.0.1")}})
	if _, err := s.Scan(t.Context(), "mixed.example"); err == nil {
		t.Fatal("mixed DNS answer accepted")
	}
}

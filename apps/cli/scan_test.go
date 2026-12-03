package main

import (
	"bytes"
	"context"
	"crypto/x509"
	tlsscanner "github.com/xquantumtrust/core/apps/tls-scanner"
	"github.com/xquantumtrust/core/packages/sdk"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

type fixtureDNS struct{}

func (fixtureDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}
func TestCLI(t *testing.T) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	port := strconv.Itoa(s.Listener.Addr().(*net.TCPAddr).Port)
	makeScanner := func(o tlsscanner.Options) (observer, error) {
		o.Resolver = fixtureDNS{}
		o.Roots = roots
		return tlsscanner.New(o)
	}
	for _, tc := range []struct {
		host   string
		code   int
		status string
	}{{"example.com", 0, "ok"}, {"bad.example", 1, "hostname_mismatch"}, {"bad/path", 2, ""}} {
		var out, diag bytes.Buffer
		c := scan([]string{"--format", "json", "--port", port, tc.host}, &out, &diag, makeScanner)
		if c != tc.code {
			t.Fatal(c, diag.String())
		}
		if tc.code == 2 {
			if out.Len() != 0 || diag.Len() == 0 {
				t.Fatal("invalid input output")
			}
			continue
		}
		r, err := sdk.ReadReport(&out)
		if err != nil || r.Status != tc.status {
			t.Fatal(err, r.Status)
		}
		if tc.code == 1 && !strings.Contains(diag.String(), tc.status) {
			t.Fatal("missing diagnostic")
		}
	}
	var out, diag bytes.Buffer
	if scan([]string{"--port", port, "example.com"}, &out, &diag, makeScanner) != 0 || !strings.Contains(out.String(), "Key exchange:") {
		t.Fatal("summary output")
	}
}

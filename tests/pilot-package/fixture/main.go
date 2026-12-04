// Command fixture supplies a short-lived loopback-only enrollment service for package tests.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/xquantumtrust/core/packages/protocol"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

func main() {
	if os.Getenv("QT_ISOLATED_PACKAGE_TEST") != "1" || len(os.Args) != 2 {
		panic("isolated package test required")
	}
	dir := os.Args[1]
	write := func(name string, b []byte) {
		if e := os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			panic(e)
		}
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		panic(e)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable pilot package root"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		panic(e)
	}
	ca, e = x509.ParseCertificate(raw)
	if e != nil {
		panic(e)
	}
	pemCert := func(b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}) }
	write("ca.pem", pemCert(raw))
	serverPub, serverKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		panic(e)
	}
	serverCert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Loopback"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, serverCert, ca, serverPub, key)
	if e != nil {
		panic(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	listener, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: serverKey}}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13})
	if e != nil {
		panic(e)
	}
	token, agent, tenant := protocol.NewRequestID(), protocol.NewRequestID(), protocol.NewRequestID()
	uri, _ := url.Parse("spiffe://quantumtrust/tenants/" + tenant + "/agents/" + agent)
	write("token", []byte(token))
	write("endpoint", []byte("https://"+listener.Addr().String()))
	var mu sync.Mutex
	used := false
	s := http.Server{ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var m protocol.AgentMessage
		if r.Method != "POST" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 48<<10)).Decode(&m) != nil {
			w.WriteHeader(400)
			return
		}
		a := protocol.AgentMessage{SchemaVersion: "1.0.0", RequestID: m.RequestID}
		switch r.URL.Path {
		case "/v1/agents/enroll":
			if used || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
				w.WriteHeader(401)
				return
			}
			b, _ := pem.Decode([]byte(m.IdentityCSR))
			if b == nil {
				w.WriteHeader(400)
				return
			}
			csr, e := x509.ParseCertificateRequest(b.Bytes)
			if e != nil || csr.CheckSignature() != nil {
				w.WriteHeader(400)
				return
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: agent}, URIs: []*url.URL{uri}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter.UTC().Truncate(time.Second), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			cert, e := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, key)
			if e != nil {
				w.WriteHeader(500)
				return
			}
			used = true
			a.Kind = "identity"
			a.AgentID = agent
			a.TenantID = tenant
			a.ExpiresAt = leaf.NotAfter.Format(time.RFC3339)
			a.CertificateChain = string(pemCert(cert))
		case "/v1/agents/heartbeat":
			if m.AgentID != agent || len(r.TLS.VerifiedChains) == 0 {
				w.WriteHeader(401)
				return
			}
			write("heartbeat", []byte(agent))
			a.Kind = "ack"
			no := false
			a.Duplicate = &no
		default:
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(a)
	})}
	time.AfterFunc(3*time.Minute, func() { s.Close() })
	if e = s.Serve(listener); e != nil && e != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

package sdk

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"github.com/xquantumtrust/core/packages/protocol"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDurableOrderAuthenticatedTransport(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	d, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(d)
	if err != nil {
		t.Fatal(err)
	}
	cpub, ckey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	d, err = x509.CreateCertificate(rand.Reader, leaf, ca, cpub, key)
	if err != nil {
		t.Fatal(err)
	}
	peer := tls.Certificate{Certificate: [][]byte{d}, PrivateKey: ckey}
	clients := x509.NewCertPool()
	clients.AddCert(ca)
	msg := protocol.AgentMessage{Kind: "service-csr", ServiceID: protocol.NewRequestID(), RequestID: protocol.NewRequestID(), ServiceCSR: "fixture CSR"}
	id := protocol.NewRequestID()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "denied", 401)
			return
		}
		switch r.Method {
		case "POST":
			var m protocol.AgentMessage
			if json.NewDecoder(r.Body).Decode(&m) != nil || m.RequestID != msg.RequestID {
				http.Error(w, "bad order", 400)
				return
			}
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]string{"id": id, "state": "requested"})
		case "GET":
			if r.URL.Path != "/v1/agents/service-orders/requests/"+id {
				http.NotFound(w, r)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"id": id, "state": "delivered", "service_id": msg.ServiceID, "request_id": msg.RequestID, "serial": "123", "chain": "public fixture receipt"})
		}
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := AgentClient{config: AgentConfig{Server: server.URL, Now: func() time.Time { return now }}, http: agentHTTP(roots, []tls.Certificate{peer}), renewAt: now.Add(time.Hour)}
	defer client.Close()
	opened, err := client.Progress(ctx, msg, "")
	if err != nil || opened.ID != id || opened.State != "requested" {
		t.Fatal(opened, err)
	}
	got, err := client.Progress(ctx, msg, id)
	if err != nil || got.Receipt.Serial != "123" || got.Receipt.ServiceID != msg.ServiceID {
		t.Fatal(got, err)
	}
	wrong := msg
	wrong.RequestID = protocol.NewRequestID()
	if _, err := client.Progress(context.Background(), wrong, id); err == nil {
		t.Fatal("accepted receipt for another request")
	}
}

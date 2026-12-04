package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	discovery "github.com/xquantumtrust/core/packages/crypto-discovery"
	"github.com/xquantumtrust/core/packages/protocol"
	"github.com/xquantumtrust/core/packages/sdk"
)

func TestAgentCLIAndRecovery(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable identity root"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, root, root, pub, private)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	identityRoots := x509.NewCertPool()
	identityRoots.AddCert(root)
	tenant, agent := protocol.NewRequestID(), protocol.NewRequestID()
	uri, _ := url.Parse("spiffe://quantumtrust/tenants/" + tenant + "/agents/" + agent)
	token := protocol.NewRequestID()
	var enroll, beats atomic.Int32
	var renewed atomic.Int32
	var renewalReply protocol.AgentMessage
	var acceptedSerial atomic.Int64
	acceptedSerial.Store(2)
	var reject, interrupt atomic.Bool
	observed := make(chan string, 12)
	var inventoryMu sync.Mutex
	inventories := map[string]int{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 100<<10))
		if err != nil {
			t.Error(err)
			return
		}
		if r.URL.Path == "/v1/agents/inventory" {
			if len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "" {
				w.WriteHeader(401)
				return
			}
			var report discovery.Inventory
			if json.Unmarshal(body, &report) != nil || !protocol.ValidID(report.ReportID) || bytes.Contains(body, []byte("PRIVATE KEY")) {
				w.WriteHeader(400)
				return
			}
			inventoryMu.Lock()
			defer inventoryMu.Unlock()
			inventories[report.ReportID]++
			if len(inventories) == 1 && inventories[report.ReportID] == 1 {
				w.WriteHeader(503)
				return
			}
			outcome := "accepted"
			if inventories[report.ReportID] > 1 {
				outcome = "duplicate"
			}
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(map[string]string{"reportId": report.ReportID, "outcome": outcome})
			return
		}
		msg, err := protocol.DecodeAgentMessage(body)
		if err != nil || bytes.Contains(body, []byte("PRIVATE KEY")) {
			t.Error("invalid outbound envelope")
			w.WriteHeader(400)
			return
		}
		out := protocol.AgentMessage{SchemaVersion: "1.0.0", RequestID: msg.RequestID}
		switch r.URL.Path {
		case "/v1/agents/enroll", "/v1/agents/renew":
			rotating := r.URL.Path == "/v1/agents/renew"
			if rotating {
				if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].SerialNumber.Int64() != 2 || msg.Kind != "renew-identity" {
					w.WriteHeader(401)
					return
				}
				if renewed.Load() != 0 {
					if msg.RequestID != renewalReply.RequestID {
						w.WriteHeader(409)
						return
					}
					json.NewEncoder(w).Encode(renewalReply)
					return
				}
			} else if enroll.Add(1) != 1 || r.Header.Get("Authorization") != "Bearer "+token {
				w.WriteHeader(401)
				return
			}
			block, _ := pem.Decode([]byte(msg.IdentityCSR))
			if block == nil {
				t.Error("missing CSR")
				return
			}
			csr, err := x509.ParseCertificateRequest(block.Bytes)
			if err != nil || csr.CheckSignature() != nil {
				t.Error("invalid CSR")
				return
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: agent}, URIs: []*url.URL{uri}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			if rotating {
				leaf.SerialNumber = big.NewInt(3)
				leaf.NotAfter = now.Add(58 * time.Minute)
			}
			der, err := x509.CreateCertificate(rand.Reader, leaf, root, csr.PublicKey, private)
			if err != nil {
				t.Error(err)
				return
			}
			out.Kind = "identity"
			out.AgentID = agent
			out.TenantID = tenant
			out.ExpiresAt = leaf.NotAfter.Format(time.RFC3339)
			out.CertificateChain = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
			if rotating {
				renewalReply = out
				renewed.Add(1)
				acceptedSerial.Store(3)
				w.WriteHeader(503)
				return
			}
		case "/v1/agents/heartbeat":
			if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].SerialNumber.Int64() != acceptedSerial.Load() || r.TLS.PeerCertificates[0].URIs[0].String() != uri.String() || r.Header.Get("Authorization") != "" || msg.AgentID != agent || reject.Load() {
				w.WriteHeader(401)
				return
			}
			observed <- msg.RequestID
			if interrupt.Swap(false) {
				w.WriteHeader(503)
				return
			}
			beats.Add(1)
			out.Kind = "ack"
			duplicate := false
			out.Duplicate = &duplicate
		default:
			w.WriteHeader(404)
			return
		}
		if err := json.NewEncoder(w).Encode(out); err != nil {
			t.Error(err)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: identityRoots}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Certificate())
	cfg := sdk.AgentConfig{Server: server.URL, StateDir: filepath.Join(dir, "agent"), ServerRoots: identityRoots, IdentityRoots: identityRoots}
	if _, err := sdk.OpenAgent(t.Context(), cfg, func() (string, error) { return token, nil }); err == nil || enroll.Load() != 0 {
		t.Fatal("untrusted server received enrollment")
	}
	cfg.ServerRoots = serverRoots
	write := func(file string, data []byte) string {
		path := filepath.Join(dir, file)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	caFile := write("issuer.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	tlsFile := write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	tokenFile := write("token", []byte(token))
	args := []string{"--once", "--server", server.URL, "--state", cfg.StateDir, "--server-ca", tlsFile, "--identity-ca", caFile, "--token-file", tokenFile}
	log, err := os.CreateTemp(dir, "agent-log")
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = log
	defer func() { os.Stdout = old; log.Close() }()
	if err := runAgent(args); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(tokenFile); err != nil {
		t.Fatal(err)
	}
	if err := runAgent(args); err != nil {
		t.Fatal(err)
	}
	printed, err := os.ReadFile(log.Name())
	if err != nil {
		t.Fatal(err)
	}
	if string(printed) != strings.Repeat("online "+agent+"\n", 2) {
		t.Fatal("unexpected agent log content")
	}
	if enroll.Load() != 1 || beats.Load() != 2 {
		t.Fatal("identity was not reused")
	}
	<-observed
	<-observed
	path := filepath.Join(cfg.StateDir, "identity", "state.json")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe identity permissions")
	}
	contents, err := os.ReadFile(path)
	if err != nil || bytes.Contains(contents, []byte(token)) {
		t.Fatal("token retained in agent state")
	}
	client, err := sdk.OpenAgent(t.Context(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	collect := func(ctx context.Context, at time.Time) (discovery.Inventory, error) {
		return discovery.Discover(ctx, []discovery.Source{{Reference: "own-cert", Service: "registered", Usage: "server", Path: tlsFile}}, at)
	}
	cycle, err := client.SyncInventory(t.Context(), 2, collect)
	if err != nil || cycle.State != "queued" {
		t.Fatal("offline sample lost", cycle, err)
	}
	restarted, err := sdk.OpenAgent(t.Context(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	cycle, err = restarted.SyncInventory(t.Context(), 2, collect)
	restarted.Close()
	if err != nil || cycle.Delivered != 2 || cycle.Queued != 0 {
		t.Fatal("mTLS replay failed", cycle, err)
	}
	inventoryMu.Lock()
	unique := len(inventories)
	deliveries := 0
	for _, n := range inventories {
		deliveries += n
	}
	inventoryMu.Unlock()
	if unique != 2 || deliveries != 3 {
		t.Fatal("expected one repeated acknowledgement and two logical samples")
	}
	interrupt.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- client.Run(ctx, "test", time.Minute) }()
	next := func() string {
		select {
		case id := <-observed:
			return id
		case <-ctx.Done():
			t.Fatal("agent did not reconnect")
			return ""
		}
	}
	first, second := next(), next()
	if first != second || time.Since(start) < time.Second {
		t.Fatal("unbounded or non-idempotent reconnect")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	reject.Store(true)
	if err := client.Heartbeat(t.Context(), protocol.NewRequestID(), "test"); !errors.Is(err, sdk.ErrRejected) {
		t.Fatal("revocation was not reported", err)
	}
	cfg.Now = func() time.Time { return now.Add(31 * time.Minute) }
	if _, err := sdk.OpenAgent(t.Context(), cfg, nil); !errors.Is(err, sdk.ErrExpired) {
		t.Fatal("expiry was not reported", err)
	}
	reject.Store(false)
	cfg.Now = func() time.Time { return now.Add(22 * time.Minute) }
	rotating, err := sdk.OpenAgent(t.Context(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rotating.Heartbeat(t.Context(), protocol.NewRequestID(), "renew"); !errors.Is(err, sdk.ErrUnavailable) {
		t.Fatal("missing simulated response loss", err)
	}
	rotating.Close()
	resumed, err := sdk.OpenAgent(t.Context(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	if err := resumed.Heartbeat(t.Context(), protocol.NewRequestID(), "renew"); err != nil {
		t.Fatal(err)
	}
	if renewed.Load() != 1 || enroll.Load() != 1 {
		t.Fatal("duplicate identity rotation")
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "identity", "renewal.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pending renewal left behind")
	}
}

package sdk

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
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/flock"
	"github.com/xquantumtrust/core/internal/localstate"
	"github.com/xquantumtrust/core/packages/protocol"
)

var ErrExpired = errors.New("agent identity expired")
var ErrRejected = errors.New("agent identity or enrollment rejected")
var ErrUnavailable = errors.New("agent service temporarily unavailable")

type AgentConfig struct {
	Server                     string
	StateDir                   string
	ServerRoots, IdentityRoots *x509.CertPool
	Now                        func() time.Time
}
type identityState struct {
	Server    string
	Key       []byte
	RequestID string
	Identity  protocol.AgentMessage
}
type AgentClient struct {
	mu      sync.Mutex
	id      string
	renewAt time.Time
	config  AgentConfig
	state   identityState
	http    *http.Client
}

func agentHTTP(roots *x509.CertPool, certs []tls.Certificate) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: certs}, TLSHandshakeTimeout: 4 * time.Second, IdleConnTimeout: 30 * time.Second}, Timeout: 8 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
}
func (c *AgentClient) post(ctx context.Context, path, token string, m protocol.AgentMessage) (protocol.AgentMessage, error) {
	var out protocol.AgentMessage
	payload, err := json.Marshal(m)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.config.Server+path, bytes.NewReader(payload))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		var verify *tls.CertificateVerificationError
		if errors.As(err, &verify) {
			return out, fmt.Errorf("server trust: %w", verify)
		}
		return out, fmt.Errorf("%w: transport", ErrUnavailable)
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == 401 || res.StatusCode == 403:
		return out, ErrRejected
	case res.StatusCode == 429 || res.StatusCode >= 500:
		return out, ErrUnavailable
	case res.StatusCode < 200 || res.StatusCode >= 300:
		return out, fmt.Errorf("agent request rejected (HTTP %d)", res.StatusCode)
	}
	out, err = ReadAgentMessage(res.Body)
	if err == nil && out.RequestID != m.RequestID {
		return out, errors.New("request ID mismatch")
	}
	return out, err
}
func (c *AgentClient) verifiedKeypair() (tls.Certificate, error) {
	m := c.state.Identity
	cert, err := tls.X509KeyPair([]byte(m.CertificateChain), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: c.state.Key}))
	if err != nil {
		return cert, errors.New("identity chain does not match its local key")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return cert, err
	}
	if !c.config.Now().Before(leaf.NotAfter) {
		return cert, ErrExpired
	}
	expires, err := time.Parse(time.RFC3339Nano, m.ExpiresAt)
	if err != nil || !expires.Equal(leaf.NotAfter) || leaf.IsCA {
		return cert, errors.New("unexpected identity certificate profile")
	}
	inter := x509.NewCertPool()
	for _, raw := range cert.Certificate[1:] {
		v, err := x509.ParseCertificate(raw)
		if err != nil {
			return cert, err
		}
		inter.AddCert(v)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: c.config.IdentityRoots, Intermediates: inter, CurrentTime: c.config.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return cert, err
	}
	if !protocol.ValidID(m.AgentID) || !protocol.ValidID(m.TenantID) || len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://quantumtrust/tenants/"+m.TenantID+"/agents/"+m.AgentID {
		return cert, errors.New("unexpected identity URI")
	}
	cert.Leaf = leaf
	return cert, nil
}
func OpenAgent(ctx context.Context, cfg AgentConfig, token func() (string, error)) (*AgentClient, error) {
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("expected an HTTPS origin")
	}
	cfg.Server = strings.TrimSuffix(cfg.Server, "/")
	if cfg.ServerRoots == nil || cfg.IdentityRoots == nil || cfg.StateDir == "" {
		return nil, errors.New("explicit roots and state directory required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := localstate.Directory(cfg.StateDir); err != nil {
		return nil, err
	}
	dir := filepath.Join(cfg.StateDir, "identity")
	if err := localstate.Directory(dir); err != nil {
		return nil, err
	}
	lock := flock.New(filepath.Join(dir, "identity.lock"))
	ok, err := lock.TryLockContext(ctx, 20*time.Millisecond)
	if err != nil || !ok {
		return nil, errors.New("identity lock unavailable")
	}
	defer lock.Unlock()
	path := filepath.Join(dir, "state.json")
	c := &AgentClient{config: cfg, http: agentHTTP(cfg.ServerRoots, nil)}
	defer c.http.CloseIdleConnections()
	err = localstate.Read(path, 128<<10, &c.state)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		key, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, err
		}
		c.state = identityState{Server: cfg.Server, Key: key, RequestID: protocol.NewRequestID()}
		if err := localstate.Write(path, c.state); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if c.state.Server != cfg.Server {
		return nil, errors.New("identity belongs to a different server")
	}
	enrolling := c.state.Identity.AgentID == ""
	if enrolling {
		if token == nil {
			return nil, errors.New("an enrollment token is required")
		}
		t, err := token()
		if err != nil || strings.TrimSpace(t) == "" {
			return nil, errors.New("enrollment token unavailable")
		}
		key, err := x509.ParsePKCS8PrivateKey(c.state.Key)
		if err != nil {
			return nil, errors.New("invalid local identity key")
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "QuantumTrust agent"}}, key)
		if err != nil {
			return nil, err
		}
		req := protocol.AgentMessage{SchemaVersion: "1.0.0", Kind: "enroll", RequestID: c.state.RequestID, IdentityCSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))}
		m, err := c.post(ctx, "/v1/agents/enroll", strings.TrimSpace(t), req)
		if err != nil {
			return nil, err
		}
		if m.Kind != "identity" {
			return nil, errors.New("unexpected enrollment response")
		}
		c.state.Identity = m
	}
	cert, err := c.verifiedKeypair()
	if err != nil {
		return nil, err
	}
	if enrolling {
		if err := localstate.Write(path, c.state); err != nil {
			return nil, err
		}
	}
	c.http = agentHTTP(cfg.ServerRoots, []tls.Certificate{cert})
	c.id = c.state.Identity.AgentID
	c.renewAt = renewalTime(cert.Leaf)
	return c, nil
}
func (c *AgentClient) Close()     { c.mu.Lock(); defer c.mu.Unlock(); c.http.CloseIdleConnections() }
func (c *AgentClient) ID() string { return c.id }

// Order submits a service CSR over the enrolled mTLS connection.
func (c *AgentClient) Order(ctx context.Context, request protocol.AgentMessage) (protocol.AgentMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refresh(ctx); err != nil {
		return protocol.AgentMessage{}, err
	}
	if request.Kind != "service-csr" {
		return protocol.AgentMessage{}, errors.New("service CSR required")
	}
	result, err := c.post(ctx, "/v1/agents/service-orders", "", request)
	if err == nil && (result.Kind != "service-certificate" || result.ServiceID != request.ServiceID) {
		return result, errors.New("unexpected service receipt")
	}
	return result, err
}
func (c *AgentClient) Heartbeat(ctx context.Context, requestID, version string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refresh(ctx); err != nil {
		return err
	}
	end, err := time.Parse(time.RFC3339, c.state.Identity.ExpiresAt)
	if err != nil || !c.config.Now().Before(end) {
		return ErrExpired
	}
	m, err := c.post(ctx, "/v1/agents/heartbeat", "", protocol.AgentMessage{SchemaVersion: "1.0.0", Kind: "heartbeat", RequestID: requestID, AgentID: c.ID(), ObservedAt: c.config.Now().UTC().Format(time.RFC3339Nano), AgentVersion: version})
	if err == nil && m.Kind != "ack" {
		return errors.New("unexpected heartbeat response")
	}
	return err
}

// Run retries transient failures using the same request ID and bounded exponential backoff.
func (c *AgentClient) Run(ctx context.Context, version string, period time.Duration) error {
	if period <= 0 {
		return errors.New("heartbeat interval must be positive")
	}
	delay := time.Second
	id := protocol.NewRequestID()
	for {
		err := c.Heartbeat(ctx, id, version)
		wait := period
		if err == nil {
			delay = time.Second
			id = protocol.NewRequestID()
		} else if errors.Is(err, ErrUnavailable) {
			wait = delay
			delay = min(delay*2, 30*time.Second)
		} else {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

package sdk

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
	"github.com/xquantumtrust/core/internal/localstate"
	"github.com/xquantumtrust/core/packages/protocol"
)

type pendingIdentity struct {
	Previous, RequestID, CSR string
	NewKey                   []byte
}

func renewalTime(cert *x509.Certificate) time.Time {
	window := min(cert.NotAfter.Sub(cert.NotBefore)/3, 6*time.Hour)
	return cert.NotAfter.Add(-window)
}
func (c *AgentClient) activateIdentity(state identityState, cert tls.Certificate) {
	c.http.CloseIdleConnections()
	c.state = state
	c.http = agentHTTP(c.config.ServerRoots, []tls.Certificate{cert})
	c.renewAt = renewalTime(cert.Leaf)
}

// refresh holds the identity file lock until the validated replacement has been published atomically.
func (c *AgentClient) refresh(ctx context.Context) error {
	if c.config.Now().Before(c.renewAt) {
		return nil
	}
	dir := filepath.Join(c.config.StateDir, "identity")
	lock := flock.New(filepath.Join(dir, "identity.lock"))
	ok, err := lock.TryLockContext(ctx, 20*time.Millisecond)
	if err != nil || !ok {
		return ErrUnavailable
	}
	defer lock.Unlock()
	path := filepath.Join(dir, "state.json")
	var latest identityState
	if err := localstate.Read(path, 128<<10, &latest); err != nil {
		return err
	}
	if latest.Server != c.config.Server || latest.Identity.AgentID != c.id || latest.Identity.TenantID != c.state.Identity.TenantID {
		return errors.New("identity binding changed")
	}
	// Another process may already have completed the renewal.
	if latest.Identity.RequestID != c.state.Identity.RequestID {
		probe := AgentClient{state: latest, config: c.config}
		pair, err := probe.verifiedKeypair()
		if err != nil {
			return err
		}
		c.activateIdentity(latest, pair)
		if c.config.Now().Before(c.renewAt) {
			return nil
		}
	}
	expiry, err := time.Parse(time.RFC3339Nano, latest.Identity.ExpiresAt)
	if err != nil || !c.config.Now().Before(expiry) {
		return ErrExpired
	}
	pendingPath := filepath.Join(dir, "renewal.json")
	var p pendingIdentity
	err = localstate.Read(pendingPath, 128<<10, &p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) || p.Previous != latest.Identity.RequestID {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		key, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return err
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "QuantumTrust agent"}}, priv)
		if err != nil {
			return err
		}
		p = pendingIdentity{latest.Identity.RequestID, protocol.NewRequestID(), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), key}
		if err := localstate.Write(pendingPath, p); err != nil {
			return err
		}
	}
	response, err := c.post(ctx, "/v1/agents/renew", "", protocol.AgentMessage{SchemaVersion: "1.0.0", Kind: "renew-identity", RequestID: p.RequestID, IdentityCSR: p.CSR})
	if err != nil {
		return err
	}
	if response.Kind != "identity" || response.AgentID != c.id || response.TenantID != latest.Identity.TenantID {
		return errors.New("invalid replacement identity")
	}
	next := identityState{Server: latest.Server, Key: p.NewKey, RequestID: latest.RequestID, Identity: response}
	probe := AgentClient{state: next, config: c.config}
	pair, err := probe.verifiedKeypair()
	if err != nil {
		return err
	}
	if !c.config.Now().Before(renewalTime(pair.Leaf)) {
		return errors.New("issuer returned an identity already within the renewal window")
	}
	if err := localstate.Write(path, next); err != nil {
		return err
	}
	c.activateIdentity(next, pair)
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

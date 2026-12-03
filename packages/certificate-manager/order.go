// Package certificates keeps local service credentials and pending requests together.
package certificates

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
	provider "github.com/xquantumtrust/core/packages/crypto-provider"
	"github.com/xquantumtrust/core/packages/protocol"
)

type orderState struct {
	Name    string                `json:"name"`
	Key     []byte                `json:"pkcs8"`
	Message protocol.AgentMessage `json:"message"`
}

func ensureDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	i, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !i.IsDir() || i.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("state directory must be private")
	}
	return nil
}
func readState(path string) (orderState, error) {
	var state orderState
	info, err := os.Lstat(path)
	if err != nil {
		return state, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 100<<10 {
		return state, errors.New("unsafe order state")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(raw, &state)
	if err != nil {
		return state, errors.New("invalid order state")
	}
	b, _ := pem.Decode([]byte(state.Message.ServiceCSR))
	if b == nil {
		return state, errors.New("missing local CSR")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return state, err
	}
	pub, err := provider.Public(state.Key)
	if err != nil {
		return state, err
	}
	if csr.CheckSignature() != nil || !bytes.Equal(csr.RawSubjectPublicKeyInfo, pub) || len(csr.DNSNames) != 1 || csr.DNSNames[0] != state.Name || !protocol.ValidID(state.Message.RequestID) {
		return state, errors.New("inconsistent key, CSR or order ID")
	}
	return state, nil
}
func writeState(dir, path string, state orderState) error {
	temp := filepath.Join(dir, "pending.new")
	// The process lock makes this the only writer. An interrupted, unpublished file is safe to replace.
	if err := os.Remove(temp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(temp)
	if err = json.NewEncoder(f).Encode(state); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(temp, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// PrepareService publishes a single durable request before returning the public envelope.
// The same pending order is returned after a restart or concurrent trigger.
func PrepareService(ctx context.Context, root, id, name, profile string, p provider.Provider) (protocol.AgentMessage, error) {
	var empty protocol.AgentMessage
	if !protocol.ValidID(id) {
		return empty, errors.New("invalid service ID")
	}
	if err := ensureDirectory(root); err != nil {
		return empty, err
	}
	parent := filepath.Join(root, "services")
	if err := ensureDirectory(parent); err != nil {
		return empty, err
	}
	dir := filepath.Join(parent, id)
	if err := ensureDirectory(dir); err != nil {
		return empty, err
	}
	lock := flock.New(filepath.Join(dir, "state.lock"))
	ok, err := lock.TryLockContext(ctx, 10*time.Millisecond)
	if err != nil {
		return empty, err
	}
	if !ok {
		return empty, errors.New("order state busy")
	}
	defer lock.Unlock()
	path := filepath.Join(dir, "pending.json")
	s, err := readState(path)
	if err == nil {
		if s.Name != name || s.Message.Profile != profile || s.Message.ServiceID != id {
			return empty, errors.New("pending order uses a different service profile")
		}
		return s.Message, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	key, err := p.Generate(ctx, profile)
	if err != nil {
		return empty, err
	}
	csr, err := p.CSR(ctx, key, name)
	if err != nil {
		return empty, err
	}
	msg := protocol.AgentMessage{SchemaVersion: "1.0.0", Kind: "service-csr", RequestID: protocol.NewRequestID(), ServiceID: id, Profile: profile,
		ServiceCSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))}
	if err = writeState(dir, path, orderState{Name: name, Key: key, Message: msg}); err != nil {
		return empty, err
	}
	return msg, nil
}

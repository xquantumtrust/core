package certificates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"github.com/gofrs/flock"
	"github.com/xquantumtrust/core/internal/localstate"
	"github.com/xquantumtrust/core/packages/protocol"
	"os"
	"path/filepath"
	"time"
)

func verifiedChain(key []byte, result protocol.AgentMessage, name string, roots *x509.CertPool, now time.Time) ([]byte, error) {
	if roots == nil {
		return nil, errors.New("service trust roots required")
	}
	pair, err := tls.X509KeyPair([]byte(result.CertificateChain), key)
	if err != nil {
		return nil, errors.New("issued certificate does not match the service key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if leaf.IsCA || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != name || leaf.SerialNumber.Text(16) != result.Serial {
		return nil, errors.New("unexpected service certificate identity")
	}
	intermediates := x509.NewCertPool()
	for _, b := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, err
		}
		intermediates.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: name, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err != nil {
		return nil, err
	}
	var served []byte
	for _, c := range chains[0][:len(chains[0])-1] {
		served = append(served, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if len(served) == 0 {
		return nil, errors.New("expected separate service issuer")
	}
	return served, nil
}

func writePrivate(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(body); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}
func directorySync(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// InstallIssued checks the receipt against the durable order and publishes both files together.
func InstallIssued(ctx context.Context, root string, result protocol.AgentMessage, roots *x509.CertPool, now time.Time) error {
	return install(ctx, root, result, roots, now, nil, "pending.json")
}

// ActivateIssued verifies the live peer after reload and restores the previous generation on failure.
func ActivateIssued(ctx context.Context, root string, result protocol.AgentMessage, roots *x509.CertPool, now time.Time, target Target) error {
	if target == nil {
		return errors.New("service reload target required")
	}
	return install(ctx, root, result, roots, now, target, "pending.json")
}

func install(ctx context.Context, root string, result protocol.AgentMessage, roots *x509.CertPool, now time.Time, target Target, stateFile string) error {
	if result.Kind != "service-certificate" || !protocol.ValidID(result.ServiceID) || !protocol.ValidID(result.RequestID) {
		return errors.New("invalid service receipt")
	}
	dir := filepath.Join(root, "services", result.ServiceID)
	lock := flock.New(filepath.Join(dir, "state.lock"))
	ok, err := lock.TryLockContext(ctx, 20*time.Millisecond)
	if err != nil || !ok {
		return errors.New("service state lock unavailable")
	}
	defer lock.Unlock()
	if err := recoverActivation(ctx, dir, roots, target); err != nil {
		return err
	}
	s, err := readState(filepath.Join(dir, stateFile))
	if err != nil {
		return err
	}
	if s.Message.RequestID != result.RequestID || s.Message.ServiceID != result.ServiceID {
		return errors.New("receipt does not match pending order")
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: s.Key})
	chain, err := verifiedChain(key, result, s.Name, roots, now)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(chain)
	generation := "cert-" + hex.EncodeToString(digest[:])
	path := filepath.Join(dir, generation)
	files := map[string][]byte{"chain.pem": chain, "service.key": key}
	group, err := generationProfile(dir, s.Migration)
	if err != nil {
		return err
	}
	if group != "" {
		verifier, ok := target.(profileTarget)
		if !ok {
			return errors.New("profile-aware service health check required")
		}
		files["qt-profile.conf"] = policyBytes(group)
		target = stagedTarget{target, verifier, group, result.Serial}
	}
	if _, err = os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		staging, err := os.MkdirTemp(dir, ".certificate-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(staging)
		for name, contents := range files {
			if err := writePrivate(filepath.Join(staging, name), contents); err != nil {
				return err
			}
		}
		if err := directorySync(staging); err != nil {
			return err
		}
		if err := os.Rename(staging, path); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else {
		if err := localstate.Directory(path); err != nil {
			return err
		}
		for name, contents := range files {
			p := filepath.Join(path, name)
			info, err := os.Lstat(p)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != int64(len(contents)) {
				return errors.New("unsafe installed service material")
			}
			data, err := os.ReadFile(p)
			if err != nil || !bytes.Equal(data, contents) {
				return errors.New("installed service material was changed")
			}
		}
	}
	return activate(ctx, dir, generation, s.Name, result.Serial, roots, target)
}

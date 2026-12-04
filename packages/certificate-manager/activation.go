package certificates

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"github.com/xquantumtrust/core/internal/localstate"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Target is the explicitly configured local service for this certificate.
type Target interface {
	Reload(context.Context) error
	Verify(context.Context, string, string, *x509.CertPool) error
}
type activation struct{ Previous, Candidate, Name string }

var generationName = regexp.MustCompile("^cert-[a-f0-9]{64}$")

func currentGeneration(dir string) (string, error) {
	g, err := os.Readlink(filepath.Join(dir, "current"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil || !generationName.MatchString(g) {
		return "", errors.New("invalid active service generation")
	}
	return g, nil
}
func selectGeneration(dir, generation string) error {
	path := filepath.Join(dir, "current")
	if generation == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return directorySync(dir)
	}
	if !generationName.MatchString(generation) {
		return errors.New("invalid service generation")
	}
	tmp := filepath.Join(dir, ".switch")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Symlink(generation, tmp); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return directorySync(dir)
}
func generationSerial(dir, g string) (string, error) {
	if !generationName.MatchString(g) {
		return "", errors.New("invalid previous generation")
	}
	b, err := os.ReadFile(filepath.Join(dir, g, "chain.pem"))
	if err != nil {
		return "", err
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return "", errors.New("invalid previous certificate")
	}
	c, err := x509.ParseCertificate(p.Bytes)
	if err != nil {
		return "", err
	}
	return c.SerialNumber.Text(16), nil
}
func finishActivation(dir string) error {
	if err := os.Remove(filepath.Join(dir, "activation.json")); err != nil {
		return err
	}
	return directorySync(dir)
}
func restore(ctx context.Context, dir string, a activation, roots *x509.CertPool, target Target) error {
	if err := selectGeneration(dir, a.Previous); err != nil {
		return err
	}
	if a.Previous != "" {
		serial, err := generationSerial(dir, a.Previous)
		if err != nil {
			return err
		}
		if err := target.Reload(ctx); err != nil {
			return err
		}
		if err := target.Verify(ctx, a.Name, serial, roots); err != nil {
			return err
		}
	}
	return finishActivation(dir)
}
func recoverActivation(ctx context.Context, dir string, roots *x509.CertPool, target Target) error {
	var a activation
	err := localstate.Read(filepath.Join(dir, "activation.json"), 4096, &a)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if target == nil || roots == nil || !generationName.MatchString(a.Candidate) || (a.Previous != "" && !generationName.MatchString(a.Previous)) {
		return errors.New("reload target and valid journal required to recover service")
	}
	return restore(ctx, dir, a, roots, target)
}
func activate(ctx context.Context, dir, candidate, name, serial string, roots *x509.CertPool, target Target) error {
	before, err := currentGeneration(dir)
	if err != nil {
		return err
	}
	if target == nil {
		if before == candidate {
			return nil
		}
		return selectGeneration(dir, candidate)
	}
	if before == candidate {
		if err := target.Verify(ctx, name, serial, roots); err == nil {
			return nil
		}
		if err := target.Reload(ctx); err != nil {
			return err
		}
		return target.Verify(ctx, name, serial, roots)
	}
	a := activation{Previous: before, Candidate: candidate, Name: name}
	if err := localstate.Write(filepath.Join(dir, "activation.json"), a); err != nil {
		return err
	}
	if err = selectGeneration(dir, candidate); err == nil {
		if err = target.Reload(ctx); err == nil {
			err = target.Verify(ctx, name, serial, roots)
		}
	}
	if err == nil {
		return finishActivation(dir)
	}
	recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
	defer cancel()
	if fallback := restore(recovery, dir, a, roots, target); fallback != nil {
		return errors.Join(err, errors.New("service rollback pending"), fallback)
	}
	return err
}

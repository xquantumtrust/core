package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func (p OpenSSL) run(ctx context.Context, files map[string][]byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "qt-openssl-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			return nil, err
		}
	}
	binary := p.Binary
	if binary == "" {
		binary = "openssl"
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("OpenSSL %s failed: %w", args[0], err)
	}
	return out, nil
}
func (p OpenSSL) Generate(ctx context.Context, profile string) ([]byte, error) {
	if _, err := parameters(profile); err != nil {
		return nil, err
	}
	key, err := p.run(ctx, nil, "genpkey", "-algorithm", profile, "-provparam", "ml-dsa.output_formats=seed-only", "-outform", "DER")
	if err != nil {
		return nil, err
	}
	if _, err := privateKey(key); err != nil {
		return nil, err
	}
	return key, nil
}
func (p OpenSSL) CSR(ctx context.Context, key []byte, dns string) ([]byte, error) {
	if !nameOK(dns) {
		return nil, errors.New("invalid service DNS name")
	}
	if _, err := privateKey(key); err != nil {
		return nil, err
	}
	return p.run(ctx, map[string][]byte{"key.der": key}, "req", "-new", "-key", "key.der", "-keyform", "DER", "-subj", "/CN="+dns, "-addext", "subjectAltName=DNS:"+dns, "-outform", "DER")
}
func (p OpenSSL) Sign(ctx context.Context, key, msg []byte) ([]byte, error) {
	if _, err := privateKey(key); err != nil {
		return nil, err
	}
	return p.run(ctx, map[string][]byte{"key.der": key, "message": msg}, "pkeyutl", "-sign", "-rawin", "-keyform", "DER", "-inkey", "key.der", "-in", "message")
}
func (p OpenSSL) Verify(ctx context.Context, key, msg, sig []byte) error {
	if _, err := publicKey(key); err != nil {
		return err
	}
	_, err := p.run(ctx, map[string][]byte{"public.der": key, "message": msg, "signature": sig}, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey", "public.der", "-in", "message", "-sigfile", "signature")
	return err
}

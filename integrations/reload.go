package integrations

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/netip"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

type ReloadTarget struct{ Profile, Address, Config, Container, TrustFile string }

var containerName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")

func (t ReloadTarget) Validate() error {
	addr, err := netip.ParseAddrPort(t.Address)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return errors.New("local TLS health address required")
	}
	if t.TrustFile == "" {
		return errors.New("service trust bundle required")
	}
	switch t.Profile {
	case "nginx", "apache":
		if t.Container != "" || (t.Config != "" && (!filepath.IsAbs(t.Config) || filepath.Clean(t.Config) != t.Config)) {
			return errors.New("invalid local reload configuration")
		}
	case "docker":
		if !containerName.MatchString(t.Container) || t.Config != "" {
			return errors.New("specific Docker container name required")
		}
	default:
		return errors.New("unknown reload profile")
	}
	return nil
}
func (t ReloadTarget) Reload(ctx context.Context) error {
	if err := t.Validate(); err != nil {
		return err
	}
	budget, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	program := "nginx"
	args := []string{"-s", "reload"}
	switch t.Profile {
	case "nginx":
		if t.Config != "" {
			args = append(args, "-c", t.Config)
		}
	case "apache":
		program = "apachectl"
		args = []string{"-k", "graceful"}
		if t.Config != "" {
			args = append(args, "-f", t.Config)
		}
	case "docker":
		program = "docker"
		args = []string{"kill", "--signal=HUP", "--", t.Container}
	}
	if err := exec.CommandContext(budget, program, args...).Run(); err != nil {
		return errors.New("configured service reload failed")
	}
	return nil
}

type handshakeOutput struct{ bytes.Buffer }

func (w *handshakeOutput) Write(b []byte) (int, error) {
	if w.Len()+len(b) > 256<<10 {
		return 0, errors.New("TLS certificate chain too large")
	}
	return w.Buffer.Write(b)
}
func (t ReloadTarget) verifiedPeer(ctx context.Context, name, serial string, roots *x509.CertPool) bool {
	cmd := exec.CommandContext(ctx, "openssl", "s_client", "-tls1_3", "-connect", t.Address, "-servername", name, "-verify_hostname", name, "-verify_return_error", "-no-CAfile", "-no-CApath", "-no-CAstore", "-CAfile", t.TrustFile, "-showcerts", "-no_ticket")
	var output handshakeOutput
	cmd.Stdout = &output
	if cmd.Run() != nil {
		return false
	}
	raw := output.Bytes()
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for {
		b, rest := pem.Decode(raw)
		if b == nil {
			break
		}
		raw = rest
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return false
		}
		if leaf == nil {
			leaf = c
		} else {
			intermediates.AddCert(c)
		}
	}
	if leaf == nil || leaf.SerialNumber.Text(16) != serial {
		return false
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err == nil
}
func (t ReloadTarget) Verify(ctx context.Context, name, serial string, roots *x509.CertPool) error {
	if err := t.Validate(); err != nil {
		return err
	}
	if roots == nil || name == "" || serial == "" {
		return errors.New("missing TLS verification identity")
	}
	budget, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	for {
		attempt, cancel := context.WithTimeout(budget, time.Second)
		ok := t.verifiedPeer(attempt, name, serial, roots)
		cancel()
		if ok {
			return nil
		}
		select {
		case <-budget.Done():
			return errors.New("local TLS peer did not serve expected verified serial on port " + strconv.Itoa(int(netip.MustParseAddrPort(t.Address).Port())))
		case <-time.After(100 * time.Millisecond):
		}
	}
}

package certificates

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xquantumtrust/core/integrations"
	"github.com/xquantumtrust/core/internal/localstate"
	ca "github.com/xquantumtrust/core/packages/ca-core"
	provider "github.com/xquantumtrust/core/packages/crypto-provider"
	"github.com/xquantumtrust/core/packages/protocol"
)

func command(t *testing.T, name string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	output, err := os.CreateTemp("", "qt-reload-log-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(output.Name())
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = output, output
	err = cmd.Run()
	output.Close()
	b, readErr := os.ReadFile(output.Name())
	if readErr != nil {
		t.Fatal(readErr)
	}
	if err != nil {
		t.Fatalf("%s: %v: %s", name, err, b)
	}
	return strings.TrimSpace(string(b))
}
func fixtureService(t *testing.T, profile, dir string) integrations.ReloadTarget {
	t.Helper()
	target := integrations.ReloadTarget{Profile: profile, Address: "127.0.0.1:8443"}
	program := profile
	mapped := dir
	if profile == "docker" {
		program = "nginx"
		mapped = "/managed"
	}
	template, err := os.ReadFile(filepath.Join(os.Getenv("QT_RELOAD_FIXTURES"), program+".conf"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "service.conf")
	if err = os.WriteFile(cfg, []byte(strings.ReplaceAll(string(template), "SERVICE", mapped)), 0644); err != nil {
		t.Fatal(err)
	}
	if profile == "docker" {
		target.Container = "qt-reload-" + protocol.NewRequestID()
		command(t, "docker", "run", "-d", "--name", target.Container, "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp:rw,mode=1777", "-p", "127.0.0.1::8443", "-v", dir+":/managed:ro", "-v", cfg+":/fixture.conf:ro", "quantumtrust-reload-test", "nginx", "-c", "/fixture.conf", "-g", "daemon off;")
		t.Cleanup(func() { command(t, "docker", "rm", "-f", target.Container) })
		target.Address = command(t, "docker", "port", target.Container, "8443/tcp")
	} else {
		target.Config = cfg
		if profile == "nginx" {
			command(t, "nginx", "-c", cfg)
			t.Cleanup(func() { command(t, "nginx", "-s", "quit", "-c", cfg) })
		} else {
			env := filepath.Join(filepath.Dir(cfg), "apache-env")
			if err := os.WriteFile(env, []byte("export APACHE_RUN_DIR=/tmp APACHE_LOCK_DIR=/tmp APACHE_LOG_DIR=/tmp APACHE_PID_FILE=/tmp/qt-apache.pid APACHE_RUN_USER=nobody APACHE_RUN_GROUP=nogroup\n"), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("APACHE_ENVVARS", env)
			command(t, "apachectl", "-f", cfg, "-k", "start")
			t.Cleanup(func() { command(t, "apachectl", "-f", cfg, "-k", "stop") })
		}
	}
	return target
}

type failOnce struct {
	Target
	reload, health bool
}

func (f *failOnce) Reload(ctx context.Context) error {
	if f.reload {
		f.reload = false
		return errors.New("fixture reload failure")
	}
	return f.Target.Reload(ctx)
}
func (f *failOnce) Verify(ctx context.Context, n, s string, r *x509.CertPool) error {
	if f.health {
		f.health = false
		return errors.New("fixture TLS health failure")
	}
	return f.Target.Verify(ctx, n, s, r)
}
func TestLiveReload(t *testing.T) {
	profile := os.Getenv("QT_RELOAD_PROFILE")
	if profile == "" {
		t.Skip("requires isolated TLS service")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	const dns = "service.qt.test"
	sid := protocol.NewRequestID()
	req, err := PrepareService(ctx, root, sid, dns, provider.MLDSA65, provider.Go{})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := ca.NewOfflineRoot("Temporary reload root", signer, now.Add(-time.Hour), 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(anchor)
	issue := func() protocol.AgentMessage {
		csr, _ := pem.Decode([]byte(req.ServiceCSR))
		cert, err := ca.IssueService(csr.Bytes, dns, anchor, signer, now, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return protocol.AgentMessage{Kind: "service-certificate", RequestID: req.RequestID, ServiceID: sid, Serial: cert.SerialNumber.Text(16), CertificateChain: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))}
	}
	old, fresh, other := issue(), issue(), issue()
	if err := InstallIssued(ctx, root, old, roots, now); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "services", sid)
	target := fixtureService(t, profile, dir)
	target.TrustFile = filepath.Join(root, "trusted.pem")
	if err := os.WriteFile(target.TrustFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: anchor.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		if err := target.Verify(ctx, dns, want, roots); err != nil {
			t.Fatalf("%s peer serial %s: %v", profile, want, err)
		}
	}
	apply := func(m protocol.AgentMessage, to Target) error { return ActivateIssued(ctx, root, m, roots, now, to) }
	check(old.Serial)
	if err := apply(fresh, target); err != nil {
		t.Fatal(err)
	}
	check(fresh.Serial)
	broken := other
	broken.CertificateChain = "partial certificate"
	if apply(broken, target) == nil {
		t.Fatal("broken chain activated")
	}
	check(fresh.Serial)
	digest := sha256.Sum256([]byte(other.CertificateChain))
	partial := "cert-" + hex.EncodeToString(digest[:])
	path := filepath.Join(dir, partial)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "chain.pem"), []byte("interrupted write"), 0600); err != nil {
		t.Fatal(err)
	}
	if apply(other, target) == nil {
		t.Fatal("partial generation activated")
	}
	check(fresh.Serial)
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []*failOnce{{Target: target, reload: true}, {Target: target, health: true}} {
		if apply(other, fault) == nil {
			t.Fatal("fault ignored")
		}
		check(fresh.Serial)
	}
	current, err := currentGeneration(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := localstate.Write(filepath.Join(dir, "activation.json"), activation{Previous: current, Candidate: partial, Name: dns}); err != nil {
		t.Fatal(err)
	}
	if err := selectGeneration(dir, partial); err != nil {
		t.Fatal(err)
	}
	if err := apply(fresh, target); err != nil {
		t.Fatal(err)
	}
	check(fresh.Serial)
	if err := apply(fresh, target); err != nil {
		t.Fatal(err)
	}
	check(fresh.Serial)
	t.Logf("%s verified live TLS 1.3 serial change %s -> %s, rollback and restart", profile, old.Serial, fresh.Serial)
}

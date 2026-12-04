package integrations

import (
	"context"
	"crypto/x509"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var healthyHTTP = regexp.MustCompile(`(?m)^HTTP/1\.[01] 2[0-9]{2} `)

func (t ReloadTarget) VerifyProfile(ctx context.Context, name, serial string, trust *x509.CertPool, group string) error {
	if group != "X25519MLKEM768" && group != "MLKEM768" {
		return errors.New("unsupported pilot exchange")
	}
	if err := t.Verify(ctx, name, serial, trust); err != nil {
		return err
	}
	budget, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(budget, "openssl", "s_client", "-quiet", "-tls1_3", "-connect", t.Address, "-servername", name, "-verify_hostname", name, "-verify_return_error", "-no-CAfile", "-no-CApath", "-no-CAstore", "-CAfile", t.TrustFile, "-groups", group, "-sigalgs", "mldsa65")
	cmd.Stdin = strings.NewReader("GET /healthz HTTP/1.1\r\nHost: " + name + "\r\nConnection: close\r\n\r\n")
	var out handshakeOutput
	cmd.Stdout = &out
	if cmd.Run() != nil || !healthyHTTP.Match(out.Bytes()) {
		return errors.New("pilot profile or application health check failed")
	}
	return nil
}

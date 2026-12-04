package discovery

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalMetadataAndMultipleBindings(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeCert := func(serial int64, end time.Time) []byte {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "fixture"}, NotBefore: now.Add(-48 * time.Hour), NotAfter: end}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	valid := makeCert(1, now.Add(time.Hour))
	expired := makeCert(2, now.Add(-time.Hour))
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	first := write("sensitive-path-credential", bytes.Join([][]byte{valid, valid, private, expired}, nil))
	second := write("private-binding", valid)
	sources := []Source{{"nginx", first, "", "service-a", "server"}, {"missing", filepath.Join(dir, "secret-unknown"), "", "service-a", "server"}, {"haproxy", second, "", "service-b", "server"}}
	out, err := Discover(t.Context(), sources, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Certificates) != 2 || len(out.Uses) != 3 || len(out.Errors) != 1 || out.Errors[0].Source != "missing" {
		t.Fatal("incomplete metadata or usage bindings")
	}
	if out.Certificates[0].Validity == out.Certificates[1].Validity {
		t.Fatal("expiry was lost")
	}
	raw, _ := json.Marshal(out)
	for _, s := range [][]byte{[]byte(dir), []byte("sensitive-path"), []byte("PRIVATE KEY"), bytes.Split(private, []byte("\n"))[1], []byte("secret-unknown")} {
		if bytes.Contains(raw, s) {
			t.Fatal("sensitive data in inventory")
		}
	}
	if _, err := Discover(t.Context(), append(sources, Source{"bad/unsafe", first, "", "service", "server"}), now); err == nil {
		t.Fatal("unsafe reference")
	}
}

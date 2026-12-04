package integrations

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	discovery "github.com/xquantumtrust/core/packages/crypto-discovery"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadOnlyServiceBindings(t *testing.T) {
	root := t.TempDir()
	write := func(path, body string) string {
		p := filepath.Join(root, path)
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Shared"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	cert := write("shared cert.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	nginx := write("nginx.conf", `http { server { server_name omit.test; ssl_certificate /missing; } server { ssl_certificate "/shared cert.pem"; server_name edge.test; ssl_certificate_key /secret.key; } }`)
	apache := write("apache.conf", "<VirtualHost *:443>\nServerName web.test\nSSLCertificateFile \"/shared cert.pem\"\nSSLCertificateKeyFile /secret.key\n</VirtualHost>\n")
	docker := write("mounts.json", fmt.Sprintf(`[{"Type":"bind","Source":%q,"Destination":"/etc/tls/cert.pem","RW":false}]`, cert))
	readonly := write("writeable.json", fmt.Sprintf(`[{"Type":"bind","Source":%q,"Destination":"/etc/tls/cert.pem","RW":true}]`, cert))
	missing := write("missing.conf", "SSLCertificateFile missing.pem\n")
	denied := write("restricted.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	if err := os.Chmod(denied, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(denied, 0600)
	noaccess := write("denied.conf", "SSLCertificateFile restricted.pem\n")
	adapters := []Adapter{{"nginx", "edge", "edge", nginx, root, "edge.test", ""}, {"apache", "web", "web", apache, root, "web.test", ""}, {"docker", "container", "container", docker, root, "", "/etc/tls/cert.pem"}, {"docker", "rw", "bad", readonly, root, "", "/etc/tls/cert.pem"}, {"apache", "gone", "gone", missing, root, "", ""}, {"apache", "badcfg", "test", filepath.Join(root, "not-present"), root, "", ""}}
	if os.Geteuid() != 0 {
		adapters = append(adapters, Adapter{"apache", "denied", "denied", noaccess, root, "", ""})
	}
	before, _ := os.Stat(nginx)
	beforeContent, _ := os.ReadFile(nginx)
	sources, problems, err := Sources(adapters)
	if err != nil {
		t.Fatal(err)
	}
	result, err := discovery.Discover(t.Context(), sources, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Certificates) != 1 || result.Certificates[0].Fingerprint != hex.EncodeToString(sum[:]) || len(result.Uses) != 3 || len(problems) != 2 {
		t.Fatal("wrong binds or source diagnostics", len(result.Uses), len(problems))
	}
	seen := map[string]bool{}
	for _, use := range result.Uses {
		seen[use.Service] = true
	}
	if !seen["edge"] || !seen["web"] || !seen["container"] {
		t.Fatal("missing configured service")
	}
	if len(result.Errors) != len(adapters)-5 {
		t.Fatal("missing source errors", result.Errors)
	}
	after, _ := os.Stat(nginx)
	afterContent, _ := os.ReadFile(nginx)
	if !before.ModTime().Equal(after.ModTime()) || before.Mode() != after.Mode() || !bytes.Equal(beforeContent, afterContent) {
		t.Fatal("discovery changed configuration")
	}
	raw, _ := json.Marshal(result)
	if bytes.Contains(raw, []byte(root)) || bytes.Contains(raw, []byte("secret.key")) {
		t.Fatal("configuration path in report")
	}
}

package certificates

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	ca "github.com/xquantumtrust/core/packages/ca-core"
	provider "github.com/xquantumtrust/core/packages/crypto-provider"
	"github.com/xquantumtrust/core/packages/protocol"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInstallIssuedMatchesPendingState(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	sid := protocol.NewRequestID()
	const name = "service.qt.test"
	request, err := PrepareService(t.Context(), dir, sid, name, provider.MLDSA65, provider.Go{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{Subject: pkix.Name{CommonName: "Disposable root"}, SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := pem.Decode([]byte(request.ServiceCSR))
	leaf, err := ca.IssueService(csr.Bytes, name, root, key, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	toPEM := func(cert *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}
	response := protocol.AgentMessage{Kind: "service-certificate", ServiceID: sid, RequestID: request.RequestID, Serial: leaf.SerialNumber.Text(16), CertificateChain: toPEM(leaf) + toPEM(root)}
	trust := x509.NewCertPool()
	trust.AddCert(root)
	install := func(reply protocol.AgentMessage, roots *x509.CertPool) error {
		return InstallIssued(t.Context(), dir, reply, roots, now)
	}
	if err := install(response, x509.NewCertPool()); err == nil {
		t.Fatal("untrusted root accepted")
	}
	if err := install(response, trust); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(dir, "services", sid, "current")
	before, err := os.Readlink(current)
	if err != nil {
		t.Fatal(err)
	}
	if err := install(response, trust); err != nil {
		t.Fatal(err)
	}
	wrong := response
	wrong.Serial = "123"
	if err := install(wrong, trust); err == nil {
		t.Fatal("wrong serial")
	}
	after, err := os.Readlink(current)
	if err != nil || before != after {
		t.Fatal("changed active generation")
	}
	chain, err := os.ReadFile(filepath.Join(current, "chain.pem"))
	if err != nil || string(chain) != toPEM(leaf) {
		t.Fatal("incorrect served chain")
	}
	info, err := os.Stat(filepath.Join(current, "service.key"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe service key")
	}
}

package certificates

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	ca "github.com/xquantumtrust/core/packages/ca-core"
	provider "github.com/xquantumtrust/core/packages/crypto-provider"
	"github.com/xquantumtrust/core/packages/protocol"
)

type testOrders struct {
	fail    bool
	now     time.Time
	ca      *x509.Certificate
	key     *mldsa.PrivateKey
	entries map[string]OrderProgress
}

func (f *testOrders) receipt(t protocol.AgentMessage) (protocol.AgentMessage, error) {
	csr, _ := pem.Decode([]byte(t.ServiceCSR))
	c, err := ca.IssueService(csr.Bytes, "service.qt.test", f.ca, f.key, f.now, time.Hour)
	if err != nil {
		return protocol.AgentMessage{}, err
	}
	return protocol.AgentMessage{Kind: "service-certificate", SchemaVersion: "1.1.0", ServiceID: t.ServiceID, RequestID: t.RequestID, Serial: c.SerialNumber.Text(16), CertificateChain: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))}, nil
}
func (f *testOrders) Progress(_ context.Context, m protocol.AgentMessage, id string) (OrderProgress, error) {
	order, ok := f.entries[m.RequestID]
	if !ok {
		receipt, err := f.receipt(m)
		if err != nil {
			return order, err
		}
		order = OrderProgress{protocol.NewRequestID(), "delivered", receipt}
		f.entries[m.RequestID] = order
	}
	if f.fail {
		return OrderProgress{}, errors.New("test network loss after submit")
	}
	if id == "" {
		return OrderProgress{ID: order.ID, State: "approved"}, nil
	}
	if order.ID != id {
		return OrderProgress{}, errors.New("changed order identity")
	}
	return order, nil
}

type activeTarget struct {
	dir  string
	now  *time.Time
	fail bool
}

func (t *activeTarget) Reload(context.Context) error {
	if t.fail {
		t.fail = false
		return errors.New("reload failed")
	}
	return nil
}
func (t *activeTarget) Verify(_ context.Context, name, serial string, roots *x509.CertPool) error {
	c, err := activeLeaf(t.dir)
	if err != nil {
		return err
	}
	if c.SerialNumber.Text(16) != serial {
		return errors.New("wrong active serial")
	}
	_, err = c.Verify(x509.VerifyOptions{Roots: roots, DNSName: name, CurrentTime: *t.now})
	return err
}
func TestRenewalSingleOrderWithFakeClockAndRestart(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	sid := protocol.NewRequestID()
	const name = "service.qt.test"
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := ca.NewOfflineRoot("Disposable renewal root", key, now.Add(-time.Hour), 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(anchor)
	remote := &testOrders{now: now, ca: anchor, key: key, entries: map[string]OrderProgress{}}
	initial, err := PrepareService(ctx, root, sid, name, provider.MLDSA65, provider.Go{})
	if err != nil {
		t.Fatal(err)
	}
	old, err := remote.receipt(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallIssued(ctx, root, old, roots, now); err != nil {
		t.Fatal(err)
	}
	target := &activeTarget{dir: filepath.Join(root, "services", sid), now: &now}
	restart := func() Renewal {
		return Renewal{Root: root, ServiceID: sid, Name: name, Roots: roots, Target: target, Orders: remote, Now: func() time.Time { return now }}
	}
	step := func() RenewalStatus {
		t.Helper()
		s, err := restart().Step(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	scheduled := step()
	if scheduled.State != "scheduled" || !scheduled.NextAttempt.After(now) || len(remote.entries) != 0 {
		t.Fatal(scheduled)
	}
	now = scheduled.NextAttempt.Add(time.Second)
	remote.now = now
	remote.fail = true
	var wg sync.WaitGroup
	results := make(chan RenewalStatus, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := restart().Step(ctx)
			if err != nil {
				t.Error(err)
			}
			results <- s
		}()
	}
	wg.Wait()
	close(results)
	var reqID string
	for s := range results {
		if reqID != "" && reqID != s.RequestID {
			t.Fatal("concurrent orders")
		}
		reqID = s.RequestID
		if s.ActiveSerial != old.Serial {
			t.Fatal("active cert lost")
		}
	}
	if len(remote.entries) != 1 || reqID == "" {
		t.Fatal("no durable logical order")
	}
	if err := target.Verify(ctx, name, old.Serial, roots); err != nil {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Second)
	remote.fail = false
	approved := step()
	if approved.State != "approved" || approved.RequestID != reqID {
		t.Fatal(approved)
	}
	now = approved.NextAttempt.Add(time.Second)
	target.fail = true
	rollback := step()
	if rollback.State != "deployment_failed" || rollback.OrderID != approved.OrderID {
		t.Fatal(rollback)
	}
	if err := target.Verify(ctx, name, old.Serial, roots); err != nil {
		t.Fatal(err)
	}
	now = rollback.NextAttempt.Add(time.Second)
	done := step()
	if done.State != "installed" || done.ActiveSerial == old.Serial || done.RequestID != reqID || done.OrderID != approved.OrderID || len(remote.entries) != 1 {
		t.Fatal(done)
	}
	if err := target.Verify(ctx, name, done.ActiveSerial, roots); err != nil {
		t.Fatal(err)
	}
	if s := step(); s.State != "scheduled" {
		t.Fatal(s)
	}
	now = remote.now.Add(2 * time.Hour)
	remote.now = now
	remote.fail = true
	if s := step(); s.Validity != "expired" || s.State != "retry" {
		t.Fatal("expiry must remain visible while retrying", s)
	}
	t.Logf("Offline/restart: one request %s, one order %s; rollback serial %s, renewed %s; expiry reported", reqID, approved.OrderID, old.Serial, done.ActiveSerial)
}

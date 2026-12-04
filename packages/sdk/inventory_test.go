package sdk

import (
	"context"
	"errors"
	discovery "github.com/xquantumtrust/core/packages/crypto-discovery"
	"github.com/xquantumtrust/core/packages/protocol"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInventorySpoolRestartAndBackpressure(t *testing.T) {
	root := t.TempDir()
	ctx := t.Context()
	tenant, agent := protocol.NewRequestID(), protocol.NewRequestID()
	now := time.Now().UTC()
	const privateName = "secret-key-and-enrollment-marker"
	privatePath := filepath.Join(root, privateName)
	if err := os.WriteFile(privatePath, []byte("-----BEGIN PRIVATE KEY-----\n"+privateName+"\n-----END PRIVATE KEY-----"), 0600); err != nil {
		t.Fatal(err)
	}
	samples := 0
	collect := func(ctx context.Context, now time.Time) (discovery.Inventory, error) {
		samples++
		return discovery.Discover(ctx, []discovery.Source{{Reference: "local-source", Service: "web", Usage: "server", Path: privatePath}}, now)
	}
	accepted := map[string]bool{}
	online := false
	var first string
	send := func(ctx context.Context, i discovery.Inventory) error {
		if !online {
			if first == "" {
				first = i.ReportID
				accepted[first] = true
			}
			return ErrUnavailable
		}
		accepted[i.ReportID] = true
		return nil
	}
	step := func() InventoryCycle {
		t.Helper()
		s, err := inventoryCycle(ctx, root, "https://agent.qt.test", tenant, agent, 2, now, collect, send)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := step(); s.State != "queued" || s.Queued != 1 {
		t.Fatal(s)
	}
	if s := step(); s.Queued != 2 {
		t.Fatal(s)
	}
	if s := step(); s.State != "deferred" || !protocol.ValidID(s.DeferredSample) || samples != 2 {
		t.Fatal("backpressure failed", s, samples)
	}
	path := filepath.Join(root, "inventory", "queue.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), privateName) || strings.Contains(string(raw), root) || strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("spooled a private input")
	}
	if i, err := os.Stat(path); err != nil || i.Mode().Perm() != 0600 {
		t.Fatal("unsafe spool")
	}
	online = true
	if _, err := inventoryCycle(ctx, root, "https://agent.qt.test", protocol.NewRequestID(), agent, 2, now, collect, send); err == nil {
		t.Fatal("tenant binding lost")
	}
	if s := step(); s.Queued != 0 || s.Delivered != 3 || len(accepted) != 3 || !accepted[first] {
		t.Fatal("restart or dedup failed", s)
	}
	rejection := func(context.Context, discovery.Inventory) error { return ErrRejected }
	if _, err := inventoryCycle(ctx, root, "https://agent.qt.test", tenant, agent, 2, now, collect, rejection); !errors.Is(err, ErrRejected) {
		t.Fatal("rejection hidden", err)
	}
	t.Log("Bounded two-snapshot spool deferred a sample before discovery, replayed an acknowledged report and drained after restart")
}

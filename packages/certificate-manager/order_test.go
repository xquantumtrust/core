package certificates

import (
	"context"
	"encoding/json"
	provider "github.com/xquantumtrust/core/packages/crypto-provider"
	"github.com/xquantumtrust/core/packages/protocol"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestPendingServiceOrder(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	id := protocol.NewRequestID()
	name := "app.qt.test"
	order := func() (protocol.AgentMessage, error) {
		return PrepareService(context.Background(), root, id, name, provider.MLDSA65, provider.Go{})
	}
	var wg sync.WaitGroup
	messages := make(chan protocol.AgentMessage, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, err := order()
			if err != nil {
				t.Error(err)
				return
			}
			messages <- m
		}()
	}
	wg.Wait()
	close(messages)
	first := ""
	for m := range messages {
		if first == "" {
			first = m.RequestID
		}
		if first != m.RequestID {
			t.Fatal("duplicate request")
		}
		raw, _ := json.Marshal(m)
		if strings.Contains(strings.ToLower(string(raw)), "private") || strings.Contains(string(raw), "pkcs8") {
			t.Fatal("private data in outgoing request")
		}
		if _, err := protocol.DecodeAgentMessage(raw); err != nil {
			t.Fatal(err)
		}
	}
	s, err := readState(filepath.Join(root, "services", id, "pending.json"))
	if err != nil || len(s.Key) == 0 {
		t.Fatal(err)
	}
	m, err := order()
	if err != nil || m.RequestID != first {
		t.Fatal("restart lost order", err)
	}
	if _, err := PrepareService(t.Context(), root, id, "other.qt.test", provider.MLDSA65, provider.Go{}); err == nil {
		t.Fatal("changed pending identity")
	}
	entries, _ := os.ReadDir(filepath.Join(root, "services", id))
	if len(entries) != 2 {
		t.Fatalf("orphan files: %d", len(entries))
	}
}

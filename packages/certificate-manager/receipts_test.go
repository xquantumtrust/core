package certificates

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testReporter struct {
	unavailable bool
	seen        []ActivationEvent
}

func (r *testReporter) ReportActivation(_ context.Context, e ActivationEvent) error {
	r.seen = append(r.seen, e)
	if r.unavailable {
		return errors.New("ack lost")
	}
	return nil
}
func TestActivationReceiptsSurviveLostAck(t *testing.T) {
	dir := t.TempDir()
	p := &testReporter{unavailable: true}
	r := Renewal{Reporter: p}
	event := ActivationEvent{"order", "request", "installed", "aaaa", "verified", time.Now().UTC()}
	if e := r.receipts(t.Context(), dir, &event); e != nil {
		t.Fatal(e)
	}
	p.unavailable = false
	restarted := Renewal{Reporter: p}
	if e := restarted.receipts(t.Context(), dir, &event); e != nil {
		t.Fatal(e)
	}
	if len(p.seen) != 2 || p.seen[0] != p.seen[1] {
		t.Fatal(p.seen)
	}
	if _, e := os.Stat(filepath.Join(dir, "activation-events.json")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
}

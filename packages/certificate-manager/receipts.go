package certificates

import (
	"context"
	"errors"
	"github.com/xquantumtrust/core/internal/localstate"
	"os"
	"path/filepath"
	"time"
)

type ActivationEvent struct {
	OrderID      string    `json:"orderId"`
	RequestID    string    `json:"requestId"`
	State        string    `json:"state"`
	ActiveSerial string    `json:"activeSerial"`
	Reason       string    `json:"reason"`
	ObservedAt   time.Time `json:"observedAt"`
}
type ActivationReporter interface {
	ReportActivation(context.Context, ActivationEvent) error
}

// The service renewal lock covers this bounded queue. The server deduplicates by order and state.
func (r Renewal) receipts(ctx context.Context, dir string, event *ActivationEvent) error {
	if r.Reporter == nil {
		return nil
	}
	path := filepath.Join(dir, "activation-events.json")
	var pending []ActivationEvent
	err := localstate.Read(path, 128<<10, &pending)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if event != nil {
		exists := false
		for _, old := range pending {
			if old.OrderID == event.OrderID && old.State == event.State {
				exists = true
				break
			}
		}
		if !exists {
			if len(pending) >= 128 {
				return errors.New("activation receipt queue full")
			}
			pending = append(pending, *event)
			if err := localstate.Write(path, pending); err != nil {
				return err
			}
		}
	}
	for len(pending) > 0 {
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := r.Reporter.ReportActivation(attempt, pending[0])
		cancel()
		if err != nil {
			return nil
		}
		pending = pending[1:]
		if len(pending) > 0 {
			if err := localstate.Write(path, pending); err != nil {
				return err
			}
		} else {
			if err := os.Remove(path); err != nil {
				return err
			}
			return directorySync(dir)
		}
	}
	return nil
}

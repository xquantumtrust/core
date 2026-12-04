package certificates

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
	"github.com/xquantumtrust/core/internal/localstate"
	provider "github.com/xquantumtrust/core/packages/crypto-provider"
	"github.com/xquantumtrust/core/packages/protocol"
)

type OrderProgress struct {
	ID, State string
	Receipt   protocol.AgentMessage
}
type DurableOrders interface {
	Progress(context.Context, protocol.AgentMessage, string) (OrderProgress, error)
}
type RenewalStatus struct {
	ServiceID    string    `json:"serviceId"`
	State        string    `json:"state"`
	Validity     string    `json:"validity"`
	ActiveSerial string    `json:"activeSerial"`
	RequestID    string    `json:"requestId,omitempty"`
	OrderID      string    `json:"orderId,omitempty"`
	NextAttempt  time.Time `json:"nextAttempt,omitzero"`
}
type renewalOrder struct {
	orderState
	BaseSerial, OrderID, TargetSerial string
	Attempts                          int
	NextAttempt                       time.Time
	Terminal                          string
}
type Renewal struct {
	Migration             *MigrationTask
	Root, ServiceID, Name string
	Roots                 *x509.CertPool
	Target                Target
	Orders                DurableOrders
	Reporter              ActivationReporter
	Now                   func() time.Time
}

func dueTime(leaf *x509.Certificate, id string) time.Time {
	window := leaf.NotAfter.Sub(leaf.NotBefore) / 3
	digest := sha256.Sum256([]byte(id + "|" + leaf.SerialNumber.Text(16)))
	jitter := time.Duration(binary.BigEndian.Uint32(digest[:4])%10000) * (window / 3 / 10000)
	return leaf.NotAfter.Add(-window + jitter)
}
func (r Renewal) clock() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}
func activeLeaf(dir string) (*x509.Certificate, error) {
	g, err := currentGeneration(dir)
	if err != nil {
		return nil, err
	}
	if g == "" {
		return nil, errors.New("service must have an installed certificate")
	}
	b, err := os.ReadFile(filepath.Join(dir, g, "chain.pem"))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("invalid active certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}
func newRenewal(ctx context.Context, id, name, base string) (renewalOrder, error) {
	p := provider.Go{}
	key, err := p.Generate(ctx, provider.MLDSA65)
	if err != nil {
		return renewalOrder{}, err
	}
	csr, err := p.CSR(ctx, key, name)
	if err != nil {
		return renewalOrder{}, err
	}
	m := protocol.AgentMessage{SchemaVersion: "1.0.0", Kind: "service-csr", RequestID: protocol.NewRequestID(), ServiceID: id, Profile: provider.MLDSA65, ServiceCSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))}
	return renewalOrder{orderState: orderState{Name: name, Key: key, Message: m}, BaseSerial: base}, nil
}

// Step advances one service. A durable request and new local key precede the first network call.
func (r Renewal) Step(ctx context.Context) (RenewalStatus, error) {
	s := RenewalStatus{ServiceID: r.ServiceID, State: "unavailable"}
	if r.Roots == nil || r.Orders == nil || r.Target == nil || !protocol.ValidID(r.ServiceID) || r.Name == "" {
		return s, errors.New("incomplete managed renewal")
	}
	if r.Migration != nil && (!r.Migration.Valid() || r.Migration.ServiceID != r.ServiceID || r.Migration.Name != r.Name) {
		return s, errors.New("invalid pilot task binding")
	}
	now := r.clock()
	dir := filepath.Join(r.Root, "services", r.ServiceID)
	lock := flock.New(filepath.Join(dir, "renewal.lock"))
	ok, err := lock.TryLockContext(ctx, 20*time.Millisecond)
	if err != nil || !ok {
		return s, errors.New("service renewal lock unavailable")
	}
	defer lock.Unlock()
	if err := r.receipts(ctx, dir, nil); err != nil {
		return s, err
	}
	leaf, err := activeLeaf(dir)
	if err != nil {
		return s, err
	}
	if leaf.VerifyHostname(r.Name) != nil {
		return s, errors.New("active service name mismatch")
	}
	s.ActiveSerial = leaf.SerialNumber.Text(16)
	s.Validity = "valid"
	if !now.Before(leaf.NotAfter) {
		s.Validity = "expired"
	}
	path := filepath.Join(dir, "renewal-order.json")
	var order renewalOrder
	err = localstate.Read(path, 128<<10, &order)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return s, err
	}
	if !missing && ((order.Migration != nil) != (r.Migration != nil) || order.Migration != nil && *order.Migration != *r.Migration) {
		s.State = "another_order_pending"
		return s, nil
	}
	if !missing && order.Migration != nil {
		var last struct{ ID, State string }
		e := localstate.Read(filepath.Join(dir, "migration-last.json"), 4096, &last)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return s, e
		}
		if last.ID == order.Migration.ID && last.State == "deployment_failed" && s.ActiveSerial == order.BaseSerial {
			if e := r.Target.Verify(ctx, r.Name, s.ActiveSerial, r.Roots); e != nil {
				return s, e
			}
			s.State = last.State
			if e := r.receipts(ctx, dir, &ActivationEvent{order.OrderID, order.Message.RequestID, last.State, s.ActiveSerial, "reload_or_health_failed", r.clock()}); e != nil {
				return s, e
			}
			if e := os.Remove(path); e != nil {
				return s, e
			}
			return s, directorySync(dir)
		}
	}
	if !missing && order.TargetSerial != "" && order.TargetSerial == s.ActiveSerial {
		// An interruption may have left the activation journal after the symlink switch.
		stateLock := flock.New(filepath.Join(dir, "state.lock"))
		ok, err := stateLock.TryLockContext(ctx, 20*time.Millisecond)
		if err != nil || !ok {
			return s, errors.New("service state lock unavailable")
		}
		err = recoverActivation(ctx, dir, r.Roots, r.Target)
		stateLock.Unlock()
		if err != nil {
			return s, err
		}
		leaf, err = activeLeaf(dir)
		if err != nil {
			return s, err
		}
		s.ActiveSerial = leaf.SerialNumber.Text(16)
		if s.ActiveSerial == order.TargetSerial {
			if r.Migration != nil {
				v, ok := r.Target.(profileTarget)
				if !ok {
					return s, errors.New("profile-aware recovery required")
				}
				if err := v.VerifyProfile(ctx, r.Name, s.ActiveSerial, r.Roots, r.Migration.Group); err != nil {
					return s, err
				}
			}
			if err := r.receipts(ctx, dir, &ActivationEvent{order.OrderID, order.Message.RequestID, "installed", s.ActiveSerial, "verified", r.clock()}); err != nil {
				return s, err
			}
			if r.Migration != nil {
				if err := localstate.Write(filepath.Join(dir, "migration-last.json"), struct{ ID, State string }{r.Migration.ID, "installed"}); err != nil {
					return s, err
				}
			}
			if err := os.Remove(path); err != nil {
				return s, err
			}
			if r.Migration != nil {
				s.State = "installed"
				return s, directorySync(dir)
			}
			missing = true
		}
	}
	if missing || order.BaseSerial != s.ActiveSerial {
		due := dueTime(leaf, r.ServiceID)
		if r.Migration != nil {
			var last struct{ ID, State string }
			err = localstate.Read(filepath.Join(dir, "migration-last.json"), 4096, &last)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return s, err
			}
			if last.ID == r.Migration.ID {
				s.State = last.State
				return s, nil
			}
			before := sha256.Sum256(leaf.Raw)
			if hex.EncodeToString(before[:]) != r.Migration.Fingerprint {
				s.State = "baseline_changed"
				return s, nil
			}
		} else if now.Before(due) {
			s.State = "scheduled"
			s.NextAttempt = due
			return s, nil
		}
		order, err = newRenewal(ctx, r.ServiceID, r.Name, s.ActiveSerial)
		if err != nil {
			return s, err
		}
		if r.Migration != nil {
			order.Migration = r.Migration
			order.Message.RequestID = r.Migration.ID
		}
		if err := localstate.Write(path, order); err != nil {
			return s, err
		}
	}
	s.RequestID = order.Message.RequestID
	s.OrderID = order.OrderID
	if order.Terminal != "" {
		s.State = order.Terminal
		return s, nil
	}
	if now.Before(order.NextAttempt) {
		s.State = "waiting"
		s.NextAttempt = order.NextAttempt
		return s, nil
	}
	postpone := func(state string) (RenewalStatus, error) {
		order.Attempts = min(order.Attempts+1, 10)
		delay := min(2*time.Second*time.Duration(1<<(order.Attempts-1)), 5*time.Minute)
		order.NextAttempt = now.Add(delay)
		s.State = state
		s.NextAttempt = order.NextAttempt
		return s, localstate.Write(path, order)
	}
	progress, err := r.Orders.Progress(ctx, order.Message, order.OrderID)
	if err != nil {
		return postpone("retry")
	}
	if !protocol.ValidID(progress.ID) || (order.OrderID != "" && order.OrderID != progress.ID) {
		return s, errors.New("invalid durable order identity")
	}
	order.OrderID = progress.ID
	s.OrderID = progress.ID
	switch progress.State {
	case "requested", "approved", "signing":
		return postpone(progress.State)
	case "failed", "canceled":
		order.Terminal = progress.State
		s.State = progress.State
		return s, localstate.Write(path, order)
	case "delivered":
		receipt := progress.Receipt
		if receipt.ServiceID != r.ServiceID || receipt.RequestID != order.Message.RequestID || receipt.Serial == order.BaseSerial {
			return s, errors.New("invalid renewal receipt")
		}
		order.TargetSerial = receipt.Serial
		if err := localstate.Write(path, order); err != nil {
			return s, err
		}
		if err := install(ctx, r.Root, receipt, r.Roots, now, r.Target, "renewal-order.json"); err != nil {
			reason := "reload_or_health_failed"
			if r.Target.Verify(ctx, r.Name, s.ActiveSerial, r.Roots) != nil {
				s.ActiveSerial = ""
				reason = "previous_serial_unverified"
			}
			if r.Migration != nil {
				if err := localstate.Write(filepath.Join(dir, "migration-last.json"), struct{ ID, State string }{r.Migration.ID, "deployment_failed"}); err != nil {
					return s, err
				}
			}
			if err := r.receipts(ctx, dir, &ActivationEvent{order.OrderID, order.Message.RequestID, "deployment_failed", s.ActiveSerial, reason, r.clock()}); err != nil {
				return s, err
			}
			if r.Migration != nil && s.ActiveSerial != "" {
				s.State = "deployment_failed"
				if err := os.Remove(path); err != nil {
					return s, err
				}
				return s, directorySync(dir)
			}
			return postpone("deployment_failed")
		}
		s.State = "installed"
		s.ActiveSerial = receipt.Serial
		if err := r.receipts(ctx, dir, &ActivationEvent{order.OrderID, order.Message.RequestID, "installed", s.ActiveSerial, "verified", r.clock()}); err != nil {
			return s, err
		}
		s.Validity = "valid"
		if r.Migration != nil {
			if err := localstate.Write(filepath.Join(dir, "migration-last.json"), struct{ ID, State string }{r.Migration.ID, "installed"}); err != nil {
				return s, err
			}
		}
		if err := os.Remove(path); err != nil {
			return s, err
		}
		return s, directorySync(dir)
	default:
		return s, errors.New("unknown durable order state")
	}
}

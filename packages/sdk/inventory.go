package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/gofrs/flock"
	"github.com/xquantumtrust/core/internal/localstate"
	discovery "github.com/xquantumtrust/core/packages/crypto-discovery"
	"github.com/xquantumtrust/core/packages/protocol"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxInventoryBytes = 90 << 10

type InventoryCycle struct {
	State          string    `json:"state"`
	Queued         int       `json:"queued"`
	Delivered      int       `json:"delivered"`
	DeferredSample string    `json:"deferredSample,omitempty"`
	SampledAt      time.Time `json:"sampledAt"`
}
type inventoryQueue struct {
	Server, Tenant, Agent string
	Reports               []discovery.Inventory
}

func (c *AgentClient) sendInventory(ctx context.Context, r discovery.Inventory) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refresh(ctx); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.config.Server+"/v1/agents/inventory", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return ErrRejected
	}
	if res.StatusCode == 429 || res.StatusCode >= 500 {
		return ErrUnavailable
	}
	if res.StatusCode != 200 && res.StatusCode != 201 {
		return errors.New("inventory rejected")
	}
	var ack struct{ ReportID, Outcome string }
	if json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&ack) != nil || ack.ReportID != r.ReportID || (ack.Outcome != "accepted" && ack.Outcome != "duplicate" && ack.Outcome != "stale") {
		return errors.New("invalid inventory acknowledgement")
	}
	return nil
}
func (c *AgentClient) SyncInventory(ctx context.Context, limit int, collect func(context.Context, time.Time) (discovery.Inventory, error)) (InventoryCycle, error) {
	c.mu.Lock()
	tenant, agent := c.state.Identity.TenantID, c.id
	c.mu.Unlock()
	return inventoryCycle(ctx, c.config.StateDir, c.config.Server, tenant, agent, limit, c.config.Now(), collect, c.sendInventory)
}
func inventoryCycle(ctx context.Context, root, server, tenant, agent string, limit int, now time.Time, collect func(context.Context, time.Time) (discovery.Inventory, error), send func(context.Context, discovery.Inventory) error) (InventoryCycle, error) {
	s := InventoryCycle{State: "pending", SampledAt: now.UTC()}
	if limit < 1 || limit > 32 || !protocol.ValidID(tenant) || !protocol.ValidID(agent) {
		return s, errors.New("invalid enrolled inventory queue")
	}
	dir := filepath.Join(root, "inventory")
	if err := localstate.Directory(dir); err != nil {
		return s, err
	}
	lock := flock.New(filepath.Join(dir, "delivery.lock"))
	ok, err := lock.TryLockContext(ctx, 20*time.Millisecond)
	if err != nil || !ok {
		return s, ErrUnavailable
	}
	defer lock.Unlock()
	path := filepath.Join(dir, "queue.json")
	q := inventoryQueue{Server: server, Tenant: tenant, Agent: agent}
	err = localstate.Read(path, 4<<20, &q)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return s, err
	}
	if q.Server != server || q.Tenant != tenant || q.Agent != agent || len(q.Reports) > 32 {
		return s, errors.New("inventory queue belongs to a different enrollment")
	}
	drain := func() error {
		for len(q.Reports) > 0 {
			if err := send(ctx, q.Reports[0]); err != nil {
				return err
			}
			q.Reports = q.Reports[1:]
			if err := localstate.Write(path, q); err != nil {
				return err
			}
			s.Delivered++
		}
		return nil
	}
	problem := drain()
	s.Queued = len(q.Reports)
	if problem != nil && !errors.Is(problem, ErrUnavailable) {
		return s, problem
	}
	if len(q.Reports) >= limit {
		s.State = "deferred"
		s.DeferredSample = protocol.NewRequestID()
		return s, nil
	}
	sample, err := collect(ctx, now)
	if err != nil {
		return s, err
	}
	if !protocol.ValidID(sample.ReportID) || sample.SchemaVersion != "1.0.0" || sample.ObservedAt.IsZero() {
		return s, errors.New("invalid inventory sample")
	}
	b, err := json.Marshal(sample)
	if err != nil {
		return s, err
	}
	if len(b) > maxInventoryBytes {
		s.State = "sample_too_large"
		s.DeferredSample = sample.ReportID
		return s, nil
	}
	// The serialization uses the closed public inventory type, with no source paths, credentials or raw files.
	if strings.Contains(string(b), "-----BEGIN") {
		return s, errors.New("unexpected PEM content in public inventory")
	}
	q.Reports = append(q.Reports, sample)
	if err := localstate.Write(path, q); err != nil {
		return s, err
	}
	if problem == nil {
		problem = drain()
	}
	s.Queued = len(q.Reports)
	if problem != nil && !errors.Is(problem, ErrUnavailable) {
		return s, problem
	}
	if s.Queued == 0 {
		s.State = "delivered"
	} else {
		s.State = "queued"
	}
	return s, nil
}

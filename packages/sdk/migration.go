package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	certificates "github.com/xquantumtrust/core/packages/certificate-manager"
	"github.com/xquantumtrust/core/packages/protocol"
)

func (c *AgentClient) NextMigration(ctx context.Context, service string) (*certificates.MigrationTask, error) {
	if !protocol.ValidID(service) {
		return nil, errors.New("invalid pilot service")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refresh(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.config.Server+"/v1/agents/migration/services/"+service, nil)
	if err != nil {
		return nil, err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return nil, ErrRejected
	}
	if res.StatusCode != 200 {
		return nil, ErrUnavailable
	}
	var reply struct {
		Task *certificates.MigrationTask `json:"task"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&reply); err != nil {
		return nil, ErrUnavailable
	}
	if reply.Task != nil && (!reply.Task.Valid() || reply.Task.ServiceID != service) {
		return nil, ErrRejected
	}
	return reply.Task, nil
}

// RejectMigrationBaseline stops this pilot if the assigned service has changed since its measurement.
func (c *AgentClient) RejectMigrationBaseline(ctx context.Context, task certificates.MigrationTask) error {
	if !task.Valid() {
		return errors.New("invalid pilot task")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refresh(ctx); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.config.Server+"/v1/agents/migration/services/"+task.ServiceID+"/"+task.ID+"/baseline-changed", nil)
	if err != nil {
		return err
	}
	res, err := c.http.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode != 204 {
		return ErrRejected
	}
	return nil
}

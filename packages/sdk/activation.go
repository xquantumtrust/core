package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	certificates "github.com/xquantumtrust/core/packages/certificate-manager"
	"github.com/xquantumtrust/core/packages/protocol"
	"io"
	"net/http"
)

func (c *AgentClient) ReportActivation(ctx context.Context, event certificates.ActivationEvent) error {
	if !protocol.ValidID(event.OrderID) || !protocol.ValidID(event.RequestID) || (event.State != "installed" && event.State != "deployment_failed") {
		return errors.New("invalid activation receipt")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.refresh(ctx); e != nil {
		return e
	}
	data, e := json.Marshal(event)
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.config.Server+"/v1/agents/service-orders/requests/"+event.OrderID+"/activation", bytes.NewReader(data))
	if e != nil {
		return e
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return ErrRejected
	}
	var ack struct{ OrderID, State string }
	if res.StatusCode != 201 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&ack) != nil || ack.OrderID != event.OrderID || ack.State != event.State {
		return ErrUnavailable
	}
	return nil
}

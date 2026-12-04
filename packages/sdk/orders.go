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

// Progress opens an idempotent durable order or reads the result using the enrolled TLS identity.
func (c *AgentClient) Progress(ctx context.Context, m protocol.AgentMessage, id string) (certificates.OrderProgress, error) {
	var result certificates.OrderProgress
	if m.Kind != "service-csr" || !protocol.ValidID(m.RequestID) || !protocol.ValidID(m.ServiceID) || (id != "" && !protocol.ValidID(id)) {
		return result, errors.New("invalid durable request")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refresh(ctx); err != nil {
		return result, err
	}
	path := c.config.Server + "/v1/agents/service-orders/requests"
	method := http.MethodGet
	var body io.Reader
	if id == "" {
		method = http.MethodPost
		b, err := json.Marshal(m)
		if err != nil {
			return result, err
		}
		body = bytes.NewReader(b)
	} else {
		path += "/" + id
	}
	req, err := http.NewRequestWithContext(ctx, method, path, body)
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return result, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return result, ErrRejected
	}
	if res.StatusCode != 200 && res.StatusCode != 202 {
		return result, ErrUnavailable
	}
	var row struct {
		ID, State, Chain, Serial string
		ServiceID                string `json:"service_id"`
		RequestID                string `json:"request_id"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 100<<10)).Decode(&row); err != nil || !protocol.ValidID(row.ID) {
		return result, errors.New("invalid durable order response")
	}
	if id != "" && (row.ID != id || row.ServiceID != m.ServiceID || row.RequestID != m.RequestID) {
		return result, errors.New("durable order binding mismatch")
	}
	result.ID = row.ID
	result.State = row.State
	if row.State == "delivered" {
		if id == "" {
			result.State = "signing"
			return result, nil
		} // A repeated submission returns a summary; GET retrieves the verified receipt.
		result.Receipt = protocol.AgentMessage{SchemaVersion: "1.1.0", Kind: "service-certificate", ServiceID: row.ServiceID, RequestID: row.RequestID, CertificateChain: row.Chain, Serial: row.Serial}
	}
	return result, nil
}

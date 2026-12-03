package protocol

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed agent-v1.schema.json
var agentSchema []byte

var agentContract = sync.OnceValues(func() (*jsonschema.Schema, error) {
	var doc any
	if err := json.Unmarshal(agentSchema, &doc); err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	const name = "urn:quantumtrust:agent:v1"
	if err := c.AddResource(name, doc); err != nil {
		return nil, err
	}
	return c.Compile(name)
})

type AgentMessage struct {
	SchemaVersion    string `json:"schemaVersion"`
	Kind             string `json:"kind"`
	RequestID        string `json:"requestId"`
	AgentID          string `json:"agentId,omitempty"`
	TenantID         string `json:"tenantId,omitempty"`
	ServiceID        string `json:"serviceId,omitempty"`
	Profile          string `json:"profile,omitempty"`
	IdentityCSR      string `json:"identityCsr,omitempty"`
	ServiceCSR       string `json:"serviceCsr,omitempty"`
	Serial           string `json:"serial,omitempty"`
	CertificateChain string `json:"certificateChain,omitempty"`
	ExpiresAt        string `json:"expiresAt,omitempty"`
	ObservedAt       string `json:"observedAt,omitempty"`
	AgentVersion     string `json:"agentVersion,omitempty"`
	Duplicate        *bool  `json:"duplicate,omitempty"`
	Code             string `json:"code,omitempty"`
	Retryable        *bool  `json:"retryable,omitempty"`
}

func DecodeAgentMessage(data []byte) (AgentMessage, error) {
	var m AgentMessage
	if len(data) > 96<<10 {
		return m, fmt.Errorf("agent envelope too large")
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, err
	}
	if major, _, _ := strings.Cut(m.SchemaVersion, "."); major != "1" {
		return m, fmt.Errorf("unsupported agent protocol version %q", m.SchemaVersion)
	}
	c, err := agentContract()
	if err != nil {
		return m, err
	}
	var output any
	if err := json.Unmarshal(data, &output); err != nil {
		return m, err
	}
	if err := c.Validate(output); err != nil {
		return m, fmt.Errorf("invalid agent envelope: %w", err)
	}
	if m.Kind == "error" && *m.Retryable != (m.Code == "unavailable" || m.Code == "rate_limited") {
		return m, fmt.Errorf("retry flag inconsistent with error code %s", m.Code)
	}
	return m, nil
}

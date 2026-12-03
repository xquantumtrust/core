// Package protocol defines the public, versioned QuantumTrust wire format.
package protocol

import (
	_ "embed"
	"encoding/json"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const ReportVersion = "1.0.0"
const Unknown = "unknown"
const RuleVersion = "pqc-readiness/1"

//go:embed tls-report-v1.schema.json
var reportSchema []byte

type Certificate struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	SHA256             string    `json:"sha256"`
	NotAfter           time.Time `json:"notAfter"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	PublicKeyAlgorithm string    `json:"publicKeyAlgorithm"`
}

type Finding struct {
	ID             string `json:"id"`
	Field          string `json:"field"`
	Value          string `json:"value"`
	Classification string `json:"classification"`
	Reason         string `json:"reason"`
}

type Report struct {
	SchemaVersion     string        `json:"schemaVersion"`
	Domain            string        `json:"domain"`
	ObservedAt        time.Time     `json:"observedAt"`
	Status            string        `json:"status"`
	Protocol          string        `json:"protocol"`
	KeyExchange       string        `json:"keyExchange"`
	CertificateVerify string        `json:"certificateVerify"`
	Chain             []Certificate `json:"chain"`
	RuleVersion       string        `json:"ruleVersion"`
	Findings          []Finding     `json:"findings"`
	Score             *int          `json:"score"`
}

func NewReport(domain string, now time.Time) Report {
	return Report{SchemaVersion: ReportVersion, Domain: domain, ObservedAt: now.UTC(), Status: "connection_error",
		Protocol: Unknown, KeyExchange: Unknown, CertificateVerify: Unknown, Chain: []Certificate{},
		RuleVersion: RuleVersion, Findings: []Finding{}}
}

var compiled = sync.OnceValues(func() (*jsonschema.Schema, error) {
	var doc any
	if err := json.Unmarshal(reportSchema, &doc); err != nil {
		return nil, err
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	const name = "urn:quantumtrust:tls-report:v1"
	if err := compiler.AddResource(name, doc); err != nil {
		return nil, err
	}
	return compiler.Compile(name)
})

// ValidateReport checks required fields and permits additive fields in major version one.
func ValidateReport(data []byte) error {
	schema, err := compiled()
	if err != nil {
		return err
	}
	var value any
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	return schema.Validate(value)
}

// Package sdk provides readers for versioned QuantumTrust data.
package sdk

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/xquantumtrust/core/packages/protocol"
)

const MaxReportBytes = 1 << 20

func ReadReport(r io.Reader) (protocol.Report, error) {
	var result protocol.Report
	data, err := io.ReadAll(io.LimitReader(r, MaxReportBytes+1))
	if err != nil {
		return result, err
	}
	if len(data) > MaxReportBytes {
		return result, fmt.Errorf("TLS report exceeds %d bytes", MaxReportBytes)
	}
	var header struct {
		Version string `json:"schemaVersion"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return result, err
	}
	if major, _, _ := strings.Cut(header.Version, "."); major != "1" {
		return result, fmt.Errorf("unsupported TLS report version %q", header.Version)
	}
	if err := protocol.ValidateReport(data); err != nil {
		return result, fmt.Errorf("invalid v1 TLS report: %w", err)
	}
	err = json.Unmarshal(data, &result)
	return result, err
}

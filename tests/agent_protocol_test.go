package tests

import (
	"bytes"
	"encoding/json"
	"github.com/xquantumtrust/core/packages/sdk"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentContract(t *testing.T) {
	for _, sample := range []string{"enroll", "denied", "replay", "unsupported"} {
		data, err := os.ReadFile(filepath.Join("..", "packages", "protocol", "examples", "agent", sample+".json"))
		if err != nil {
			t.Fatal(err)
		}
		m, err := sdk.ReadAgentMessage(bytes.NewReader(data))
		if sample == "unsupported" {
			if err == nil || !strings.Contains(err.Error(), "unsupported agent protocol") {
				t.Fatal(err)
			}
			continue
		}
		if err != nil || m.RequestID == "" {
			t.Fatal(sample, err)
		}
		var obj map[string]any
		_ = json.Unmarshal(data, &obj)
		obj["privateKey"] = "forbidden"
		raw, _ := json.Marshal(obj)
		if _, err := sdk.ReadAgentMessage(bytes.NewReader(raw)); err == nil {
			t.Fatal("accepted secret field")
		}
	}
}

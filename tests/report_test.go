package tests

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xquantumtrust/core/packages/sdk"
)

func TestReportExamples(t *testing.T) {
	for _, name := range []string{"success", "untrusted", "unknown"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "packages", "protocol", "examples", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			r, err := sdk.ReadReport(bytes.NewReader(data))
			if err != nil || r.Domain == "" {
				t.Fatalf("read: %v", err)
			}
			var obj map[string]any
			if err := json.Unmarshal(data, &obj); err != nil {
				t.Fatal(err)
			}
			obj["futureField"] = true
			obj["schemaVersion"] = "1.1.0"
			check := func(want string) {
				t.Helper()
				raw, _ := json.Marshal(obj)
				_, err := sdk.ReadReport(bytes.NewReader(raw))
				if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
					t.Fatalf("wanted %q, got %v", want, err)
				}
			}
			check("")
			obj["schemaVersion"] = "2.0.0"
			check("unsupported TLS report version")
			obj["schemaVersion"] = "1.0.0"
			delete(obj, "chain")
			check("invalid v1 TLS report")
		})
	}
}

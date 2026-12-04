package appmeasurement

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xquantumtrust/core/packages/protocol"
)

func TestActualRequestAndReuse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/items", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "body-marker")
	}))
	defer server.Close()
	call := func(path string) (*Attempt, *http.Response) {
		t.Helper()
		req, err := http.NewRequest("GET", server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "private-header-marker")
		a := Start(req)
		res, err := server.Client().Do(a.Request)
		if err != nil {
			t.Fatal(err)
		}
		return a, res
	}
	a, res := call("/items?private-query-marker")
	record, err := a.Capture("store", "list", res)
	if err != nil || record.HTTPStatus != 200 || !record.NewConnection || record.Resumed || record.TLS.Score == nil || len(record.TLS.Chain) == 0 {
		t.Fatalf("first observation: %v, %v", record, err)
	}
	if body, err := io.ReadAll(res.Body); err != nil || string(body) != "body-marker" {
		t.Fatal("body was consumed")
	}
	res.Body.Close()
	data, err := json.Marshal(record)
	if err != nil || strings.Contains(string(data), "marker") || strings.Contains(string(data), "/items") {
		t.Fatal("private request data in record")
	}
	report, _ := json.Marshal(record.TLS)
	if err := protocol.ValidateReport(report); err != nil {
		t.Fatal(err)
	}
	b, other := call("/items?different")
	defer other.Body.Close()
	reused, err := b.Capture("store", "list", other)
	if err != nil || reused.NewConnection || reused.RouteHash != record.RouteHash {
		t.Fatal("reuse or path mismatch", err)
	}
	if _, err = a.Capture("store", "list", other); err == nil {
		t.Fatal("accepted unrelated response")
	}
	other.TLS.VerifiedChains = nil
	if _, err = b.Capture("store", "list", other); err == nil {
		t.Fatal("accepted unverified response")
	}
	c, redirected := call("/redirect")
	defer redirected.Body.Close()
	if _, err = c.Capture("store", "list", redirected); err == nil {
		t.Fatal("accepted redirect")
	}
}

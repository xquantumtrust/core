package policy

import (
	"encoding/json"
	"github.com/xquantumtrust/core/packages/protocol"
	"testing"
	"time"
)

func TestEvidenceAndScore(t *testing.T) {
	r := protocol.NewReport("service.test", time.Unix(0, 0))
	r.Status = "ok"
	r.Chain = []protocol.Certificate{{SignatureAlgorithm: "ECDSA-SHA256", PublicKeyAlgorithm: "ECDSA"}}
	r.KeyExchange = "X25519MLKEM768"
	Evaluate(&r)
	if r.Score == nil || *r.Score != 35 || r.Findings[0].Classification != "classical" || r.Findings[2].Classification != "unknown" {
		t.Fatal(r)
	}
	a, _ := json.Marshal(r)
	Evaluate(&r)
	b, _ := json.Marshal(r)
	if string(a) != string(b) {
		t.Fatal("non-deterministic")
	}
	r.Chain[0].SignatureAlgorithm = "unrecognized"
	Evaluate(&r)
	if r.Score != nil || r.Findings[0].Classification != "unknown" {
		t.Fatal(r)
	}
	r.Chain[0].SignatureAlgorithm = "ML-DSA-87"
	r.Chain[0].PublicKeyAlgorithm = "ML-DSA-65"
	Evaluate(&r)
	if *r.Score != 100 {
		t.Fatal(r)
	}
	r.Status = "unknown_authority"
	Evaluate(&r)
	if r.Score != nil {
		t.Fatal("untrusted result scored")
	}
}

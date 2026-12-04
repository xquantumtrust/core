package policy

import (
	"encoding/json"
	"github.com/xquantumtrust/core/packages/protocol"
	"os"
	"reflect"
	"testing"
)

func TestVersionedProfiles(t *testing.T) {
	pairs := []Pair{{"ECDSA_SECP256R1_SHA256", "X25519"}, {"ECDSA_SECP256R1_SHA256", "X25519MLKEM768"}, {"ML-DSA-65", "MLKEM768"}}
	for i, profile := range []string{"current", "transition", "target"} {
		endpoint := Endpoint{"measured client", []Measurement{{"z", pairs[i]}, {"a", pairs[i]}}}
		in := ProfileRequest{"1.1", profile, endpoint, endpoint, nil}
		d, e := EvaluateProfile(in)
		if e != nil || !d.Allowed || d.ClientEvidence != "a" || *d.Pair != pairs[i] {
			t.Fatal(d, e)
		}
		in.Client.Measurements = []Measurement{{"a", pairs[i]}, {"z", pairs[i]}, {"a", pairs[i]}}
		replay, e := EvaluateProfile(in)
		if e != nil || !reflect.DeepEqual(d, replay) {
			t.Fatal(replay, e)
		}
		in.Client.Measurements = nil
		in.Previous = &d
		no, e := EvaluateProfile(in)
		if e != nil || no.Allowed || no.Reason != "client_missing_required_pair" || !no.CapabilitiesChanged {
			t.Fatal(no, e)
		}
	}
}
func TestProofAndRollback(t *testing.T) {
	data, e := os.ReadFile("../../docs/tls-proof-linux.json")
	if e != nil {
		t.Fatal(e)
	}
	var proof struct {
		HTTP      int
		Protocol  string
		Signature string `json:"certificate_verify"`
		Group     string `json:"negotiated_group"`
	}
	if e = json.Unmarshal(data, &proof); e != nil || proof.HTTP != 200 {
		t.Fatal(proof, e)
	}
	r := protocol.Report{Protocol: proof.Protocol, Status: "ok", Chain: []protocol.Certificate{{}}, CertificateVerify: proof.Signature, KeyExchange: proof.Group}
	m, e := MeasuredPair("tls-proof-linux", r)
	if e != nil {
		t.Fatal(e)
	}
	end := Endpoint{"OpenSSL 3.5", []Measurement{m}}
	newPair := Measurement{"pure-kem-fixture", Pair{"ML-DSA-65", "MLKEM768"}}
	end.Measurements = append(end.Measurements, newPair)
	in := ProfileRequest{"1.1", "target", end, end, nil}
	d, e := EvaluateProfile(in)
	if e != nil || !d.Allowed || d.ClientEvidence != newPair.Evidence {
		t.Fatal(d, e)
	}
	in.Version = "1.0"
	in.Previous = &d
	back, e := EvaluateProfile(in)
	if e != nil || !back.Allowed || back.ClientEvidence != m.Evidence || back.Previous.Version != "1.1" || back.CapabilitiesChanged {
		t.Fatal(back, e)
	}
	in.Provider.Measurements = nil
	missing, e := EvaluateProfile(in)
	if e != nil || missing.Reason != "provider_missing_required_pair" {
		t.Fatal(missing, e)
	}
	in.Version = "9"
	if _, e = EvaluateProfile(in); e == nil {
		t.Fatal("unknown version accepted")
	}
	r.CertificateVerify = protocol.Unknown
	if _, e = MeasuredPair("absent", r); e == nil {
		t.Fatal("unknown signature accepted")
	}
}

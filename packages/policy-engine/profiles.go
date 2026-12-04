package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/xquantumtrust/core/packages/protocol"
)

// Pair is a service CertificateVerify signature and key exchange observed together.
type Pair struct {
	Signature string `json:"signature"`
	Exchange  string `json:"exchange"`
}
type Measurement struct {
	Evidence string `json:"evidence"`
	Pair     Pair   `json:"pair"`
}
type Endpoint struct {
	Implementation string        `json:"implementation"`
	Measurements   []Measurement `json:"measurements"`
}
type ProfileRequest struct {
	Version  string           `json:"version"`
	Profile  string           `json:"profile"`
	Provider Endpoint         `json:"provider"`
	Client   Endpoint         `json:"client"`
	Previous *ProfileDecision `json:"previous,omitempty"`
}
type PriorDecision struct {
	Version      string `json:"version"`
	Profile      string `json:"profile"`
	Capabilities string `json:"capabilities"`
	Allowed      bool   `json:"allowed"`
}
type ProfileDecision struct {
	PriorDecision
	Pair                *Pair          `json:"pair,omitempty"`
	Reason              string         `json:"reason"`
	ProviderEvidence    string         `json:"providerEvidence,omitempty"`
	ClientEvidence      string         `json:"clientEvidence,omitempty"`
	Previous            *PriorDecision `json:"previous,omitempty"`
	CapabilitiesChanged bool           `json:"capabilitiesChanged"`
}

func normalize(p Pair) Pair {
	s := strings.ToUpper(p.Signature)
	switch s {
	case "MLDSA65":
		s = "ML-DSA-65"
	case "MLDSA87":
		s = "ML-DSA-87"
	}
	return Pair{s, strings.ToUpper(p.Exchange)}
}

// MeasuredPair extracts one TLS 1.3 pair from a successful handshake report.
func MeasuredPair(id string, r protocol.Report) (Measurement, error) {
	if id == "" || r.Status != "ok" || len(r.Chain) == 0 || (r.Protocol != "TLSv1.3" && r.Protocol != "TLS 1.3" && r.Protocol != "TLS1.3") || r.CertificateVerify == "" || r.CertificateVerify == protocol.Unknown || r.KeyExchange == "" || r.KeyExchange == protocol.Unknown {
		return Measurement{}, errors.New("successful TLS 1.3 exchange and peer signature evidence required")
	}
	return Measurement{id, normalize(Pair{r.CertificateVerify, r.KeyExchange})}, nil
}
func permitted(version, profile string) ([]Pair, error) {
	if version != "1.0" && version != "1.1" {
		return nil, fmt.Errorf("unknown profile version %q", version)
	}
	switch profile {
	case "current":
		return []Pair{{"ECDSA_SECP256R1_SHA256", "X25519"}, {"RSA_PSS_RSAE_SHA256", "X25519"}}, nil
	case "transition":
		return []Pair{{"ML-DSA-65", "X25519MLKEM768"}, {"ECDSA_SECP256R1_SHA256", "X25519MLKEM768"}, {"RSA_PSS_RSAE_SHA256", "X25519MLKEM768"}}, nil
	case "target":
		pairs := []Pair{{"ML-DSA-65", "X25519MLKEM768"}}
		if version == "1.1" {
			pairs = append([]Pair{{"ML-DSA-65", "MLKEM768"}}, pairs...)
		}
		return pairs, nil
	}
	return nil, fmt.Errorf("unknown profile %q", profile)
}
func canonicalEndpoint(e Endpoint) (Endpoint, map[Pair]string, error) {
	if strings.TrimSpace(e.Implementation) == "" || len(e.Implementation) > 160 || len(e.Measurements) > 256 {
		return Endpoint{}, nil, errors.New("invalid capability endpoint")
	}
	e.Measurements = append([]Measurement{}, e.Measurements...)
	for i, m := range e.Measurements {
		if strings.TrimSpace(m.Evidence) == "" || len(m.Evidence) > 256 || m.Pair.Signature == "" || len(m.Pair.Signature) > 80 || m.Pair.Exchange == "" || len(m.Pair.Exchange) > 80 {
			return Endpoint{}, nil, errors.New("incomplete measurement")
		}
		e.Measurements[i].Pair = normalize(m.Pair)
	}
	sort.Slice(e.Measurements, func(i, j int) bool {
		a, b := e.Measurements[i], e.Measurements[j]
		if a.Pair.Signature != b.Pair.Signature {
			return a.Pair.Signature < b.Pair.Signature
		}
		if a.Pair.Exchange != b.Pair.Exchange {
			return a.Pair.Exchange < b.Pair.Exchange
		}
		return a.Evidence < b.Evidence
	})
	seen := map[Pair]string{}
	unique := []Measurement{}
	for _, m := range e.Measurements {
		if len(unique) > 0 && unique[len(unique)-1] == m {
			continue
		}
		unique = append(unique, m)
		if _, ok := seen[m.Pair]; !ok {
			seen[m.Pair] = m.Evidence
		}
	}
	e.Measurements = unique
	return e, seen, nil
}
func EvaluateProfile(input ProfileRequest) (ProfileDecision, error) {
	allowed, err := permitted(input.Version, input.Profile)
	if err != nil {
		return ProfileDecision{}, err
	}
	provider, p, err := canonicalEndpoint(input.Provider)
	if err != nil {
		return ProfileDecision{}, err
	}
	client, c, err := canonicalEndpoint(input.Client)
	if err != nil {
		return ProfileDecision{}, err
	}
	raw, err := json.Marshal([2]Endpoint{provider, client})
	if err != nil {
		return ProfileDecision{}, err
	}
	digest := sha256.Sum256(raw)
	out := ProfileDecision{PriorDecision: PriorDecision{Version: input.Version, Profile: input.Profile, Capabilities: hex.EncodeToString(digest[:])}}
	if prior := input.Previous; prior != nil {
		if _, err := permitted(prior.Version, prior.Profile); err != nil {
			return ProfileDecision{}, err
		}
		if d, e := hex.DecodeString(prior.Capabilities); e != nil || len(d) != sha256.Size {
			return ProfileDecision{}, errors.New("invalid previous capability digest")
		}
		previous := prior.PriorDecision
		out.Previous = &previous
		out.CapabilitiesChanged = prior.Capabilities != out.Capabilities
	}
	providerReady := false
	for _, pair := range allowed {
		if p[pair] == "" {
			continue
		}
		providerReady = true
		if c[pair] == "" {
			continue
		}
		out.Allowed = true
		out.Pair = &pair
		out.ProviderEvidence = p[pair]
		out.ClientEvidence = c[pair]
		out.Reason = "common_measured_pair"
		return out, nil
	}
	out.Reason = "provider_missing_required_pair"
	if providerReady {
		out.Reason = "client_missing_required_pair"
	}
	return out, nil
}

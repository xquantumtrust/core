// Package policy evaluates versioned rules against observed evidence.
package policy

import (
	"fmt"

	discovery "github.com/xquantumtrust/core/packages/crypto-discovery"
	"github.com/xquantumtrust/core/packages/protocol"
)

// Evaluate recalculates the observation coverage of a verified session.
// Unknown evidence keeps the index undetermined. Authentication and exchange are separate findings.
func Evaluate(r *protocol.Report) {
	r.RuleVersion = protocol.RuleVersion
	r.Findings = []protocol.Finding{}
	r.Score = nil
	add := func(id, field, value, class, reason string) {
		r.Findings = append(r.Findings, protocol.Finding{ID: id, Field: field, Value: value, Classification: class, Reason: reason})
	}
	allPQ := len(r.Chain) > 0
	known := r.Status == "ok" && len(r.Chain) > 0
	for i, cert := range r.Chain {
		class := discovery.Signature(cert.SignatureAlgorithm)
		add(fmt.Sprintf("x509.signature.%d", i), fmt.Sprintf("/chain/%d/signatureAlgorithm", i), cert.SignatureAlgorithm, class, "Signature of this certificate by its issuer.")
		allPQ = allPQ && class == "post-quantum"
		known = known && class != "unknown"
	}
	score := 0
	weights := discovery.ReadinessWeights()
	if allPQ {
		score += weights.Chain
	}
	if len(r.Chain) > 0 {
		value := r.Chain[0].PublicKeyAlgorithm
		class := discovery.Key(value)
		add("x509.leaf-key", "/chain/0/publicKeyAlgorithm", value, class, "Public key of the service certificate.")
		known = known && class != "unknown"
		if class == "post-quantum" {
			score += weights.Key
		}
	}
	add("tls.certificate-verify", "/certificateVerify", r.CertificateVerify, discovery.Signature(r.CertificateVerify), "Peer signature observed in the TLS handshake, when the client exposes it.")
	kex := discovery.Exchange(r.KeyExchange)
	add("tls.key-exchange", "/keyExchange", r.KeyExchange, kex, "Key exchange group negotiated by this connection.")
	if kex == "hybrid" || kex == "post-quantum" {
		score += weights.Exchange
	}
	if known && kex != "unknown" {
		r.Score = &score
	}
}

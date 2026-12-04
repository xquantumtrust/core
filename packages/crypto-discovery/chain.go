package discovery

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"github.com/xquantumtrust/core/packages/protocol"
)

// CertificateChain records the certificates actually presented by the peer, in wire order.
func CertificateChain(certs []*x509.Certificate) []protocol.Certificate {
	out := make([]protocol.Certificate, 0, len(certs))
	for _, c := range certs {
		sum := sha256.Sum256(c.Raw)
		key := c.PublicKeyAlgorithm.String()
		if c.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
			key = protocol.Unknown
		}
		sig := c.SignatureAlgorithm.String()
		if c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
			sig = protocol.Unknown
		}
		out = append(out, protocol.Certificate{Subject: c.Subject.String(), Issuer: c.Issuer.String(), SHA256: hex.EncodeToString(sum[:]), NotAfter: c.NotAfter.UTC(), SignatureAlgorithm: sig, PublicKeyAlgorithm: key})
	}
	return out
}

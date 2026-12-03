// Package discovery classifies only algorithm identifiers observed on the wire.
package discovery

import "strings"

func Signature(name string) string {
	switch strings.ToUpper(name) {
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "MLDSA44", "MLDSA65", "MLDSA87":
		return "post-quantum"
	case "ECDSA-SHA1", "ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512", "SHA1-RSA", "SHA256-RSA", "SHA384-RSA", "SHA512-RSA", "MD5-RSA",
		"SHA256-RSAPSS", "SHA384-RSAPSS", "SHA512-RSAPSS", "ED25519", "ED448", "DSA-SHA1", "DSA-SHA256",
		"ECDSA_SECP256R1_SHA256", "ECDSA_SECP384R1_SHA384", "ECDSA_SECP521R1_SHA512", "RSA_PSS_RSAE_SHA256", "RSA_PSS_RSAE_SHA384", "RSA_PSS_RSAE_SHA512":
		return "classical"
	default:
		return "unknown"
	}
}
func Key(name string) string {
	switch strings.ToUpper(name) {
	case "ML-DSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return "post-quantum"
	case "RSA", "ECDSA", "ED25519", "ED448", "DSA":
		return "classical"
	default:
		return "unknown"
	}
}
func Exchange(name string) string {
	switch strings.ToUpper(name) {
	case "X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024":
		return "hybrid"
	case "MLKEM512", "MLKEM768", "MLKEM1024":
		return "post-quantum"
	case "X25519", "X448", "CURVEP256", "CURVEP384", "CURVEP521", "SECP256R1", "SECP384R1", "SECP521R1", "P-256", "P-384", "P-521":
		return "classical"
	default:
		return "unknown"
	}
}

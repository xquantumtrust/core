# TLS observation coverage

Version `pqc-readiness/1` assigns up to 40 points for post-quantum issuer signatures throughout the observed peer chain, 25 for a post-quantum leaf public key, and 35 for a hybrid or post-quantum negotiated group. These weights describe migration progress for the observed session. A verified session with recognized classical values can score zero. An unverified connection or a missing scored observation returns a null score.

Every finding carries a stable identifier, JSON Pointer, observed value, classification and reason. TLS CertificateVerify appears as its own finding. Go's TLS connection state does not expose the negotiated peer signature scheme, so the Go scanner reports `unknown` there. The OpenSSL experiment records that scheme independently.

# Agent protocol v1

Each envelope carries a version, operation and UUID request identifier. Persist the request ID before the first attempt and reuse it after interruption. The receiving service binds de-duplication to the authenticated actor and operation. Persist the acknowledgement before removing queued work.

Enrollment uses a high-entropy, single-use token in the HTTPS Authorization header and an identity CSR in the envelope. Verify server trust before submitting either. The identity response contains the agent ID, tenant ID, certificate chain and expiry. Persist the identity and its local key with restricted file permissions. Subsequent requests authenticate using the agent's client certificate. A heartbeat identifies the agent, its version and observation time. A service request has a separate service ID, profile and service CSR. Check the CSR signature and authorized SANs before issuing a certificate.

An `ack` with `duplicate: true` confirms previously committed work. Replay the same request ID with bounded backoff for `unavailable` and `rate_limited`. Stop on `unauthenticated`, `forbidden`, `invalid_request`, `unsupported_version` or `conflict` and preserve the reason. The client saves serials, expirations, request IDs and retry state. Keys stay on the agent.

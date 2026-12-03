# TLS authentication experiment

Run `./scripts/prove-tls` from a clean Linux checkout with Docker. The runner builds the pinned Debian 13 image and executes the client and server on a loopback socket with external networking disabled. The test creates fresh private keys under an in-memory temporary directory. Only a short JSON report leaves the container.

The target client and server are OpenSSL `s_client` and `s_server`. The custom root signs a service certificate with the DNS SAN `service.qt.test`. The client enforces TLS 1.3, hostname verification and path verification. A successful HTTP response proves application data passed across the authenticated connection. Two additional connections independently remove root trust and change the expected name. The runner checks the specific verification errors.

[Measured Linux result](tls-proof-linux.json) records the full builds, issuer signatures, leaf public key, TLS CertificateVerify scheme and negotiated group. The authentication result applies to this managed OpenSSL client profile. The public website uses its own HTTPS certificate.

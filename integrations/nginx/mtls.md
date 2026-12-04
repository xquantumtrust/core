# Managed mutual TLS profile

Run `sh scripts/prove-mtls` on a host with Docker. The fixture starts Nginx on loopback, creates two temporary tenant authorities in a private memory filesystem and uses OpenSSL as the managed client. The server requires a verified client certificate and authorizes its exact identity. The client verifies the server's DNS name against its private root.

On 2026-12-04, OpenSSL 3.5.9 and Nginx 1.26.3 negotiated TLS 1.3 with X25519MLKEM768 and returned HTTP 200. The handshake transcript recorded ML-DSA-65 (0x0905) in both the server and client CertificateVerify messages. The successful identities were service.tenant-a.qt.test and agent.tenant-a.qt.test.

| Negative control | Observed result |
| --- | --- |
| Missing client certificate | HTTP 400 |
| Same client name, other tenant's root | HTTP 400 |
| Trusted client certificate, different client identity | HTTP 403 |
| Wrong server DNS name | TLS verification failed |
| Client offers only X25519 | TLS negotiation failed |

The fixture prints negotiated values and the outcome of each control. It deletes temporary authority keys, peer credentials and handshake traces when it exits.

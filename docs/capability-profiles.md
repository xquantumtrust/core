# TLS capability profiles

Run `qt evaluate-profile < request.json` or call `policy.EvaluateProfile`. Supply an implementation identifier for both the provider and the client and one evidence reference per observed TLS 1.3 signature and exchange pair. A successful connection supplies evidence at both ends when both endpoints are identified. For observations from the scanner, use `policy.MeasuredPair`. Missing CertificateVerify data leaves that measurement unavailable.

```json
{"version":"1.1","profile":"target","provider":{"implementation":"OpenSSL 3.5.9 server","measurements":[{"evidence":"docs/tls-proof-linux.json","pair":{"signature":"mldsa65","exchange":"X25519MLKEM768"}}]},"client":{"implementation":"OpenSSL 3.5.9 client","measurements":[{"evidence":"docs/tls-proof-linux.json","pair":{"signature":"mldsa65","exchange":"X25519MLKEM768"}}]}}
```

The current profile pairs classical authentication with X25519. Transition requires X25519MLKEM768 and permits classical or ML-DSA authentication. Target requires ML-DSA-65. Version 1.0 admits a hybrid exchange at target. Version 1.1 prefers verified MLKEM768 and retains the hybrid alternative. A profile describes service handshake capabilities. Issuer signatures and chain validation have separate evidence in the TLS report.

Blocked decisions identify the endpoint missing the required combination. Save the decision together with the measurement input. To replay or roll back, choose either retained version and pass the last decision as `previous`. The output records the old selection and capability digest, the new digest, and the exact evidence references supporting the selected pair.

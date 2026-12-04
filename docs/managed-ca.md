# Managed CA profile

The `managed-mldsa/1` profile uses ML-DSA-87 signing handles for the offline root and the online intermediate. The operator creates the intermediate key separately and transfers its signed CSR to the offline root. Only the public root and issued intermediate accompany the online signing handle. The root permits one intermediate. The intermediate permits only end entities and has certificate and CRL signing usages.

The service profile specifies authorized exact DNS names and a maximum service lifetime of 30 days. Issuance limits a leaf's expiry to the intermediate's expiry and gives it a positive random serial, digital signature key usage and TLS server authentication. The service key must be ML-DSA-65. Issuance returns the profile version, certificate serial, issuer signature algorithm, leaf key algorithm and expiry for the order record.

The public verification command is `qt verify-chain --root root.pem --issuer intermediate.pem --leaf leaf.pem --name service.example.test`. Each input is one public PEM certificate. Run `./scripts/prove-providers` to verify the chain with the target OpenSSL release in a network-isolated container.

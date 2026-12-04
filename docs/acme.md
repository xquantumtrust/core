# ACME DNS-01 pilot

Use an RFC 8555 directory with a private root installed by the operator and a DNS publisher scoped to the test institution's service names. Use an ECDSA P-256 account key and an ML-DSA-65 service key. Keep the two keys separate. Register the account with its directory-specific external-account binding through the Go ACME client's `Register` function. Supply the directory TLS trust explicitly and accept the directory terms under the pilot agreement.

Pass that registered `golang.org/x/crypto/acme.Client`, the DNS publisher, the private service trust pool and the signed CSR to `integrations/acme.Issue`. The CSR can contain up to 16 exact DNS names. Publish each requested TXT value under its own `_acme-challenge` name. The publisher returns a function removing just that value. The client completes or verifies authorization for every requested identifier, finalizes with the original CSR, downloads the chain, and checks all DNS names and the service public key against the approved private trust.

To renew, keep the account, generate a fresh service key and CSR, obtain a fresh order, and verify the delivered chain before replacing the running certificate. Keep the last healthy certificate available until the replacement serves the expected serial over TLS.

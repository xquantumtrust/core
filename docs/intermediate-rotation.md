# Rotate a managed intermediate

1. Generate the successor's ML-DSA-87 signing handle in its designated custody backend. Send its signed intermediate CSR to the offline root operator. Verify the requested subject and key fingerprint before authorizing it with `SignIntermediate`. Return the public certificate and root fingerprint.
2. Keep the root pinned. Distribute the old and new public intermediates as an overlap bundle to managed clients before sending orders to the successor. The old issuer remains available to publish CRLs for its outstanding serials. Record both intermediate fingerprints, the start of the overlap and the maximum outstanding leaf expiry.
3. Verify a leaf using `qt verify-chain --root root.pem --issuer overlap.pem --leaf leaf.pem --name service.example.test --crl issuer.der`. The output names the issuing fingerprint and leaf serial. Use the current full DER CRL for that issuing fingerprint.
4. Drain in-flight requests and durable receipts on the old signer. Switch new issuance to the successor only after a managed client accepts its chain. Keep both CRL publishers running until all old leaves have expired or been replaced and their revocation checks have completed. Remove the old intermediate from the bundle and verify a fresh leaf again.
5. If successor access is lost, pause new issuance while existing valid services keep running. Recover the approved key reference and issuance/CRL state at the same backup checkpoint. Compare both serial ledgers, the latest CRL numbers and their hashes before resuming. Keep the offline root outside all online backups.

`sh scripts/prove-providers` exercises both sides of the transition with the Linux OpenSSL client. The archive contains only public verification code and documentation.

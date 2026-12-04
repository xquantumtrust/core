# Issuer revocation lists

The online intermediate signs a complete, numbered CRL using its managed signing handle. Each event binds a serial, reason and effective time to the SHA-256 fingerprint of the issuer certificate. Replayed entries collapse to one serial. Conflicting events and foreign issuers fail the signing request.

A pilot OpenSSL client checks the chain, service name, purpose and issuer CRL together.

```sh
openssl verify -CAfile root.pem -untrusted intermediate.pem -purpose sslserver \
  -verify_hostname service.qt.test -crl_check -CRLfile issuer-crl.pem service.pem
```

Refresh the issuer's CRL before `nextUpdate`. Reject a missing, expired, incorrectly scoped or incorrectly signed list. `sh scripts/prove-providers` exercises the accepted leaf and each negative control with a separate Linux OpenSSL process.

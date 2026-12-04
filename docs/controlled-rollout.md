# Controlled migration of a managed Nginx service

The managed pilot uses OpenSSL 3.5 and a registered service with a locally configured loopback health address. Configure the managed virtual host to load its published generation and serve a meaningful health check.

```nginx
ssl_certificate /service/current/chain.pem;
ssl_certificate_key /service/current/service.key;
include /service/current/qt-profile*.conf;
```

The wildcard also works with generations created before the first policy change. Expose `/healthz` to the local TLS client. Run `qt-agent apply-plan` with the same server, roots, state, service identity and local reload arguments used by `renew-service`. Add `--once` for one polling step.

A pinned plan supplies the service UUID, certificate fingerprint and supported group. The local agent generates a new private key, reuses the target UUID on retries, publishes configuration and certificates together, tests the negotiated profile and reads the HTTP health response. A failed probe restores the previous generation. Check the reported serial before resuming. After a paused rollout, refresh the inventory, resolve the reported cause and approve a new dry-run. No private key leaves the host.

# Managed Nginx certificate

After agent enrollment and assignment of its service ID, run `qt-agent issue-service` with the same server and identity trust bundles and a separate service issuer bundle. The command verifies the name, issuer and local private key before publishing a generation under the service state directory. Its JSON receipt contains agent, service, request and certificate serial identifiers.

Configure the Nginx service user to read its own certificate directory. Use `ssl_certificate /var/lib/quantumtrust/services/SERVICE_ID/current/chain.pem` and `ssl_certificate_key /var/lib/quantumtrust/services/SERVICE_ID/current/service.key`. A repeated successful order reuses its private key and installed generation. Load the service root into the managed TLS client separately.
# Verified certificate reload

Point the service at `<state>/services/<service-id>/current/chain.pem` and `current/service.key`. Grant the service process read access through its dedicated service identity. Mount the containing service directory read-only for a container so it can observe the atomic pointer replacement.

Use `qt-agent issue-service` with its enrollment, service identity and CA options. Add `-reload nginx -service-config /etc/nginx/nginx.conf -health-address 127.0.0.1:8443`, `-reload apache -service-config /etc/apache2/apache2.conf -health-address 127.0.0.1:8443`, or `-reload docker -container managed-nginx -health-address 127.0.0.1:8443`. The Docker profile requires a service whose PID 1 supports certificate reload on HUP. Install OpenSSL 3.5 or later with the required ML-DSA profile on the agent host.

After each switch the agent connects to the configured loopback port with TLS 1.3 and checks the trust bundle, service hostname and expected peer serial. It retains the previous generation during reload and records the intended switch before replacing the active symlink. An interrupted activation is recovered under the service lock on the next managed invocation. Run `sh scripts/prove-reloads` to exercise all three local adapters.

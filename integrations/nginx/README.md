# Managed Nginx certificate

After agent enrollment and assignment of its service ID, run `qt-agent issue-service` with the same server and identity trust bundles and a separate service issuer bundle. The command verifies the name, issuer and local private key before publishing a generation under the service state directory. Its JSON receipt contains agent, service, request and certificate serial identifiers.

Configure the Nginx service user to read its own certificate directory. Use `ssl_certificate /var/lib/quantumtrust/services/SERVICE_ID/current/chain.pem` and `ssl_certificate_key /var/lib/quantumtrust/services/SERVICE_ID/current/service.key`. A repeated successful order reuses its private key and installed generation. Load the service root into the managed TLS client separately.

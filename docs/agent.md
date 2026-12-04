# Managed Linux agent

Build `go build -o bin/qt-agent ./apps/agent`. The operator provides the HTTPS server trust bundle, the dedicated agent issuer trust bundle and a one-time token file readable only by the service user. Prepare a state directory with mode 0700. For the initial connection run:

```sh
bin/qt-agent run --server https://agent.example.test --state /var/lib/quantumtrust --server-ca /etc/quantumtrust/server.pem --identity-ca /etc/quantumtrust/agent-issuer.pem --token-file /run/secrets/qt-enrollment --once
```

The command writes a local Ed25519 identity key, checks the server chain and enrolls the public CSR. It verifies the returned identity URI, key match, client usage and issuer chain before storing the certificate. On restart it uses that identity. Remove the token file after successful enrollment. Omit `--once` to keep sending heartbeat messages. The loop backs off from one to thirty seconds during transport interruptions. Expired and rejected identities produce distinct errors. Service keys are stored separately under the services directory.

Run `qt-agent discover --config /etc/quantumtrust/sources.json` for a local inventory. Configure explicit certificate files and stable public references.

```json
{"sources":[{"reference":"nginx-web","path":"/etc/nginx/tls/site.pem","service":"website","usage":"server"}]}
```

The JSON report contains SHA-256 fingerprints, X.509 metadata, validity, source references and service bindings. A chain or repeated certificate may have several bindings. Failures identify the source by its configured reference. The agent reads PEM bundles or individual DER certificates and omits local paths and private PEM blocks from the report.

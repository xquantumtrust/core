# Linux pilot installation

The versioned release contains the agent and CLI in Debian packages for amd64 and arm64. Obtain the approved tag and its 40-character source commit from the Core release record. Download the host architecture's `.deb`, `.deb.sha256` and `.deb.sigstore.json` assets. Use an independently trusted copy of `scripts/install-pilot` and a current GitHub CLI with attestation support.

```sh
sudo sh scripts/install-pilot "$TAG" "$APPROVED_COMMIT" "$DOWNLOAD_DIRECTORY"
```

The installer verifies the Sigstore certificate against the GitHub-hosted release workflow, repository, source tag and commit, then checks the package digest. The package creates the unprivileged `quantumtrust-agent` account and its mode-0700 state directory at `/var/lib/quantumtrust`. The service starts after the operator has provisioned trust and enrollment.

Install the trusted server CA in `/etc/quantumtrust/server.pem`, the agent issuer CA in `/etc/quantumtrust/agent-issuer.pem`, and the approved HTTPS origin as `QT_SERVER` in `/etc/quantumtrust/agent.env`. Give the service account read access to those files. Provision a short-lived enrollment token in `/run/quantumtrust/enrollment` with owner root, group quantumtrust-agent and mode 0640. Run `systemctl enable --now quantumtrust-agent` and verify the first heartbeat in the tenant panel. Remove the one-use token after enrollment.

For an upgrade, run the same verifier with the new approved tag and commit. To roll back, use the previous verified package and its matching bundle. The package preserves agent identity, service keys and pending orders in the state directory across both operations. Confirm the same agent ID returns online after restarting the unit. The signed release job tests an actual mTLS heartbeat with the packaged service and checks identity and pending-order checksums after an upgrade and a downgrade.

# Linux release evidence

A pilot tag identifies the commit used in both clean Linux package builds. Build the two Debian architectures with `sh scripts/rebuild-pilot TAG OUTPUT`. The command checks byte equality and emits the packages and SHA-256 files after both match. The pinned Go builder runs the versioned package script with the commit timestamp.

Each package has an SPDX 2.3 file identifying its digest and included Go modules. The release workflow signs both the packages and their SPDX files. Verify a downloaded file with its corresponding Sigstore bundle, the approved source SHA, tag and workflow.

```sh
gh attestation verify "$file" --repo xquantumtrust/core --bundle "$file.sigstore.json" \
  --signer-workflow xquantumtrust/core/.github/workflows/pilot-release.yml \
  --source-ref "refs/tags/$tag" --source-digest "$commit" --deny-self-hosted-runners
```

Compare the SPDX root package checksum with the Debian artifact before installation. The installer additionally verifies the package itself.

# QuantumTrust Core

Core provides TLS observations and certificate management tools for managed systems. Use Go 1.27.4 on Linux with a C compiler for the race detector.

```sh
make verify
./bin/qt version
make tls-proof
```

The TLS experiment uses disposable Linux containers. See [the experiment](docs/tls-proof.md) for the observed algorithms and trust controls.

## Source layout

| Path | Purpose |
| --- | --- |
| `apps/cli`, `apps/tls-scanner`, `apps/agent` | Command line, TLS observations and managed Linux agent |
| `packages/crypto-discovery`, `packages/crypto-provider` | Certificate observations and algorithm capabilities |
| `packages/certificate-manager`, `packages/ca-core` | Service certificate lifecycle and issuer profiles |
| `packages/protocol`, `packages/sdk`, `packages/policy-engine` | Versioned wire types, readers and policy decisions |
| `integrations/{nginx,apache,docker,acme}` | Service adapters |
| `tests`, `scripts`, `docs` | Repeatable scenarios, tools and measured evidence |

Each component appears when implemented. Core builds as an independent Go module. Developers with access to both repositories can clone them as sibling directories and copy `docs/quantumtrust.code-workspace` into their common parent.

Go applications can [record their own HTTPS requests](docs/application-observations.md) to compare the connection before and after a certificate change.

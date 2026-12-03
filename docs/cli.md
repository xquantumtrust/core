# TLS CLI

Build with `make build`, then run `./bin/qt scan --format json --public qt.appfabrika.com`. The command makes one ordinary TLS connection. Use `--format text` for the operator summary. The JSON output conforms to the v1 report schema. Diagnostics go to stderr.

| Exit | Meaning |
| --- | --- |
| 0 | Verified TLS observation |
| 1 | Connection, verification, timeout or output failure. A completed observation attempt emits its report. |
| 2 | Invalid input, unsupported configuration or disallowed target |

For a managed local service, pass a trusted CA PEM via `--ca-file` and its port via `--port`. The public option pins TCP 443 and requires a public IP at both DNS resolution and socket connection. The full timeout is five seconds by default and includes time waiting for a scanner slot.

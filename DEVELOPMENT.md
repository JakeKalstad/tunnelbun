# Develop and verify Tunnelbun

Use the [handbook](docs/README.md) for operator workflows. Build from a trusted
checkout with Go 1.23+, Python 3.10+, make, Node.js, OpenSSL and a C compiler
for SQLite. Install the actual supported runtime dependencies for networking
or cluster tests on a disposable host.

## Build and run

```sh
make build
make dev
```

`make dev` starts a checkout-local development controller with its own state.
Use the printed HTTPS origin and verify its public CA. Do not mix development
and installed state, or configure two controllers against the same
installation. Default relational SQLite and optional PostgreSQL are
described in [database operations](docs/dual-database.md).

## Test

```sh
make test
make vet
make test-tunnelbun-user
```

Use the [acceptance guide](docs/user-acceptance.md) for Chromium and
integrated Pipkin workflows, individual scenarios, live test opt-in and CI
reports. The standard suite uses disposable fixtures, not real user state.

```sh
make test-dns
make test-uninstall
make scale-check COUNTS=100,1000,5000 CONCURRENCY=32 TRANSPORT=tcp
```

The DNS syntax test requires dnsmasq-base. The scale harness is synthetic.
For real WireGuard, GPU, cluster, confinement, recovery and external client
testing, see [production readiness](docs/production-readiness.md).

## Structure

| Path | Responsibility |
|---|---|
| `cmd/tunnelbun` | Controller startup, database/identity lifecycle |
| `cmd/tunnelbunctl` | Linux agent CLI and local operations |
| `internal/control` / `web` | Authorized HTTP/UI, REST and MCP handlers, server-rendered templates |
| `internal/core` | Network, cluster, identity-linked policy and workload domain |
| `internal/identity`, `internal/persistence` | Authentication, relational storage and transactions |
| `internal/agent` | Linux networking and enforcement |
| `deploy` | Installation, local provisioning helpers, runtime and cleanup scripts |
| `tests/user_e2e` | Real-process user acceptance runner |
| `docs` | Current handbook and actual fixture screenshots |

Keep formatted HTML/CSS readable. Use real UI navigation labels in the
handbook, preserve authorization and ZDR boundaries, and verify the same
operation over supported transports. Never relax ownership, TLS, CNI or
runtime checks to make fixtures pass.

## Documentation maintenance

The public Markdown guides in `docs/` are embedded in the controller at build time. The handbook home, search, contents and copyable code blocks are server-rendered from these same guides. Edit Markdown first; no separate HTML copy is maintained. The render subset supports headings, links, bold, inline code, lists, tables, fenced code blocks, blockquotes and embedded screenshots. Add new guides to the catalogue in `internal/control/docs.go`; preserve old help URLs in the alias map. Run the handbook regressions with `go test ./internal/control -run TestHandbook`.

Screenshots are captured on a disposable test controller using synthetic
state. Use the browser acceptance test's optional `--screenshots` output
or a separate disposable installation to refresh illustrations after UI
changes. Do not capture real tokens, recovery codes, kubeconfig credentials
or personal data. Keep images beside their relevant user steps and use
relative links. Older release commentary belongs in Git history, not the
active user handbook.

Build and run the security gates before release; a green unit suite does
not close the live or independent-review gates.

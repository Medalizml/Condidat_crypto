# VaultLine connector

A Go service that reads certificates from the VaultLine CLM API. The brief is
`EXOS.md`, the vendor API is `VENDOR_API.md`.

## Before every commit

Run `./scripts/check.sh` (gofmt, go vet, go test). Commit only when it passes.
Once per clone, enable the pre-commit hook:
`git config core.hooksPath .githooks`. Never use `git commit --no-verify`.
Never skip, delete or weaken a test, a check or a hook to make it pass.

## Layout

- `api/`: the HTTP service over a connector
- `cmd/server/`: the command that serves it
- `connector/`: the connector contract
- `vaultline/`: the VaultLine connector
- `docs/`: `decisions.md`, design choices and edge cases
- `scripts/`: `check.sh`, `load-simulator.sh`
- `.githooks/`, `.claude/`: hooks that run the check
- `simulator/`: the vendor simulator image (do not modify)

Add new packages and commands to this list in the same commit.

## Rules

- Do not change the contract in `connector/connector.go` (types, fields, JSON
  tags, documented behaviour). If a task seems to need it, stop and ask.
- Standard library first. Before adding a dependency, ask, and record why in
  `docs/decisions.md`.
- Configuration (vendor address, API key, listen address) comes from
  environment variables, never constants. Never commit secrets or `.env`.
- Do not change the Go version in `go.mod`.
- Treat the vendor as a system you do not control: handle its errors,
  timeouts and bad data.
- The inventory can hold millions of certificates: do not assume it fits in
  memory.
- New behaviour comes with tests. Tests must pass without Docker or the
  simulator.
- Record design choices and edge cases in `docs/decisions.md` (create it with
  the first entry).

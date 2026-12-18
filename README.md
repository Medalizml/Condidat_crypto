# cryptonext-go-challenge

## Getting started

### 1. Get this repository

Clone it (do not fork it), or use the archive you were given. You will push
your work to a private repository of your own, see [EXOS.md](./EXOS.md).

### 2. Install Go

Go **1.27.3** is required (see `go.mod`). With the default `GOTOOLCHAIN=auto`,
an older `go` command downloads this toolchain automatically.

```bash
go version
```

### 3. Install Docker

The VaultLine simulator ships as a `linux/amd64` Docker image, archived in
this repository (`simulator/`). Install
[Docker Desktop](https://docs.docker.com/desktop/) or
[Docker Engine](https://docs.docker.com/engine/install/). On an arm64 host
such as Apple Silicon, the image runs under emulation: Docker Desktop provides
it out of the box; with Docker Engine on arm64 Linux, register amd64 emulation
(QEMU through `binfmt_misc`) first.

```bash
docker version
```

### 4. Start the VaultLine simulator

Load the image into your local Docker once. The script verifies the archive
checksum first:

```bash
./scripts/load-simulator.sh
```

Then start it:

```bash
docker run --rm --platform linux/amd64 -p 8085:8085 \
  ghcr.io/cryptonext-security/vaultline-sim:1.0.0
```

This starts a local VaultLine CLM API on `http://127.0.0.1:8085`, serving a
fixed inventory of certificates. Its API is documented in
[VENDOR_API.md](./VENDOR_API.md). Stop it with `Ctrl+C`.

| Setting  | Environment variable (`docker run -e`) | Default                 |
| -------- | -------------------------------------- | ----------------------- |
| API key  | `VAULTLINE_API_KEY`                    | `dev-key-please-change` |

To serve it on another host port, change the left side of `-p`, for example
`-p 9085:8085` for `http://127.0.0.1:9085`.

Check that it answers:

```bash
curl -H "X-Api-Key: dev-key-please-change" \
  "http://127.0.0.1:8085/api/v2/certificates?pageIndex=1&pageSize=2"
```

### 5. Enable the pre-commit hook

Every change must pass `./scripts/check.sh` (gofmt, `go vet`, `go test`). Run
this once per clone so that Git runs it before each commit:

```bash
git config core.hooksPath .githooks
```

The check uses the `go` on your `PATH`, or else looks in the usual install
folders (`/usr/local/go`, `~/sdk`, Homebrew, Snap). Claude Code also runs the
check when its agent finishes (see `.claude/settings.json`).

## Repository layout

| Path            | Content                                                          |
| --------------- | ---------------------------------------------------------------- |
| `connector/`    | The connector contract                                           |
| `vaultline/`    | The VaultLine connector                                          |
| `docs/`         | `decisions.md`: design choices and edge cases                    |
| `simulator/`    | The simulator image archive                                      |
| `scripts/`      | `check.sh` runs all checks; `load-simulator.sh` loads the archive |
| `.githooks/`    | Hooks that run the check                                         |
| `.claude/`      | Hooks that run the check                                         |
| `CLAUDE.md`     | Rules for AI agents                                              |
| `EXOS.md`       | The exercise                                                     |
| `VENDOR_API.md` | The VaultLine API                                                |

## Exercise

See [EXOS.md](./EXOS.md) for the full challenge description.

Commit as you go — we will ask you to walk us through your work, your choices
and your tooling.

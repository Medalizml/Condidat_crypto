# cryptonext-go-challenge

A Go service that reads the certificate inventory of the VaultLine CLM API and
serves it over HTTP: one page at a time (`GET /scan`) or counted as a whole
(`GET /summary`).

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

### 6. Start the service

Create your local configuration once. Its values match the simulator of step 4:

```bash
[ -e .env ] || cp .env.example .env
```

Then, with the simulator running in another terminal, start the service with
this single command (bash or zsh):

```bash
set -a && . ./.env && set +a && go run ./cmd/server
```

It listens on `127.0.0.1:8080` and logs to the terminal. Stop it with
`Ctrl+C`.

## Configuration

The service reads environment variables only. `.env` is a shell script that the
command above loads; Git ignores it.

| Variable            | Required | Default          | Content                                                                                |
| ------------------- | -------- | ---------------- | -------------------------------------------------------------------------------------- |
| `VAULTLINE_URL`     | yes      | none             | Vendor address, an absolute `http` or `https` URL. Simulator: `http://127.0.0.1:8085`  |
| `VAULTLINE_API_KEY` | yes      | none             | Key sent to the vendor in `X-Api-Key`. Simulator: `dev-key-please-change`              |
| `LISTEN_ADDR`       | no       | `127.0.0.1:8080` | Address the service listens on                                                         |

The service does not start if a required variable is missing or the URL is not
valid. It does not call the vendor at startup, so a wrong key or a stopped
vendor shows on the first request.

If you changed the port or the key of the simulator (step 4), change `.env` to
match. The service has **no authentication**: a `LISTEN_ADDR` other than
loopback exposes the inventory to whoever can reach it.

## API

The response bodies below are **illustrative**: they show the format, with
made-up values, long ones cut with `…`. They are indented for reading.

### `GET /scan`

One page of the inventory. `page` is 0-based and defaults to 0; `pageSize` is 1
to 100 and defaults to 50.

```bash
curl "http://127.0.0.1:8080/scan?page=0&pageSize=2"
```

```json
{
  "assets": [
    {
      "id": "3f8a1c0d…",
      "subject": "CN=api.example.com,O=Example",
      "issuer": "CN=Example Issuing CA,O=Example",
      "notBefore": "2025-03-01T00:00:00Z",
      "notAfter": "2027-03-01T00:00:00Z",
      "keyAlgorithm": "RSA",
      "keySize": 2048,
      "signatureAlgorithm": "SHA256-RSA",
      "parentId": "b41e77a9…",
      "isCA": false
    },
    {
      "id": "9c02d5e4…",
      "subject": "CN=www.example.com,O=Example",
      "issuer": "CN=Example Issuing CA,O=Example",
      "notBefore": "2024-06-15T00:00:00Z",
      "notAfter": "2026-06-15T00:00:00Z",
      "keyAlgorithm": "ECDSA",
      "keySize": 256,
      "signatureAlgorithm": "SHA256-RSA",
      "parentId": "",
      "isCA": false
    }
  ],
  "page": {
    "totalElements": 2012,
    "pageNumber": 0,
    "pageSize": 2,
    "numberOfElementsInPage": 2
  }
}
```

`id` and `parentId` are the SHA-256 of the certificate and of its issuing CA.
The fields are documented in
[`connector/connector.go`](./connector/connector.go).

To walk the whole inventory, ask for pages `0` to `totalElements / pageSize`
(rounded up) minus one. Never stop on a short or empty page: unreadable
certificates are left out, so one can come before the last page.

### `GET /summary`

Counts over the whole inventory. It takes no parameters.

```bash
curl http://127.0.0.1:8080/summary
```

```json
{
  "total": 5,
  "counted": 4,
  "expired": 1,
  "quantumVulnerable": 4,
  "byKey": {
    "ECDSA-P256": 1,
    "Ed25519": 1,
    "RSA-2048": 2
  }
}
```

| Field               | Meaning                                                           |
| ------------------- | ----------------------------------------------------------------- |
| `total`             | Number of certificates the vendor reports                         |
| `counted`           | Certificates read and counted in the fields below                 |
| `expired`           | Those whose `notAfter` is past when the request starts            |
| `quantumVulnerable` | Those with an RSA, ECDSA, Ed25519 or X25519 key                   |
| `byKey`             | Count per key: `RSA-2048`, `ECDSA-P256`, `Ed25519`, `X25519`, ... |

Every request reads the whole inventory again, so it gets slower as the
inventory grows. `expired` depends on the day you ask.

### Errors

An error of these two endpoints is JSON. For example, `pageSize=101` gets a 400:

```json
{"error": "vaultline: invalid page request: pageSize 101 is not between 1 and 100"}
```

| Status | Meaning                                                |
| ------ | ------------------------------------------------------ |
| 400    | A `/scan` parameter cannot be used                     |
| 502    | The vendor request failed, a wrong API key included    |
| 504    | The vendor did not answer in time                      |

The body of a 502 or 504 does not give the cause: it is in the service log. An
unknown route or another method gets a plain text 404 or 405.

## Edge cases

- The vendor returns at most 50 certificates a page, although it documents 100.
  A larger `pageSize` is built from several vendor pages.
- A certificate that cannot be read is logged and skipped. It is in `total`,
  not in `counted`.
- A certificate the vendor lists twice is returned, and counted, twice.
- `parentId` is empty when the certificate has no issuer, or its CA is not
  found or cannot be decoded.
- If the inventory changes while it is being read, a certificate can be missed
  or seen twice.
- There is no retry and no partial summary: one failing page or CA lookup fails
  the whole request.

The reasons, and the other cases, are in
[docs/decisions.md](docs/decisions.md).

## What I would do next

1. Build the summary in the background and serve that snapshot with its age.
   Today a million certificates mean 20,000 vendor requests per `/summary`.
2. Retry vendor errors with backoff.
3. Shut down gracefully, letting requests in flight finish.
4. Add authentication before the service listens beyond loopback.
5. Bound the CA cache and give it an expiry.
6. Add Docker Compose, CI and an OpenAPI description (the bonus of
   [EXOS.md](./EXOS.md)).

## Repository layout

| Path            | Content                                                          |
| --------------- | ---------------------------------------------------------------- |
| `api/`          | The HTTP service over a connector                                |
| `cmd/server/`   | The command that serves it                                       |
| `connector/`    | The connector contract                                           |
| `vaultline/`    | The VaultLine connector                                          |
| `docs/`         | `decisions.md`: design choices and edge cases                    |
| `simulator/`    | The simulator image archive                                      |
| `scripts/`      | `check.sh` runs all checks; `load-simulator.sh` loads the archive |
| `.githooks/`    | Hooks that run the check                                         |
| `.claude/`      | Hooks that run the check                                         |
| `.env.example`  | Template of the local configuration                              |
| `CLAUDE.md`     | Rules for AI agents                                              |
| `EXOS.md`       | The exercise                                                     |
| `VENDOR_API.md` | The VaultLine API                                                |

## Exercise

See [EXOS.md](./EXOS.md) for the full challenge description.

Commit as you go — we will ask you to walk us through your work, your choices
and your tooling.

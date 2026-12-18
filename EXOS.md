# Technical Challenge - Senior Go Developer

Read this page from top to bottom before you start. Setup instructions are in
[README.md](./README.md).

## 1. Context, stack and submission

### Context

Our product inventories the cryptographic assets of an organization. Part of
that inventory comes from connectors: each one reads a third-party system — a
CLM platform, a cloud KMS, … — through its API and turns what it finds into
our own asset model.

You will build the connector for **VaultLine**, a fictional certificate
lifecycle management (CLM) vendor. VaultLine comes as a simulator (Docker
image) with a fixed inventory of certificates. Its API is documented in
[VENDOR_API.md](./VENDOR_API.md). Treat the simulator as the vendor's system:
you do not control it.

### Stack

- Go (version pinned in `go.mod`).
- Standard library preferred. Any third-party dependency must be justified.

### Submission

1. Push your work to a **private** Git repository. Do not fork this one: a
   fork of a public repository is public.
2. Share it with the person who sent you this exercise, before the end of
   your working time.
3. We will clone it and follow your README to install and run it. Anything
   that must be installed after a clone has to be covered by your README.

## 2. Time

| Step                 | Duration   | Who              |
| -------------------- | ---------- | ---------------- |
| Work on the exercise | 90 minutes | You, alone       |
| Review               | 45 minutes | You and us       |

The review starts right after your working time.

You will not be able to do everything in 90 minutes: prioritising is part of
the exercise. Write down what you would do next.

## 3. What we expect: code

### 3.1 Connector

Implement the `connector.Connector` interface of
[`connector/connector.go`](./connector/connector.go) for VaultLine.

`Scan` returns one page of the inventory as `Asset`s. The fields of an `Asset`
and the paging conventions are documented in `connector/connector.go`.

### 3.2 Service

Expose the connector through an HTTP service with two endpoints.

#### `GET /scan`

Query parameters `page` (0-based) and `pageSize`. Returns the `ScanResult` of
the requested page as JSON.

#### `GET /summary`

Returns, over the **whole** VaultLine inventory:

- the number of certificates per key algorithm and key size (for example
  `RSA-2048`, `ECDSA-P256`, `Ed25519`);
- the number of expired certificates;
- the number of quantum-vulnerable certificates. For this exercise, a
  certificate is quantum-vulnerable if its public key is RSA, ECDSA, or
  Ed25519/X25519 based.

The response format is up to you; document it.

### 3.3 Requirements

- Input validation and clean error handling.
- The vendor address and API key are configuration, not constants.
- Tests.
- Scalability: the simulator holds about 2,000 certificates, a real inventory
  holds millions. We will pay particular attention to correctness of
  pagination, behavior under large inventories, and how edge cases are
  documented.
- A README that explains how to set up, run, and use the service. It gives
  the **single command** that starts the service, which listens on
  `127.0.0.1:8080` by default.

### 3.4 Bonus

- Docker / Docker Compose.
- Basic CI pipeline.
- OpenAPI documentation.

## 4. What we expect: AI

1. Come with your own setup — skills, agents, hooks, MCP servers,
   configuration — and use the AI tools you prefer. Using what you already
   have is expected, not a shortcut. You remain fully responsible for the code
   you submit and must be able to explain and justify every technical choice.
2. After you, a colleague who is not a Go expert will deliver the next
   features in your repository with an AI agent. Prepare the repository so
   that their work cannot degrade it.
3. Keep the transcript or export of your agent session and bring it to the
   review.
4. At the start of the review, tell us what you brought with you and what you
   wrote during the session.

# Decisions and edge cases

## VaultLine connector (`vaultline/`)

### Configuration and vendor requests

- `VAULTLINE_URL` and `VAULTLINE_API_KEY` have no default: a connector with a
  missing one is not created.
- Each vendor request has its own timeout (10 s by default). The caller's
  context bounds the whole call.
- Redirects are not followed: Go would send `X-Api-Key` to the new host. A
  redirect is reported as an error.
- A response is read up to 10 MiB. A larger one is an error.
- A status other than 200 is an `*APIError` with the request path and the
  vendor's message, cut to 200 bytes, with the API key redacted.
- There is no retry. The caller decides whether to ask again.

### Certificate to asset

- Every asset field comes from the PEM certificate. The vendor's `notAfter` and
  `serial` are not used for the asset.
- `ID` is the lowercase hex SHA-256 of the DER.
- Only the first PEM block is read. It must be a `CERTIFICATE`.
- Key size is the RSA or DSA modulus, or the curve size for ECDSA. Ed25519 and
  X25519 are reported as 256, the size of their public keys.
- Go's certificate parser leaves X25519 keys out, so the key is read again from
  the subject public key info.
- A key type the connector does not know keeps the asset, with size 0 and the
  algorithm's name, or `Unknown`. An unknown signature algorithm is `Unknown`.

### Parent CA

- `ParentID` is the SHA-256 of the DER of the CA that `issuerId` names. The CA
  is not parsed, so one that Go cannot read still has an ID.
- `issuerId` is trusted: the certificate's signature is not verified against the
  CA.
- A root CA certificate is treated like any other: whatever `issuerId` the
  vendor gives it is used, so its `ParentID` may equal its `ID`. The simulator
  lists no root CA certificate.
- A certificate with an empty `issuerId` has an empty `ParentID` (135 of the
  simulator's 2012).
- A CA that is not found, or whose PEM does not decode, gives an empty
  `ParentID` and a log line. So does an `issuerId` of `.` or `..`, which would
  change the request path.
- Each CA is asked for once, across pages and concurrent calls. The cache has no
  expiry and no size limit: it grows with the number of CAs, not of
  certificates. Restart the service to refresh it.
- Any other error on a CA fails the whole page and is not cached.

### Pagination

- The vendor's first `pageIndex` is 1, so our page 0 starts there. The
  simulator refuses `pageIndex=0` with a 400.
- **The vendor returns at most 50 certificates a page**, not the 100 of
  `VENDOR_API.md`: a larger `pageSize` is silently cut to 50, and offsets are
  computed with 50. The connector still accepts 1-100 and builds a page larger
  than 50 from up to three vendor pages of 50. If the inventory changes between
  those requests, a certificate can be missed or seen twice.
- Past the last page the simulator answers 200 with an empty `results`.
- `pageSize` outside 1-100 and a negative or overflowing page are rejected
  before any vendor call, with an error wrapping `ErrInvalidRequest`.
- A vendor answer is rejected if `count`, `pageIndex` or `pageSize` is missing,
  `count` is negative, the echoed index or size is not the one asked for, or it
  holds more than `pageSize` results.
- It is also rejected if it holds fewer results than `count` puts on that page:
  accepting it would silently drop certificates. The vendor pages of a large
  page are read until `count` is reached.
- A certificate that cannot be read is logged (vendor `id`, `serial` and
  reason) and skipped. Go also refuses some certificates other tools accept,
  such as negative serial numbers or unsupported elliptic curves. The simulator
  has 6 such entries out of 2012: broken PEM, broken DER and a public key.
- The vendor lists some certificates twice (2 entries on the simulator, same
  `id` and PEM). They are returned as listed: removing them would need the whole
  inventory, and `count` includes them.
- So a page can hold fewer assets than `pageSize`, or none, while
  `TotalElements` still counts the skipped ones. To walk the inventory, stop on
  the page count (`TotalElements` / `pageSize`, rounded up), never on a short
  page.

## HTTP service (`api/`)

### `GET /scan`

- `page` is 0-based and defaults to 0. `pageSize` is 1-100 and defaults to 50,
  which is one vendor request.
- A parameter that is not an integer, is present but empty, or is given twice is
  a 400, and so is a malformed query string. Unknown parameters are ignored.
- The bounds of a page are the connector's: the service turns its
  `ErrInvalidRequest` into a 400 with the connector's message, which holds only
  numbers.
- One scan is bounded to 30 s. A page can take up to three vendor pages and one
  request per new CA, each with its own 10 s. On a cold CA cache a slow vendor
  can cause a 504; the CAs already read stay cached, so a retry gets further.

### `GET /summary`

The answer, over the whole inventory:

```json
{"total": 3, "counted": 3, "expired": 1, "quantumVulnerable": 3,
 "byKey": {"ECDSA-P256": 1, "RSA-2048": 2}}
```

- `total` is the vendor's `count`. `counted` is the number of certificates read
  and counted.
- `expired` counts those whose certificate `notAfter` is before the start of the
  walk.
- `quantumVulnerable` counts RSA, ECDSA, Ed25519 and X25519 keys, the
  definition of `EXOS.md`. DSA is not listed there and is not counted.
- `byKey` counts by key: `RSA-2048`, `DSA-2048`, `ECDSA-P256`. `Ed25519` and
  `X25519` are the name alone, and so is a key of unknown size (`Unknown`). An
  expired certificate is counted here and in `quantumVulnerable` too.
- Query parameters are ignored.

Limits of this first version:

- Each request walks the whole inventory, one page of 50 at a time: 20,000
  vendor requests for a million certificates, plus one per new CA. Concurrent
  requests each walk again.
- There is no overall time limit. Each page is bounded to 30 s, and the walk
  stops when the client leaves. An inventory that grows faster than it is read
  keeps the walk going until then.
- The inventory may change during the walk: a certificate can be missed or
  counted twice, and `counted` may not match `total`, the count of the last
  page.
- A page that fails, a CA lookup included, gives a 502 or 504 and no counts. The
  next request starts again from page 0; only the CA cache is kept. The summary
  does not use `ParentID`, but `Scan` resolves it, so a failing CA endpoint
  fails the summary.
- An unreadable certificate is not a failure: it is in `total` and not in
  `counted`, so `expired` and `quantumVulnerable` can be too low.
- A certificate the vendor lists twice is counted twice: removing duplicates
  needs memory that grows with the inventory.

Next step: a snapshot built in the background and cached, served with its age,
so that a request does not wait for the walk.

### Errors

- An error is `{"error": "..."}`.
- A vendor timeout is a 504 `vendor timed out`. Any other vendor failure is a
  502 `vendor request failed`, a refused API key (vendor 401) included: it is
  not the client's key.
- The body of a 5xx is that fixed text. The cause goes to the log only.
- If the client leaves before the answer, nothing is written or logged.
- An unknown route or another method is answered by `http.ServeMux` in plain
  text, not JSON.

## Server command (`cmd/server/`)

### Running it

The service reads only environment variables. To keep them in a local file,
copy the template once:

```bash
[ -e .env ] || cp .env.example .env
```

then start the service with one command:

```bash
set -a && . ./.env && set +a && go run ./cmd/server
```

`.env` is ignored by Git. There is no `.env` loader in Go: the shell does it,
and no dependency is needed.

### Listening and limits

- `LISTEN_ADDR` defaults to `127.0.0.1:8080`. The vendor address and API key
  have no default.
- The service has no authentication. Another `LISTEN_ADDR` exposes the
  inventory to whoever can reach it.
- The write timeout is the scan timeout plus 10 s, so a 504 can still be sent.
  `GET /summary` can outlast it: before each page it moves its own write
  deadline to 40 s ahead (`http.ResponseController`). The other routes keep the
  server's setting.
- There is no graceful shutdown: stopping the process drops the requests in
  flight. It is a next step.

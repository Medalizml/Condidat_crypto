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
- A CA that is not found, or whose PEM does not decode, gives an empty
  `ParentID` and a log line. So does an `issuerId` of `.` or `..`, which would
  change the request path.
- Each CA is asked for once, across pages and concurrent calls. The cache has no
  expiry and no size limit: it grows with the number of CAs, not of
  certificates. Restart the service to refresh it.
- Any other error on a CA fails the whole page and is not cached.

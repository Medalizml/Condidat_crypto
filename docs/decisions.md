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

# VaultLine CLM — REST API v2

VaultLine exposes the certificates it manages through a read-only REST API.
All responses are JSON (`Content-Type: application/json`).

Base URL of the local simulator: `http://127.0.0.1:8085`

## Authentication

Every request must carry an API key in the `X-Api-Key` header. API keys are
created from the VaultLine console (**Settings → API keys**).

The local simulator accepts the key set in the `VAULTLINE_API_KEY` environment
variable (default: `dev-key-please-change`).

A request without a valid key is rejected with `401 Unauthorized`.

## Errors

Errors use the following body:

```json
{
  "status": 404,
  "error": "Not Found",
  "message": "CA 3f2a… not found"
}
```

| Status | Meaning                          |
| ------ | -------------------------------- |
| 400    | Invalid query parameter          |
| 401    | Missing or invalid API key       |
| 404    | Unknown resource or route        |

## List certificates

```
GET /api/v2/certificates
```

Returns the certificates of the tenant, page by page.

### Query parameters

| Name        | Type    | Description                                               |
| ----------- | ------- | --------------------------------------------------------- |
| `pageIndex` | integer | Page to return.                                           |
| `pageSize`  | integer | Number of certificates per page. Default 20, maximum 100. |

### Response

| Field       | Type    | Description                     |
| ----------- | ------- | ------------------------------- |
| `results`   | array   | Certificates of this page       |
| `pageIndex` | integer | Page returned                   |
| `pageSize`  | integer | Page size                       |
| `count`     | integer | Total number of certificates    |

Certificate object:

| Field         | Type   | Description                                                            |
| ------------- | ------ | ---------------------------------------------------------------------- |
| `id`          | string | VaultLine identifier of the certificate                                |
| `serial`      | string | Serial number, hexadecimal                                             |
| `certificate` | string | The certificate, PEM encoded                                           |
| `issuerId`    | string | VaultLine identifier of the issuing CA, see [Get a CA](#get-a-ca)      |
| `notAfter`    | string | Expiry date, `YYYY-MM-DD hh:mm:ss`                                     |

### Example

```bash
curl -H "X-Api-Key: $VAULTLINE_API_KEY" \
  "http://127.0.0.1:8085/api/v2/certificates?pageIndex=1&pageSize=2"
```

```json
{
  "results": [
    {
      "id": "00132720-9d5c-454a-8631-d9f6d1c5b923",
      "serial": "31DB2742437CE84CA9467D4176BF3B5B",
      "certificate": "-----BEGIN CERTIFICATE-----\nMIIB1zCCAYmgAwIBAgIQ…\n-----END CERTIFICATE-----\n",
      "issuerId": "7d4286d7-b73b-4c84-bc9c-aee86bc7515e",
      "notAfter": "2029-02-18 03:43:34"
    },
    {
      "id": "0074b4d2-dd6e-4ec7-b6c9-121ada4146f5",
      "serial": "674CA8F60D226980E3E1D418A1786C1D",
      "certificate": "-----BEGIN CERTIFICATE-----\nMIIC2zCCAo2gAwIBAgIQ…\n-----END CERTIFICATE-----\n",
      "issuerId": "7d4286d7-b73b-4c84-bc9c-aee86bc7515e",
      "notAfter": "2027-11-18 04:04:32"
    }
  ],
  "pageIndex": 1,
  "pageSize": 2,
  "count": 2012
}
```

## Get a CA

```
GET /api/v2/cas/{id}
```

Returns the certificate authority with the given VaultLine identifier.

### Response

| Field         | Type   | Description                                                   |
| ------------- | ------ | ------------------------------------------------------------- |
| `id`          | string | VaultLine identifier of the CA                                |
| `certificate` | string | The CA certificate, PEM encoded                               |
| `issuerId`    | string | VaultLine identifier of the parent CA; empty for a root CA    |

Returns `404 Not Found` if no CA has this identifier.

### Example

```bash
curl -H "X-Api-Key: $VAULTLINE_API_KEY" \
  "http://127.0.0.1:8085/api/v2/cas/7d4286d7-b73b-4c84-bc9c-aee86bc7515e"
```

```json
{
  "id": "7d4286d7-b73b-4c84-bc9c-aee86bc7515e",
  "certificate": "-----BEGIN CERTIFICATE-----\nMIIBtjCCAWigAwIBAgIQ…\n-----END CERTIFICATE-----\n",
  "issuerId": "f9ea63d1-d7bc-464b-b37e-86cba038f5f0"
}
```

# Azure response fixtures

Recorded Azure responses that the automated tests replay. No test calls Azure.

Each file is one request and the response it got, recorded from the validation sandbox with
`eng/sandbox/Save-QDaySandboxResponses.ps1` and sanitized with
`eng/sandbox/ConvertTo-QDayFixtures.ps1`. Do not edit the files by hand: change the scripts and
run them again, so the fixtures stay what Azure really returned.

## Format

```json
{
  "name": "kv-main-list",
  "request": {
    "method": "GET",
    "url": "https://kv-qday-main.vault.azure.net/certificates?api-version=2026-04-01&includePending=false",
    "authenticated": true,
    "body": {}
  },
  "response": {
    "status": 200,
    "headers": { "Content-Type": "application/json; charset=utf-8" },
    "body": {}
  }
}
```

- `request.authenticated` says whether the request carried a bearer token. The `*-challenge`
  fixtures are the same requests without one.
- `request.body` is present for the Resource Graph queries only.
- `response.headers` holds only `Content-Type`, `WWW-Authenticate`, `Retry-After` and the Resource
  Graph quota headers. Every other header is dropped.
- `response.body` is the JSON body. A body that is not JSON would be in `response.bodyText`.
- A request that got no HTTP response has `"failure": "NameResolutionError"` (or
  `"ConnectionError"`) in place of `response`.

## What is in them

| Files | Content |
| --- | --- |
| `arm-*` | Resource Manager: the subscription list, one subscription, a subscription that does not exist, the tenant list. |
| `graph-*` | Resource Graph: the Key Vaults of the subscription (in one page, in pages of two, and in one query that also names a subscription the caller cannot see), the subscription as a resource container (by subscription, by management group and for a management group that does not exist), the two resource types that the sandbox does not hold, and a query that is refused. |
| `kv-main-*` | A vault that can be read: the certificate list (in one page and in pages of five), every certificate, its versions, a certificate that does not exist and an unknown API version. |
| `kv-rbac-*`, `kv-policy-*`, `kv-firewall-*`, `kv-private-*` | Four vaults that refuse access: no role (`ForbiddenByRbac`), no access policy (`AccessDenied`), a firewall (`ForbiddenByFirewall`), and public network access disabled for a caller that has a role (`ForbiddenByConnection`). |
| `kv-missing-host` | A vault name that does not resolve. |

The certificates are throwaway test certificates under the reserved name `qday-sandbox.example`.
`eng/sandbox/README.md` lists them.

## Fake values

Nothing in these files identifies a real subscription.

| Real value | Replaced by |
| --- | --- |
| Subscription ID | `11111111-1111-1111-1111-111111111111` |
| Tenant ID | `22222222-2222-2222-2222-222222222222` |
| Caller object ID | `33333333-3333-3333-3333-333333333333` |
| Caller application ID | `44444444-4444-4444-4444-444444444444` |
| Any other GUID | `00000000-0000-0000-0000-00000000000N` |
| Vault names | `kv-qday-main`, `kv-qday-rbac`, `kv-qday-policy`, `kv-qday-firewall`, `kv-qday-private`, `kv-qday-missing` |
| Resource group names | `rg-qday-main`, `rg-qday-sandbox` |
| Certificate version IDs | `0000000000000000000000000000000N` |
| Subscription and tenant names, tenant domain | `QDay Fixture Subscription`, `QDay Fixture Tenant`, `qdayfixture.onmicrosoft.com` |
| Caller IP address | `203.0.113.10` (reserved for documentation) |
| Paging tokens | `fixture-skiptoken-kv-N`, `fixture-skiptoken-graph-N` |

Test code may invent further vault names that start with `kv-qday-` and further GUIDs of the `00000000-...` family.

`00000000-0000-0000-0000-00000000dead` is the made-up subscription ID that the recorder asks for
to get a "not found" response.

A test in `tests/QDay.Azure.Tests` fails when a fixture holds a GUID, IP address or tenant domain
that is not in this table.

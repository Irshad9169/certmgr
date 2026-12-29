# REST API

Interactive documentation is served at `/docs` (Swagger UI), `/redoc`, and the
OpenAPI spec at `/api/v1/openapi.json`. All endpoints are prefixed `/api/v1`.

## Authentication

1. `POST /auth/login` `{username, password, mfa_code?}` → `{access_token, refresh_token, ...}`
2. Send `Authorization: Bearer <access_token>` (or `X-API-Key: <token>` for API tokens).
3. `POST /auth/refresh` with the refresh token rotates the access token.
4. `POST /auth/logout` revokes the refresh token.

### Creating API tokens
`POST /auth/tokens` (authenticated) → returns the token **once**; only its SHA-256
hash is stored. Use for CI/CD.

## Error envelope

All errors return `{"error": {"code": "...", "message": "...", "details": {...}}}`.
Common codes: `UNAUTHORIZED`, `FORBIDDEN`, `VALIDATION_ERROR`, `NOT_FOUND`,
`CONFLICT`, `RATE_LIMITED`, `PROVIDER_ERROR`, `DEPLOYMENT_ERROR`, `MAINTENANCE_MODE`.

## Core resources

### Certificates
| Method | Path | Purpose |
|---|---|---|
| GET | `/certificates` | Inventory (search, filters, sort, pagination) |
| GET | `/certificates/{id}` | Details |
| PATCH | `/certificates/{id}` | Edit platform metadata (`auto_renew`, `environment`, `owner_id`, `notes`) — never the cert/key material (`certificate:edit`) |
| POST | `/certificates/issue` | Issue (wizard payload) — returns queued or completed |
| POST | `/certificates/{id}/renew` | Renew (`{force}`) |
| POST | `/certificates/{id}/renewal/cancel` | Cancel a renewal stuck in progress (e.g. after a worker crash mid-renewal) — returns the certificate to its normal status (`certificate:renew`) |
| POST | `/certificates/{id}/revoke` | Revoke (`{reason, delete_after}`) |
| POST | `/certificates/{id}/clone` | Clone to new domains |
| POST | `/certificates/import/upload` | Multipart import (cert/key/chain/pfx) |
| POST | `/certificates/import/paths` | Server-side import from paths |
| POST | `/certificates/import/godaddy` | Fetch one already-issued certificate from GoDaddy by `domain` or `certificate_id` (requires `godaddy.api_key`/`godaddy.api_secret` in Settings) |
| POST | `/certificates/import/godaddy/sync-all` | Fetch every currently-issued, non-revoked certificate visible to the configured GoDaddy API key and import whichever ones aren't already tracked (matched by fingerprint; duplicates are skipped, not re-imported) |
| POST | `/certificates/bulk` | `{action: renew\|revoke\|deploy\|issue\|delete\|usage_scan, ids: [...], options}` |
| GET | `/certificates/{id}/download/{fmt}` | `zip\|pem\|key\|chain\|fullchain\|pfx` (audited; key gated) |
| DELETE | `/certificates/{id}?ignore_discovery=` | Delete (default `true`: for imported/discovered certs, records the fingerprint in discovery_ignores so a future scan doesn't re-import it; pass `false` to let a scan pick it back up) |
| GET | `/certificates/{id}/executions` | Execution history with logs |
| POST | `/certificates/{id}/favorite` · `/tags` | Favorites / tags |
| POST | `/certificates/wizard/validate/*` | Step-level wizard validation |
| GET | `/certificates/{id}/usage` | Usage discovery results + summary (wildcard/multi-SAN certificates) |
| POST | `/certificates/{id}/usage/scan` | Trigger a usage discovery scan (`certificate:usage_scan`) |
| GET | `/certificate-usage/scans/{id}` | Usage scan progress/status |
| GET | `/certificate-usage/scans/{id}/results` | Results for one specific scan |

### Servers & deployment
| Method | Path | Purpose |
|---|---|---|
| GET/POST/PATCH | `/servers` | Inventory CRUD |
| POST | `/servers/{id}/test` | SSH connectivity test |
| POST | `/servers/{id}/command` | Allowlisted remote command |
| POST | `/servers/{id}/service/{svc}/{action}` | status/restart/reload/stop/start |
| POST | `/deployments` | Deploy certificate to server |
| GET | `/deployments` | Deployment history |
| POST | `/deployments/{id}/rollback` | Manual rollback |
| GET/POST | `/deployments/templates` | Deployment templates |

### Operations
| Resource | Paths |
|---|---|
| Hooks | `/hooks` (CRUD) |
| Discovery | `/discovery/run` (filesystem), `/discovery/network-scan`, `/discovery/ct-monitor`, `/discovery/runs`, `/discovery/network-sightings`, `/discovery/ignored` |
| Findings | `/findings`, `/findings/{id}` (Certificate Transparency findings — status lifecycle) |
| Health | `/health/certificate/{id}/scan`, `/health/certificate/{id}/checks` |
| Compliance | `/compliance/dashboard`, `/compliance/report` |
| Reports | `/reports/{type}.{csv\|xlsx\|pdf\|json}` |
| Webhooks | `/webhooks/endpoints`, `/webhooks/deliveries` |
| Notifications | `/notifications/settings`, `/notifications` |
| Jobs | `/jobs`, `/jobs/{id}/retry` |
| Audit | `/audit` |
| Dashboard | `/dashboard/*` |
| Search | `/search?q=` |
| AI | `/ai/explain/{exec_id}`, `/ai/troubleshoot/{exec_id}`, `/ai/recurring-failures`, `/ai/predict-renewal-failures`, `/ai/summarize/{cert_id}` |
| Backups | `/backups`, `/backups/run` |
| Users/Roles | `/users`, `/users/roles` |
| Settings | `/settings`, `/settings/{key}`, `/settings/maintenance` |
| Providers | `/providers` |
| Scheduled jobs | `/scheduled-jobs` |

## Pagination & filtering

- Lists accept `page`, `page_size` (≤500), `sort_by`, `sort_dir`, `search`, and
  field filters (`status`, `environment`, `issuer`, `provider`, `key_type`,
  `renewal_status`, `cert_type`, `owner_id`, `tags`, `auto_renew`).
- Responses include `{items, total, page, page_size, pages, summary}`.

## Webhooks (outbound)

Signed with `X-CertMgr-Signature: sha256=<hmac>` (HMAC-SHA256 over the raw JSON
body with the endpoint secret). Retries: the delivery record keeps response codes
and errors; a worker redelivers failed events.

## Rate limiting

- Login: `10/minute` per IP.
- General API: `300/minute` per IP (Redis-backed in production; headers
  `X-RateLimit-*` enabled).

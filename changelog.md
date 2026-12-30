# Changelog

All notable changes to CertMgr are documented here. Format based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows
[SemVer](https://semver.org/).

---

## [1.0.0] — 2026-08-12 — Initial production release

The complete enterprise SSL certificate lifecycle management platform.

### Added — Core platform
- **Certificate lifecycle**: issue (single / multi-SAN / wildcard), renew
  (manual + automatic), revoke, import (PEM/CRT/CER/PFX with automatic
  metadata extraction), clone, bulk actions, favorites, tags, ownership.
- **Providers (plugin registry)**: Let's Encrypt via Certbot (ACME v2) and
  internal PKI (OpenSSL CA). Extensible via `certmgr.providers` entry points
  (DigiCert, GoDaddy, Sectigo, GlobalSign, Entrust, MS ADCS planned).
- **Validation methods**: HTTP-01, DNS-01, manual HTTP/DNS, standalone,
  webroot, custom auth/cleanup hooks (env vars, execution user, working dir,
  timeout).
- **Key types**: RSA 2048/4096, ECDSA P-256/P-384.
- **Deployment engine**: SSH/SCP/SFTP/rsync; Nginx/Apache/HAProxy/OpenVPN/
  Tomcat/Jetty/NodeJS/IIS/PKCS12/custom templates; pre/post-deploy hooks;
  backup → replace → reload → TLS verify → **automatic rollback**.
- **Servers**: inventory, connectivity testing, restricted remote command
  center (allowlist), service control.
- **Discovery**: scheduled scans of /etc/letsencrypt, /etc/pki, /etc/nginx,
  custom paths; auto-import.
- **Health & compliance**: health scores, compliance engine (key length,
  curves, signature algorithms, lifetime, duplicates, unused).
- **Notifications**: SMTP, Slack, Microsoft Teams, signed webhooks; expiry
  thresholds 60/30/15/7/3/1 + lifecycle events; daily summary.
- **RBAC**: administrator / certificate_manager / operator / read_only with
  granular permissions.
- **Auth**: JWT access+refresh (rotation, revocation), API tokens, TOTP MFA,
  account lockout, password policy, CSRF protection.
- **Audit**: every action logged (user, IP, browser, device, duration, result).
- **Background jobs**: Celery workers + beat (renewal, discovery, health,
  compliance, backup, retention, notifications, summary); APScheduler mode.
- **REST API**: full OpenAPI/Swagger; certificates, servers, deployments,
  hooks, discovery, health, compliance, reports, notifications, webhooks,
  jobs, audit, dashboard, search, AI, backups, users, settings.
- **Reports**: CSV / XLSX / PDF / JSON (inventory, expiry, history, failures,
  audit).
- **AI assistant**: explain failures, troubleshooting, recurring-failure
  detection, renewal-failure prediction.
- **Observability**: Prometheus metrics, Grafana dashboard, health endpoints,
  structured JSON logs with redaction.
- **Frontend**: React + TypeScript + MUI + Tailwind; dark/light themes;
  dashboard with charts; 7-step issue wizard with live console; certificate
  details; servers + command center; deployments; discovery; hooks;
  notifications; audit; users; settings + maintenance; compliance; reports;
  AI.
- **CLI**: issue, renew, revoke, deploy, import-cert, verify, inventory,
  discover, server-test, status.
- **Infra**: Docker images (api/worker/beat), docker-compose, nginx config,
  systemd units, GitHub Actions CI/CD.
- **Database support**: PostgreSQL (primary), MariaDB/MySQL (fallback),
  SQLite (dev) — dialect-safe SQL, Alembic migrations.

### Added — Operations (later in 1.0.0)
- **Backups**: daily full backup (certificate material incl. encrypted keys +
  database dump via `pg_dump`/`mysqldump`), retention cleanup, `certmgr backup`
  CLI, admin API.
- **Backup verification**: weekly integrity checks (archives open, required
  members, SHA-256 vs DB record, dump readability), `certmgr verify-backups`,
  Celery task + systemd timer.
- **Restore**: per-certificate restore from archives (fingerprint match or new
  row import), keys stay encrypted at rest, `--dry-run` preview, admin API,
  audited.
- **Data retention**: configurable purge of execution/audit/notification
  history (`CERTMGR_EXECUTION_RETENTION_DAYS` 365, `AUDIT` 730,
  `NOTIFICATION` 365) — bounds DB growth; daily timer + beat task + CLI +
  admin API.
- **First-login password change**: UI now forces and presents a change-password
  screen when `must_change_password` is set.

### Fixed
- **CSRF login deadlock**: auth endpoints are CSRF-exempt by design (public +
  SameSite=Lax mitigation); non-auth state-changing requests remain protected.
  Login self-heals on stale cookies (force token refresh + retry).
- **Token-refresh deadlock** ("Loading platform…" forever): refresh/login
  endpoints exempt from the refresh-retry loop; logout is non-blocking and
  clears the local session immediately.
- **`cors_origins` parsing**: accepts JSON, quote-stripped (`[https://a]`) and
  plain comma-separated forms — fixes env-file `source` failures.
- **MariaDB/MySQL `MEDIUMTEXT`**: stdout/stderr/notification body columns
  widened (TEXT caps at 64 KB; logs up to 100 KB) via dialect-guarded
  migration (no-op on PostgreSQL/SQLite).
- **`CERTMGR_BACKUP_CRON` quoting** in the env file (bash `source` no longer
  errors).
- **Bootstrap-admin seeding race** across uvicorn workers (IntegrityError
  handled, retried).
- **Health check accuracy** in the installer (checks the API on :8000 for
  `"ready"`, not the nginx port-80 redirect).
- **`useradd` on NFS-mounted /home**: fallback to `-M -d <storage>`.
- **Empty backup archives** for material-less certificates are no longer
  created (skipped).
- **RBAC gap**: `/users` and `/users/roles` now admin-only.
- **Log redaction + CLI JSON output**: CLI logs routed to stderr so JSON
  stays clean.
- **Python 3.11 support** verified end-to-end (CI matrix 3.11 + 3.13);
  `requires-python >= 3.11`; installer auto-detects an existing interpreter.

### Security
- Hardened `.gitignore` (inline comments break patterns) so demo CA keys and
  demo storage can never be committed.
- Secret scan in CI; Trivy vulnerability scan on images.

---

## [1.1.0] — 2026-08-20 — Reliability fixes, GoDaddy import, observability

The 1.0.0 release above was a freshly-scaffolded, single-commit codebase with
several critical paths never actually exercised end-to-end. This release is
the result of taking it live on a real internal server and fixing what that
surfaced — security hardening, several silent-failure bugs in the async job
pipeline, and a handful of new operator-facing features.

### Fixed — critical reliability
- **`session_scope()` was missing `@contextmanager`**, breaking every single
  Celery task since the initial commit (`'generator' object does not support
  the context manager protocol`) — the root cause behind bulk actions,
  discovery runs, and queued issuance all silently doing nothing.
- **Async/queued issuance dropped hook/webroot/standalone-port/email
  configuration** — `_execute_issuance()`'s reconstruction path only carried
  6 basic fields from the certificate row. Now persisted on `Certificate` and
  restored on the async path (migration `3f7a9c2e5b1d`).
- **Bulk actions and job retry crashed in real (non-eager) deployments**:
  `.delay()` was called on plain dispatch helper functions, not the actual
  Celery tasks, raising `'function' object has no attribute 'delay'` — masked
  in tests because they always run in eager mode.
- **`discovery.scan_paths` was a dead setting** — `settings_scan_paths()`
  called `get_setting()` with the wrong signature, always raised, and
  silently fell back to hardcoded defaults regardless of what was configured.
  Discovery's imported/skipped counts also always reported 0 (dead stub
  functions overwrote the real, correctly-incremented values).
- **Notification expiry thresholds were a dead env var**
  (`CERTMGR_EXPIRY_WARNING_DAYS` was defined and documented but never read;
  the real logic used a hardcoded `(60, 30, 15, 7, 3, 1)` tuple). Now a live,
  Settings-page-editable value (`notification.expiry_warning_days`), with the
  Notifications page's event-subscription list generated from it instead of
  a matching hardcoded array.
- **PDF reports had no column widths and non-wrapping cells** — a full issuer
  DN, or the 17-column inventory report in general, ran off the edge of the
  page instead of wrapping.
- **Prometheus: 4 of 6 metrics were defined but never incremented anywhere**
  (certbot executions, job outcomes, certificate/expiry gauges) — wired up,
  plus multiprocess-mode support so worker-process activity (where virtually
  all real certbot/job work happens) is actually visible to `/metrics`
  scraped from the API process.
- Certificate delete blocked imported certificates regardless of status
  (only failed/revoked/archived were deletable) — relaxed for imported
  (non-platform-managed) certs specifically, since CertMgr was never their
  issuing/renewal authority.

### Added
- **Certificate delete** and **server delete** — permission codes existed
  with no function/route behind either.
- **SSH credentials on Hooks** (Jenkins-credential-style): an encrypted SSH
  private key + target host, staged as a temporary, host-scoped `ssh_config`
  entry for the duration of a single issuance — for auth/cleanup scripts that
  SSH to a remote host with no identity file of their own.
- **GoDaddy certificate import** — fetch an already-issued certificate by
  domain or certificate ID directly from a GoDaddy account (Import page) and
  bring it into inventory. Deliberately scoped to pulling existing
  certificates only; GoDaddy's API doesn't support ACME-style automated
  issuance/renewal, so this isn't a full `CertificateProvider`.
- **Discovery ignore-list** — deleting a discovery-imported certificate now
  records its fingerprint so the next scan doesn't just re-import the same
  file (`discovery_ignores` table).
- Sortable columns on the Certificates page for ID, Issuer, Env, Status, Key,
  Days and Renewal (previously only Domain/Expires); a visible certificate ID
  column; `qa` added as a selectable environment.
- Audit report export gained date-range filtering, matching what the Audit
  Log page's own list view already had.

---

## [1.2.0] — 2026-08-27 — Security fix, migration runbook, certificate type

### Fixed — security
- **Shell injection via the Server `proxy_jump` field (RCE)** — the field
  (`user@host[:port]`) had no format validation and was interpolated into a
  command line handed to paramiko's `ProxyCommand`, which runs it via a local
  shell. Anyone able to create/edit a Server row could set
  `proxy_jump="root@host; rm -rf /"` and get arbitrary command execution as
  the CertMgr service account on the CertMgr host itself — independent of the
  target server's own SSH auth. Found via this project's first-ever `bandit`
  run (no Python interpreter was available in the session that did the
  original 2026-08-12 security review). Fixed with strict validation enforced
  at both the API schema layer and again at point of use.
- Ran the full test suite + `ruff` + `bandit` against the 2026-08-13 security
  remediation for the first time (234 tests, later 255 after this release's
  additions) — confirms those fixes are real, not just manually reviewed.

### Fixed
- **Imported certificates always got `cert_type="imported"` regardless of
  their actual structure** — `import_certificate()` already parsed
  `is_wildcard`/`sans` correctly but hardcoded the type field anyway, so a
  wildcard or SAN certificate brought in via import looked identical to a
  single-domain one everywhere `cert_type` is used (the new Type column,
  the dashboard's certificates-by-type breakdown). Now derived from
  structure like issued certificates already were; the separate `imported`
  boolean still tracks provenance. Migration `b2e6f1a4c7d9` backfills
  existing rows.

### Added
- **`docs/migration.md`** — a full server-to-server migration runbook (master
  key, storage roots, certbot state, hook scripts, worker-as-root override,
  SSH credential config, CertMgr's own web-UI TLS cert, SELinux relabeling).
  Cross-linked from every other doc an operator planning a move would
  plausibly land on first.
- `deploy/server-setup-ol8.sh` / `deploy/server-setup.sh` now reuse an
  exported `CERTMGR_SECRETS_MASTER_KEY`/`CERTMGR_SECRET_KEY` instead of always
  generating fresh ones — previously, migrating to a new server via the
  normal setup script silently made every existing private key and secret
  permanently undecryptable.
- **Type column on the Certificates page** (Single / SAN / Wildcard /
  Internal / Imported), sortable — replaces the old ad-hoc "wildcard" chip
  under the domain, which couldn't distinguish SAN from single-domain certs.

---

## [1.3.0] — 2026-09-03 — Network TLS scanner

### Added
- **Network TLS certificate discovery** — scan IP ranges/hostnames/CIDRs
  across a port list (default 443, 8443, 636, 465, admin-configurable) and
  record whatever certificate each live endpoint presents over a real TLS
  handshake, regardless of trust (self-signed, expired, internal-CA
  certificates are found too — that's the point: surfacing certificates
  CertMgr didn't already know about, the actual "shadow cert" problem this
  complements the existing filesystem-path discovery for). A
  network-found certificate has no private key (impossible to extract from
  a live handshake), so it's read-only inventory
  (`status=discovered`) — visible, not renewable/deployable, unless
  separately imported.
- Certificate-rotation history: `network_certificate_sightings` records
  every host:port a certificate was seen at, append-only — an endpoint's
  certificate changing over time (self-signed → CA-issued, or a renewal)
  is preserved as history rather than silently overwritten, visible on
  each certificate's new "Seen on network" tab.
- Admin-only permission (`discovery:network_scan`) — stricter than
  filesystem discovery's `discovery:run` (granted to admin + certificate
  manager), since scanning arbitrary IP ranges touches infrastructure
  outside CertMgr's control and could be mistaken for unauthorized network
  reconnaissance by security monitoring.
- New Discovery page section (targets + ports input, pre-filled from the
  admin-configured default ports setting) alongside the existing
  filesystem-discovery UI; the runs table now shows a Filesystem/Network
  type badge.

---

## [1.4.0] — 2026-09-07 — Network scanner hardening + scheduling

Real production testing of the 1.3.0 network scanner on test05 surfaced
several bugs, all now fixed, plus the scheduling capability it launched
without.

### Fixed
- Scan log said "No certificates found." even when certificates were found
  but unchanged since the last scan (the common rescan case, deliberately
  silent to avoid log noise) — now distinguishes "found nothing" from
  "found N, all already known."
- `revoke_certificate()` had no guard for certificates with no registered
  provider (e.g. `provider_name="imported"` or `"network-scan"`) — an
  unhandled `KeyError` from the provider registry crashed with a 500 instead
  of a clean error. Not unique to network-scan certs; any manually-imported
  certificate had the same latent risk.
- `delete_certificate()`'s deletability gate and its `DiscoveryIgnore`-write
  both checked `cert.imported`, which network-scan certificates never set —
  they could not be deleted at all despite the function's own docstring
  saying discovered certificates should be. Now keys off
  `managed_by_platform`. `run_network_scan()` also now consults
  `DiscoveryIgnore` before creating a certificate, so a deleted
  network-found certificate stays deleted instead of reappearing on the
  next scan.
- Network-found certificates got a fixed `status="discovered"` that
  nothing ever revisited — unlike platform-managed certificates, whose
  status refreshes on every renewal attempt, these never go through
  issue/renew (no private key, `auto_renew` always `False`), so a
  certificate discovered today and expired next month showed "discovered"
  forever. Status is now computed from the actual validity window
  (active/expiring/expired) both at creation and on every rescan.
- Audit log's Resource column only ever showed `certificate:77` — the
  identifying detail (domain, hostname, etc.) was already recorded in the
  `details` JSON blob but required expanding it to see; now shown inline,
  picking whichever human-readable field is present since different
  action types populate different keys. Also fixed the column stretching
  to fill the page (an HTML table sizes a column to its widest cell across
  every row, so one long `details` value elsewhere in the list widened it
  for all rows) with a truncate + tooltip, matching the Certificates page's
  existing pattern for long text cells.

### Added
- Automatic weekly network scans via Celery beat
  (`CERTMGR_NETWORK_SCAN_CRON`, default Sunday 03:00 UTC) — opt-in via the
  new `tls_scan.scheduled_targets` setting (empty by default; the scheduled
  run is a no-op until targets are configured, deliberately not scanning
  anything until an admin has explicitly reviewed and enabled it). Also
  wired into the single-node `scheduled_jobs` mechanism
  (`job_type: "network_scan"`) for non-beat deployments.

---

## [1.5.0] — 2026-09-07 — Certificate Transparency monitoring

### Added
- **Certificate Transparency (CT) monitoring** — queries crt.sh (free, public,
  no API key) for admin-configured domains and surfaces certificates issued
  for them, including ones never deployed anywhere (a mis-issued/rogue
  certificate from an unexpected CA). Complements the network scanner: that
  one finds what's actually *reachable*; this finds what's been *issued*.
  Detections: new certificate, unknown CA (against a configurable expected-
  issuer list), sensitive hostname, staging/test hostname — each with a
  deterministic, explained risk score (0–100, informational/low/medium/high/
  critical). Lookalike/typosquat detection is deliberately not included: a
  crt.sh substring search on your own domain can never surface a lookalike
  like `examp1e.com` in the first place, so it doesn't fit this ingestion
  method — would need a separate technique entirely.
- **Findings** — the first lifecycle-bearing security record in CertMgr
  (compliance reports and health checks are both point-in-time logs with no
  acknowledge/resolve capability). A CT finding starts `open` and moves
  through `acknowledged`/`investigating` to `false_positive`/`resolved`; a
  rescan of an already-open finding refreshes its evidence without
  reopening work an analyst is already engaged with. New Findings page,
  plus a "CT Findings" tab on the certificate detail page.
- Automatic daily CT scans via Celery beat (`CERTMGR_CT_MONITOR_CRON`,
  default 04:00 UTC — daily, not weekly like the network scanner, since
  this only calls a public read-only aggregator, none of the "looks like
  reconnaissance" concern that justified the network scanner's more
  conservative cadence). Opt-in via `ct_monitoring.domains`, empty by
  default. Also wired into the single-node `scheduled_jobs` mechanism.
- Admin-only permission (`discovery:ct_monitor`) for triggering scans;
  `finding:view`/`finding:manage` for the findings lifecycle (view granted
  broadly, manage to admin + certificate manager).

---

## [1.6.0] — 2026-09-09 — Wildcard certificate usage discovery

### Added
- **Wildcard certificate usage discovery** — for a wildcard certificate
  (`*.example.com`), determines which real endpoints are *actually
  presenting that exact certificate*, distinct from which hostnames the
  wildcard merely covers. The authoritative result is always an exact
  SHA-256 fingerprint match against a live TLS/SNI handshake — never CN/SAN/
  wildcard coverage, DNS, or CT log presence, which are candidate signals
  only. Statuses: `confirmed`, `different_certificate`, `unreachable`,
  `dns_failed`, `tls_failed`, `timeout` — every failure stage is preserved
  distinctly rather than collapsed into one generic failure.
- Candidate hostnames from two sources (selectable per scan): existing
  CertMgr inventory (managed servers + any certificate's tracked domains
  under the same wildcard suffix) and manual hostnames (one per line,
  optional `host:port`). Certificate verification is deliberately disabled
  for the discovery probe itself — it asks "what did you present," not "is
  it trusted" — with no effect on certificate validation anywhere else in
  CertMgr.
- Runs asynchronously via the existing Celery worker; unlike the other
  discovery scans, the scan row is created *before* dispatch so the UI can
  show live progress (candidates/scanned/confirmed/different/unreachable)
  as soon as the request returns, not just after a worker picks it up.
  Results are upserted per (certificate, hostname, ip, port) —
  `first_seen_at` is preserved across rescans.
- New "Usage Discovery" tab on the certificate detail page (wildcard
  certificates only; others see an explanatory message), with a scan
  dialog (sources, manual hostnames, ports, timeout), live progress bar,
  summary counts, and a filterable results table.
- Configurable via Settings: `cert_usage_scan.ports` (default
  `443,8443,9443`), `cert_usage_scan.timeout_seconds` (default `5`),
  `cert_usage_scan.max_concurrency` (default `25`). Permission
  `certificate:usage_scan` (admin + certificate manager — the renew/revoke
  tier, since this only probes known/supplied hostnames, never arbitrary
  IP ranges like network_scan/ct_monitor's stricter admin-only bar).

---

## [1.6.1] — 2026-09-10 — Multi-SAN usage discovery + wildcard-depth fix

### Added
- Usage discovery now also covers **multi-SAN (non-wildcard) certificates**
  — a certificate with several SANs (`api.example.com`, `portal.example.com`,
  `vpn.example.com`) has the exact same "coverage isn't usage" ambiguity a
  wildcard does. A new **"This certificate's own SAN list"** candidate
  source scans a certificate's literal, non-wildcard SANs directly — the
  complete set for a pure multi-SAN certificate, or the extra literal
  hostnames alongside a mixed wildcard+SAN certificate's broader coverage.
  Eligibility is now "wildcard OR more than one SAN," not "wildcard only" —
  a single-domain certificate is still excluded, since it has exactly one
  possible hostname.

### Fixed
- Inventory-sourced candidates for a wildcard certificate were matched with
  a plain suffix check (`hostname.endswith(".example.com")`), which
  incorrectly treated **any** subdomain depth as wildcard-covered — found
  live against `*.magicjack.com`, which pulled in an unrelated two-level
  subdomain. Per RFC 6125/X.509 wildcard matching, `*.example.com` covers
  exactly one additional DNS label (`api.example.com`), never
  `a.b.example.com`. Manual hostname entry is unaffected — typing in a
  specific hostname is explicit intent, not something this code should
  second-guess.

---

## [1.6.2] — 2026-09-10 — Network-sighting candidates, bulk scan, port fallback

### Added
- New **"Previously seen via network scan"** candidate source — surfaces
  hosts the network scanner has *already confirmed* serving this exact
  certificate fingerprint (`NetworkCertificateSighting`), each probed at
  its actual previously-observed port rather than the configured port
  list. The highest-confidence source available: it isn't "might be
  covered," it's "was physically seen serving this," independently
  confirmed by a different discovery mechanism.
- **Bulk "Usage Scan"** action on the Certificates list page — select
  multiple certificates and queue a scan for all of them at once, instead
  of opening each one individually. Reuses the existing generic
  `/certificates/bulk` dispatcher; a single-domain certificate in the
  selection is skipped and reported failed, same tolerance as bulk delete.
- **Port fallback**: a candidate without an explicit port now tries the
  configured ports (443/8443/9443 by default) *in order* and stops at the
  first one that's actually reachable — a wrong-certificate or broken-TLS
  answer still counts as reachable and stops the chain, since that's
  already a definitive result. A DNS failure (host-level, not port-level)
  skips the remaining ports entirely. If nothing is reachable, one result
  is reported at the first configured port, not one redundant row per port.
- **Linked "different certificate" results**: when an endpoint serves a
  different certificate, and that certificate's fingerprint matches one
  CertMgr already tracks, the result now shows "Actually serving
  Certificate #N (`*.otherapp.com`)" with a link straight to it, instead of
  only raw, unattributed subject/issuer text.
- The certificate detail page's Usage Discovery results now default to the
  **"confirmed"** status filter (other statuses remain one click away),
  and the summary card correctly reads "Multi-domain (SAN) certificate
  usage" for non-wildcard certificates instead of always saying "Wildcard."

### Fixed
- Candidates used to be deduplicated by hostname alone, so a host proposed
  by two sources with different ports (e.g. a network sighting on `:8443`
  and a manual entry on `:443`) would silently collapse to just one of
  them. Candidates are now keyed by `(hostname, port)`, so both survive.

---

## [1.6.3] — 2026-09-10 — Fixes from an independent audit

### Fixed
- A scan crashing mid-run — or a worker crash / deploy restart mid-scan —
  left the row stuck at `"running"` forever; no code path anywhere ever
  assigned `failed`/`cancelled`. `start_scan()` now catches an in-body
  exception and marks the row failed; a `"running"` scan older than 30
  minutes (scans normally finish in seconds) is now also detected as stale
  and marked failed whenever read, so the frontend's polling loop actually
  terminates.
- Two candidate sources resolving to the exact same
  `(certificate, hostname, ip, port)` within one scan could crash it
  outright with a UNIQUE constraint violation, since this session's DB
  factory runs with `autoflush=False` and a later lookup in the same scan
  didn't see an earlier call's pending, unflushed insert. Now flushed after
  every recorded result.
- `last_seen_at` was silently stamped with "now" for a brand-new row even
  when the candidate was unreachable on its very first scan. Now nullable,
  and only set when actually confirmed/different_certificate.
- `discovery_source` was only set at row creation and never updated
  afterward, so a network sighting (a physically observed fact) could lose
  its provenance to a lower-confidence inventory guess just by finishing
  second. Now upgrades to the higher-precedence source on any later touch,
  never downgrades.
- `GET /discovery/runs` and `/discovery/ignored` had no permission check,
  unlike their sibling `DELETE` endpoint in the same file.
- An explicitly empty ports list (every checkbox unchecked) silently fell
  back to the configured defaults instead of being rejected.

---

## [1.6.4] — 2026-09-10 — Fix stuck discovery runs (filesystem/network/CT)

### Fixed
- Root cause of a real CT monitor run sitting at `running` for days with
  zero progress: `httpx.get()`'s `timeout` parameter does not bound DNS
  resolution — `socket.getaddrinfo()`, called internally before a
  timeout-aware socket even exists, has no timeout of its own anywhere in
  the Python stdlib. A hung resolver blocked the whole crt.sh call forever
  regardless of the configured timeout. Same root cause independently
  found and fixed for usage discovery's own DNS resolution just before
  this — backported here as a hard, thread-bounded wrapper around every
  crt.sh request.
- Ported the same stuck-scan safety net built for
  `CertificateUsageScan` onto `DiscoveryRun` (shared by filesystem/network/
  CT scans): an unhandled exception in the scan body now marks the row
  `failed` instead of leaving it stuck, and a `running` run older than 60
  minutes is detected as stale and marked failed whenever the runs list is
  viewed.

### Added
- `POST /discovery/runs/{id}/cancel` and a **Cancel** button on any
  running row in the Discovery page — lets an admin manually stop a run
  stuck making no progress instead of waiting out the timeout.

---

## [1.6.5] — 2026-09-29 — Validate uploaded certificate chain files

Prompted by an org-wide advisory about an unrestricted-file-upload
incident elsewhere (web shell → credential harvesting) asking every
application with upload functionality to verify server-side type
validation, magic-byte checks, and non-web-root storage. CertMgr has
exactly one upload endpoint, `POST /certificates/import/upload`.

### Fixed
- The certificate, private key, and PFX parts of an import upload were
  already validated the strong way — real cryptographic parsing (X.509/
  PKCS12), not extension or `Content-Type` sniffing — before ever
  touching disk. The optional chain part was the one exception: written
  to the certificate's storage directory completely unvalidated, no
  parsing, no format check at all. Now parsed via the existing
  `parse_chain_pem()` and rejected if it contains no recognizable PEM
  certificates. The stored bytes are also re-serialized from the parsed
  certificate objects rather than the raw upload, so anything an
  attacker smuggled alongside a legitimate certificate in the same
  upload is dropped, not persisted.

### Verified, not changed (already correct by existing design)
- Storage lives under `/var/lib/certmgr/certificates`, entirely outside
  nginx's document roots (`/var/www/certbot`, `/usr/share/nginx/html`)
  and never directory-listed.
- Directory names are SHA-256 fingerprints, not attacker-controlled
  input; client-supplied filename/`Content-Type` are never read or
  trusted anywhere in the upload route.
- AV/EDR scanning of the storage path remains a host-level control
  outside the application's own scope — flagged for the team that owns
  endpoint protection on the deployment target, not something fixable
  in code.

---

## [1.6.6] — 2026-10-22 — Edit an existing certificate's platform metadata

Found while diagnosing a certificate stuck in a daily renewal-retry loop
(an internal-only hostname that could never pass an ACME challenge): there
was no way to turn off `auto_renew`, or change environment/notes/owner,
on a certificate after it was issued or imported — `certificate:edit` was
already a defined permission (granted to administrator/certificate_manager)
but no endpoint ever implemented it.

### Added
- `PATCH /certificates/{id}` — partial update of `auto_renew`,
  `environment`, `owner_id`, `notes`. Cryptographic material is never
  touched by this endpoint; omitted fields are left unchanged. Gated by
  the existing `certificate:edit` permission; changes are audit-logged
  (`certificate.update`, before/after values).
- Frontend: **Edit** button on the certificate detail page opens a dialog
  for auto-renew toggle, environment, and notes.

### Fixed
- `test_fetch_combines_intermediate_and_cross_into_chain` (GoDaddy import)
  used fake placeholder strings (`"INTERMEDIATE"`, `"CROSS"`) as chain PEM
  content — these never were valid X.509 and only passed before the
  1.6.5 chain-validation fix started actually parsing chain bytes. Updated
  to generate real self-signed certificates instead.

---

## [1.6.7] — 2026-10-23 — Fix Grafana/CertMgr certificate-count mismatch

Found on test05: the Grafana "Certificates by status" panel held a
`discovered` status count (and others) that no longer matched any row
in the database, while the CertMgr UI's own Dashboard page — which
always queries the database directly — stayed correct. Root cause:
`certmgr_certificates_total`/`certmgr_certificate_days_to_expiry` are
fully recomputed and `.clear()`'d on every `/metrics` scrape, but only
within whichever one of the 4 `certmgr-api` uvicorn workers happens to
serve that particular scrape — `.clear()` only touches that worker's
own Prometheus multiprocess shard file, so under `mostrecent`
multiprocess mode a sibling worker's (or a dead PID's, from a past
restart) stale last-written values kept being picked up by the
aggregator indefinitely. `docs/administration.md` previously asserted
these gauges were "accurate either way" under `mostrecent` mode — they
weren't; that assumption is corrected along with the fix.

### Fixed
- `backend/scripts/cleanup_stale_metrics.py` — new script, run via
  `ExecStartPre` in both `certmgr-api.service` and
  `certmgr-worker.service`, that deletes a Prometheus multiprocess
  shard file once its owning PID is confirmed dead. Only ever touches
  dead-PID files, so it's safe to run from either unit without
  coordinating with the other.
- `app/tasks/celery_app.py` — `worker_process_shutdown` signal handler
  calling `prometheus_client.multiprocess.mark_process_dead()`, so a
  prefork child recycled by `--max-tasks-per-child=200` is cleaned up
  the moment it exits rather than only at the next full service
  restart.
- `docs/administration.md` — corrected the "accurate either way" claim
  and added one-time manual cleanup steps for existing deployments
  (`systemctl stop` both units, clear `*.db` files, start them back up)
  to drop whatever's already stale before the automatic fix takes over.

---

## [1.6.8] — 2026-10-23 — Dashboard: Active/Expired/Renewing tiles + expiry-window dropdown

Requested after reconciling Grafana against the CertMgr Dashboard page
(1.6.7): the dashboard showed Total/Expiring 60d/30d/7d as three
separate fixed tiles with no Active/Expired/Renewing breakdown, even
though that data (`by_status`) was already in the API response.

### Added
- `GET /dashboard/stats` `totals` now also includes `renewing` (alongside
  the existing `active`/`expired`).
- Dashboard page: Total, Active, Expiring, Expired, and Renewing tiles.
  The Expiring tile has a 7/30/60-day dropdown in place of three
  separate tiles. All five tiles link to the Certificates list
  pre-filtered by status (via `?status=`), which now reads its initial
  filter from the URL.

---

## [1.6.9] — 2026-10-23 — Fix certificates stuck in "renewing" forever

Found on test05: `track.qa1.untd.com` was stuck at status `renewing`
since that morning, and neither Delete nor Revoke could recover it —
Delete explicitly rejects non-`failed`/`revoked`/`archived`
platform-managed certificates by design, and the stuck
`renewal_status=in_progress` also blocks `renew_certificate`'s own
re-entry guard (`ConflictError`). Root cause: a worker crash or deploy
restart mid-renewal leaves the row at `renewing`/`in_progress` forever —
`renew_certificate()` only clears those fields in its own success/
failure branches, both of which require the process to still be alive
to reach them. Same bug class as the stuck-DiscoveryRun issue fixed in
1.6.4 (`8ebc31b`); fixed the same way here.

### Added
- `mark_stale_renewal_failed()` — checked lazily on every certificate
  read (list and detail). A renewal stuck `in_progress` for more than an
  hour is marked failed and the certificate returns to its normal
  active/expiring status automatically.
- `POST /certificates/{id}/renewal/cancel` + a **Cancel renewal** button
  on the certificate detail page (shown while a renewal is in progress)
  — manual, immediate version of the above for when you don't want to
  wait out the automatic timeout. Same permission tier as Renew.

---

## [1.7.5] — 2026-12-30 — SAN Inventory CSV export

### Added
- **Export CSV** button on the SAN Inventory page. Downloads whatever's
  currently on screen (respects the search filter), one row per SAN
  rather than one row per certificate, so a wildcard/multi-SAN
  certificate's export spans multiple rows — matches the page's own
  Cert → SAN → Expiry framing better than the generic inventory report
  (which comma-joins SANs into a single cell).

---

## [1.7.4] — 2026-12-29 — SAN Inventory page

A dedicated, searchable view of every certificate's full SAN list and
expiry — previously the only way to see a certificate's full SAN list
was a hover tooltip on the Certificates table.

### Added
- **SAN Inventory** page (`/san-inventory`, sidebar next to Certificates):
  one row per certificate showing its full SAN list as chips, expiry
  date, days remaining, and status, sorted soonest-expiring first.
  Client-side search filters by certificate name/domain or any SAN.
  Clicking a row opens that certificate's detail page.

---

## [1.7.3] — 2026-12-29 — Bulk-sync certificates from a GoDaddy account

Previously, pulling a certificate from GoDaddy required already knowing its
domain or certificate ID, one at a time. There was no way to just grab
everything the configured API key can see.

### Added
- `sync_all_from_godaddy()` — lists every currently-issued, non-revoked
  certificate visible to the account's API key (GoDaddy's list endpoint
  returns the whole account when called without a domain filter) and
  imports each one via the existing `fetch_certificate_from_godaddy()` /
  `import_certificate()` path. Certificates already tracked (matched by
  fingerprint) are skipped, not duplicated or re-imported; a failure on
  one candidate is logged and counted without aborting the rest of the
  batch.
- `POST /certificates/import/godaddy/sync-all` — same permission tier as
  the existing single-certificate GoDaddy import (`certificate:import`);
  returns `{total_found, eligible, imported, skipped, failed, ...}`.
- **Sync all from GoDaddy** button on the Import page, alongside the
  existing single-domain/certificate-ID fetch.

---

## [1.7.2] — 2026-12-29 — Fix platform-managed certificates stuck undeletable past expiry

Found at test05: three Let's Encrypt-issued certificates sat with
status `active`/`expiring` and Days already negative (expired 44-48
days earlier), renewal_status `failed`, and no way to delete them —
Delete requires `failed`/`revoked`/`archived` for platform-managed
certs, none of which applied. Root cause: `renew_certificate()`'s
failure branch only ever chose between ACTIVE and EXPIRING based on
whether `valid_until` was in the future — never EXPIRED, even when it
very much wasn't. The same bug was copied into `mark_stale_renewal_failed`
and `cancel_renewal` (added in 1.6.9) while fixing a different issue.

### Fixed
- `_validity_based_status()` — shared three-way ACTIVE/EXPIRING/EXPIRED
  check from the certificate's own `valid_until`, replacing the
  ACTIVE-or-EXPIRING-only logic in all three call sites above.
- `sync_expired_status()` — checked lazily on every certificate read
  (list and detail), alongside `mark_stale_renewal_failed`: corrects any
  certificate already stuck at active/expiring with a `valid_until` in
  the past (including ones left over from before this fix). Never
  touches revoked/failed/archived/renewing.
- `EXPIRED` added to the deletable statuses for platform-managed
  certificates — safe because `due_certificates()` (the renewal
  scheduler's own eligibility query) never selects it.

---

## [1.7.1] — 2026-12-29 — Archive superseded network-scan certs on rotation

A host rotating from a single-domain certificate to a wildcard or
multi-SAN one was already tracked correctly as a new Certificate row
with the full wildcard/SAN coverage — but the old, now-superseded row
was left behind untouched forever, as a stale active duplicate
cluttering the inventory.

### Added
- `discovery_service._archive_if_fully_superseded()` — on a network-scan
  rotation, the old certificate is archived once none of the
  `(host, port)` pairs it was ever sighted at still serve it. A
  certificate shared across multiple endpoints (e.g. a load-balanced
  pool) that only rotates at one of them stays active — it's still
  genuinely live at the others. Only applies to certificates discovered
  purely via network scan; a platform-managed or imported certificate
  presenting unexpectedly different material at a known host is left
  alone, since that's a signal worth investigating, not noise to clean
  up.
- Frontend: `archived`/`renewing`/`discovered` added to the Certificates
  list status filter (previously only active/expiring/expired/revoked/
  failed, plus a stale `issuing` option that was never a real status),
  and the SANs column now shows the full list in a tooltip instead of
  only whatever fits before the CSS ellipsis.

---

## [1.7.0] — 2026-12-29 — Choice to skip the discovery ignore-list on delete

Deleting an imported/discovered certificate always added its fingerprint
to `discovery_ignores` (so the next scan wouldn't just re-import the
same file) with no way to opt out — if the intent was just to clean up
a duplicate/test row rather than permanently disown the certificate,
there was no way to let the next scan pick it back up.

### Added
- `DELETE /certificates/{id}?ignore_discovery=false` and
  `POST /certificates/bulk {"action": "delete", "options": {"ignore_discovery": false}}`
  — opt out of the ignore-list entry. Defaults to `true`, matching
  existing behavior. Only meaningful for imported/discovered
  certificates; platform-issued ones never used this table.
- Frontend: deleting an imported/discovered certificate (single or bulk)
  now shows a checkbox — "Keep it out of future discovery scans" —
  checked by default, instead of silently always ignoring it. Also
  fixed: the certificate detail page's Delete button was hidden for any
  non-platform-managed certificate outside
  failed/revoked/archived status, even though the backend always
  allowed deleting those regardless of status — bulk delete was the only
  reachable path for an active imported/discovered certificate before
  this fix.

---

## [Unreleased] — Planned

- SSO: LDAP/AD, OpenID Connect, OAuth2, SAML (settings scaffolding exists).
- HashiCorp Vault first-class secret backend; CyberArk.
- S3-compatible object storage backend.
- Additional CA plugins as full `CertificateProvider`s: DigiCert, Sectigo,
  GlobalSign, Entrust, Microsoft ADCS. (GoDaddy has a narrower, working
  fetch-existing-certificate integration as of 1.1.0 — see above — but not
  full issue/renew automation, since GoDaddy's API doesn't support that.)
- WebSocket remote terminal (allowlist-constrained).
- Playwright end-to-end test suite.
- Multi-tenancy / folders, approval workflows.

---

*Changelog format: [Keep a Changelog](https://keepachangelog.com/) ·
Versioning: [SemVer](https://semver.org/).*

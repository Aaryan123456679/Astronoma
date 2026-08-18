# Astronoma — High-Level Design v1.0 (Frozen)

**Status:** Approved for build · **Owner:** Aaryan Mahajan · **Date:** 2026-08

Astronoma is a single-node, multi-tenant personal cloud platform providing
S3-style resumable object storage, GCP-style IAM with user-composable custom
roles, token-bucket rate limiting, write-behind caching, and streaming local
AI inference. It runs entirely on one laptop (Intel i7-5600U, 2C/4T, 8 GB RAM,
512 GB SSD) and is reachable exclusively over a Tailscale private network.

One instance hosts many **organizations**, each with its own bucket
namespace, principals, and custom roles. Org creation and principal creation
are both admin-controlled — there is no public signup. An instance-wide
**owner** tier, controlled by whoever runs the box, sits above every org and
can act on or disable anything across all of them; it is a fixed capability
bit (`principals.is_owner`), not a delegable role. Every storage and IAM
route carries an explicit org segment: `/orgs/{org}/storage/...`,
`/orgs/{org}/iam/...`.

---

## 1. Goals & Non-Goals

### 1.1 Goals

- **G1** — Durable object storage for photos, videos, and JSON with resumable,
  session-based multipart uploads tolerant of client crashes and network
  interruption.
- **G2** — Full authentication and authorization system modeled on GCP IAM:
  principals, a fixed permission catalog, user-defined custom roles, and scoped
  bindings — multi-tenant, with org-scoped principals/roles and an
  instance-wide owner tier above all orgs.
- **G3** — Per-principal token-bucket rate limiting with correct, retryable HTTP
  semantics.
- **G4** — Write-behind caching through Redis with a bounded (~4 s) durability
  window, keeping Postgres the consistent system of record.
- **G5** — Streaming AI responses from small local models with a per-request
  model switch.
- **G6** — Private-by-default: every byte flows over Tailscale WireGuard; nothing
  binds public interfaces.

### 1.2 Non-Goals (v1)

- AWS S3 wire-protocol compatibility (boto3/aws-cli will not connect; Astronoma
  exposes its own REST API).
- Object versioning, object-level ACLs, bucket replication.
- Multi-node operation, horizontal scaling, HA.
- Web UI (API + OpenAPI docs only).
- Public internet exposure (Cloudflare Tunnel integration is a v2 option).

---

## 2. System Context & Architecture

```
                        ┌────────────────────────── Laptop (Ubuntu 24.04) ─────────────────────────┐
 iPhone ──┐             │  tailscale0 (100.x.y.z) ◄── uvicorn binds ONLY this interface            │
 Mac ─────┼─ Tailscale ─┤        │                                                                 │
 Any dev ─┘  (WireGuard)│  [FastAPI Gateway — single async process]                                │
                        │   middleware: RequestID → Auth → RateLimit → Router                      │
                        │        │                                                                 │
                        │   ├─ Orgs router     /orgs, /orgs/{org}  (owner-only lifecycle)           │
                        │   ├─ IAM module      /iam/auth/* (public) · /orgs/{org}/iam/*  (write-THROUGH)│
                        │   ├─ Storage module  /orgs/{org}/storage/*  (write-BEHIND)                 │
                        │   └─ AI module       /orgs/{org}/ai/*       (SSE proxy)                    │
                        │        │                                                                 │
                        │   [Redis 7]      wb:stream · rl:* buckets · sessions · iamcache          │
                        │   [Postgres 16]  system of record                                        │
                        │   [Ollama]       qwen2.5:0.5b ("fast") · llama3.2:1b ("smart")           │
                        │   [SSD]          /srv/astronoma/chunks — sha256-addressed chunk store    │
                        └──────────────────────────────────────────────────────────────────────────┘
```

**Deployment topology:** one Docker Compose stack: `gateway`, `postgres`,
`redis`, `ollama`, plus host-level Tailscale. The gateway is a modular
monolith — module boundaries enforced by package structure and
dependency-inverted interfaces, not processes.

---

## 3. Requirements

### 3.1 Functional (abridged — full API in §8)

- **FR1** — Admin-controlled principal creation (no public signup): an owner
  or an org's admin creates a principal directly inside a specific org,
  receiving the principal plus its first named API keypair (secret shown
  once). A one-time CLI bootstraps the very first owner principal.
- **FR2** — Multiple named API keys per principal: create, list, revoke.
- **FR3** — Custom roles composed from the permission catalog; bindings at global
  or bucket scope.
- **FR4** — Buckets and objects: CRUD, listing with pagination.
- **FR5** — Multipart uploads: create session → upload idempotent parts (any
  order) → inspect manifest → complete/abort; sessions expire after 24 h idle.
- **FR6** — AI generation streamed via SSE with `model: fast | smart` (default
  smart).
- **FR7** — Uniform error envelope; rate-limited and busy responses are retryable
  with `Retry-After`.

### 3.2 Non-Functional Requirements (quantified for the hardware)

| ID | Requirement | Target |
|---|---|---|
| NFR1 | Metadata op latency (auth'd GET, cache hit) | p50 < 15 ms, p95 < 60 ms |
| NFR2 | Metadata op latency (cache miss → PG) | p95 < 150 ms |
| NFR3 | Part upload throughput (LAN via Tailscale) | ≥ 40 MB/s sustained (SSD + sha256 bound) |
| NFR4 | Part upload throughput (remote, 25 Mbps uplink) | link-bound ~3 MB/s; server never the bottleneck |
| NFR5 | Concurrent multipart sessions | ≥ 20 active without degradation |
| NFR6 | Write-behind durability window | ≤ 4 s worst-case loss on hard crash (2 s flush cadence + AOF everysec) |
| NFR7 | AI tokens/sec | smart (1b): ≥ 5 tok/s; fast (0.5b): ≥ 12 tok/s (CPU-only) |
| NFR8 | Availability | best-effort single node; clean recovery from power loss with zero IAM loss and ≤ NFR6 storage-metadata loss |
| NFR9 | RAM budget | gateway ≤ 700 MB, PG ≤ 1.2 GB, Redis ≤ 512 MB, Ollama ≤ 2.5 GB, OS+slack remainder |
| NFR10 | Boot-to-ready | < 60 s including write-behind drain |

### 3.3 Capacity & data estimates

- Photo library: ~50 k objects × ~4 MB ⇒ ~200 GB; videos push toward SSD limit →
  80 % disk watermark (§9.5) returns 507 before the OS starves.
- Postgres: metadata ≈ 1–2 KB/object ⇒ < 200 MB at 100 k objects; trivial.
- Redis: rate-limit keys (bytes/principal) + sessions (~2 KB × active) +
  `wb:stream` (trimmed on ack, bounded < 50 MB) + iamcache (~1 KB/principal) ⇒
  well under 512 MB `maxmemory` (`noeviction`).
- Chunk dedupe: content addressing dedupes identical parts across objects (e.g.,
  re-uploads) for free.

---

## 4. Domain Model & State Machines

### 4.1 Entities

```
Organization (slug, disabled) ── scopes ──► Principal, Role (custom), Bucket
Principal (user | service_account) ── owns ──► ApiKey (named, multiple)
  Principal.org_id: str | null    -- null only for owners
  Principal.is_owner: bool        -- instance-wide, not delegable, not scoped to any org
Principal ── RoleBinding {scope: global | bucket} ──► Role ── RolePermissions ──► Permission (catalog)
  Role.org_id: str | null         -- null for the 3 shared system roles (viewer/editor/admin),
                                   -- set for org-scoped custom roles; role *names* are unique
                                   -- per org, not globally (two orgs may each define "auditor")
Bucket (org_id, name) ── contains ──► Object (org_id, bucket, key) ── manifest ──► Chunk (sha256, refcounted)
  -- Chunk is deliberately org-agnostic: content addressing dedupes identical
  -- bytes across orgs, same as it does across buckets within one org.
UploadSession (live in Redis, carries org; audit row in PG)
```

The org boundary is orthogonal to the existing permission model rather than
woven into it: a principal belongs to at most one org (`org_id`), and an
org-membership gate — `perms.org_id == URL's {org}` or `perms.is_owner` —
runs *before* the existing global/bucket permission check on every request
(§6.1, `app/deps.py`). `ResolvedPermissions.allows()` itself only gained one
short-circuit (`is_owner` → always `True`); its global/bucket resolution
logic is otherwise unchanged from the single-tenant design, since a regular
principal's "global" scope already means "global within my own org" once the
membership gate has run.

### 4.2 Upload session state machine

```
            PUT parts (idempotent, any order)
                 ┌──────────┐
                 ▼          │
 create ──► PENDING ────────┘
              │  │  │
   complete() │  │  └─ abort() ───────► ABORTED  ─┐
     (verify) │  └─ 24h idle (sweeper) ► EXPIRED ─┼─► chunks unref'd → GC
              ▼                                   │
          COMPLETED ──► Object row exists         │
              (terminal)                (terminal)┘
```

Transitions are guarded in Redis via WATCH/Lua (no part accepted unless PENDING;
complete/abort are one-shot CAS).

### 4.3 API key lifecycle

`ACTIVE ── revoke() ──► REVOKED (terminal)`; revocation is write-through and
synchronously invalidates `iamcache:{principal}` — a revoked key fails on the
next request.

### 4.4 Refresh token lifecycle

Issue → (use ⇒ rotate: old marked revoked, `rotated_from` links chain) → expiry
30 d. Reuse of a rotated token revokes the entire chain (theft detection).

---

## 5. Critical Flows

### 5.1 Authenticated request (happy path)

```
Client → GET /orgs/acme/storage/buckets  Authorization: Bearer <jwt>
  [RequestID] attach ULID
  [Auth]      verify JWT sig+exp → principal_id
              iamcache hit? → permission set        (miss → PG: bindings ⋈ roles ⋈ perms → cache, TTL 300s)
  [RateLimit] EVALSHA token_bucket(rl:{pid}) → allowed, tokens--
  [Router]    org gate: perms.org_id == "acme" or perms.is_owner    (else 403, before the perm check)
              handler checks storage.buckets.list ∈ perms (scope: global)
              Redis read-cache hit? else PG → respond 200 + X-Request-Id
```

### 5.2 Resumable upload with client crash

```
POST /orgs/acme/storage/uploads {bucket, key, size: 2.1GB, chunk_size: 8MB}
 → 201 {upload_id, parts_total: 263, expires_at}
PUT /orgs/acme/storage/uploads/{id}/parts/1..97   (each: sha256 header verified,
                                             chunk written tmp→rename, manifest bit set)
 ✂ client crashes / network drops
GET /orgs/acme/storage/uploads/{id}
 → 200 {status: PENDING, parts_received: [1..97], parts_missing: [98..263]}
PUT parts 98..263                            (re-sending 97 ⇒ 200 idempotent no-op: same sha)
POST /orgs/acme/storage/uploads/{id}/complete
 → server: all parts present? Σsize == declared? whole-object sha matches?
 → PG tx: chunks refcount+= · INSERT object · session→COMPLETED (audit)
 → 201 {object}
```

### 5.3 Write-behind pipeline (storage metadata mutation)

```
handler ──► Redis MULTI: HSET obj cache · XADD wb:stream {op, payload, request_id}
        ──► 2xx to client                                    (≤ ~1 ms)
flusher (asyncio task, consumer group "pg", every 2 s or 500 msgs):
        XREADGROUP batch → single PG transaction (ordered, idempotent upserts keyed
        by op id) → XACK → XTRIM
crash recovery: on boot, XAUTOCLAIM pending entries → replay → only then /readyz=200
failure: PG down ⇒ stream grows; /readyz flips at lag > 5 000 msgs or oldest > 60 s;
         writes continue (bounded by Redis maxmemory), reads stay cache-consistent
```

### 5.4 IAM mutation (write-through, the exemption)

```
POST /orgs/acme/iam/keys/{id}/revoke
 → PG UPDATE (commit) → DEL iamcache:{pid} → XADD audit → 200
No async path: security state is never stale beyond one in-flight request.
```

### 5.5 AI streaming

```
POST /ai/generate {prompt, model: "smart"}      (1 token charged at admission)
 → resolve smart→llama3.2:1b (config map)
 → httpx stream POST ollama:11434/api/generate
 → SSE relay: event:data {token} ... event:done {usage, duration}
 client disconnect → cancel upstream request (no orphaned inference)
```

---

## 6. Security Model

### 6.1 Threat model

| Threat | Stance |
|---|---|
| Internet attacker | Out of reach: no public bind; Tailscale WireGuard is the perimeter |
| Device on tailnet compromised | In scope: full authn/authz still enforced per request — tailnet membership grants network reachability, never identity |
| Cross-org access (principal in org A reaches org B's resources) | Org-membership gate runs before the permission check on every `/orgs/{org}/...` route; denied with the same `PERMISSION_DENIED`/`NOT_FOUND` a same-org caller with insufficient permissions would get, so the response shape doesn't leak which case applied. Service-layer methods additionally re-verify that any resource id referenced (bucket, principal, role, binding — which may arrive via request body or an opaque id, not just the URL) actually belongs to the claimed org, catching cross-org id-guessing that a URL-level gate alone would miss |
| Public signup / self-serve org creation | Not present by design: principal creation requires an existing owner or org-admin caller; org creation is owner-only. There is no unauthenticated path to obtaining a principal |
| Owner credential compromise | Full blast radius — owner bypasses every permission check across every org. Mitigated only by bootstrap being CLI-only (never exposed over HTTP) and by owner status being non-delegable (no route can grant `is_owner`) |
| Stolen JWT | 30 min blast radius; logout revokes refresh chain |
| Stolen refresh token | Rotation + reuse-detection revokes chain |
| Stolen API secret | Named-key revocation, write-through instant |
| Replay of signed request | HMAC scheme includes timestamp (±300 s window) + nonce cache (Redis SETNX, TTL 600 s) |
| Postgres/Redis exposure | Bind 127.0.0.1/compose network only; never on tailscale0 |
| Secrets at rest | Only hashes stored: argon2id (passwords), sha256 (API secrets, refresh tokens) |

### 6.2 API key HMAC scheme (v1)

```
string_to_sign = METHOD \n PATH \n sha256(body) \n X-Astronoma-Date \n nonce
Authorization: ASTRONOMA-HMAC-SHA256 Credential=AKA_xxx, Signature=hex(hmac_sha256(secret, string_to_sign))
Headers: X-Astronoma-Date (RFC3339), X-Astronoma-Nonce (uuid4)
```

Server: constant-time compare; clock skew ±300 s; nonce single-use.

### 6.3 Secrets handling

`.env` (chmod 600) for DB/Redis/JWT-signing secrets; JWT: HS256 v1 (single
service; RS256 unnecessary until multi-service v2+); startup refuses
default/empty secrets.

---

## 7. Alternatives Considered

| Decision | Chosen | Rejected | Why |
|---|---|---|---|
| Storage engine | Custom chunk store + PG metadata | MinIO / SeaweedFS / Garage | Project goal is *building* the storage semantics (resumable multipart, dedupe, GC) — off-the-shelf defeats the learning and interview value; also saves RAM |
| Process model | Modular monolith | Microservices | 2C/8GB: N processes waste RAM for zero scaling benefit; boundaries live in code (DIP), same interview story |
| Write-behind transport | Redis Streams + consumer group | Redis Pub/Sub · Kafka | Pub/Sub loses messages (no replay); Kafka absurd on this box; Streams give ack/claim/replay semantics needed for the ≤4 s guarantee |
| Rate limiter placement | App middleware (Lua/Redis) | Nginx `limit_req` | Requirement is per-principal (post-auth) buckets + custom Retry-After — must live after authentication |
| Concurrency control | Token bucket only | Semaphore hybrid | Explicit product decision; long streams hold no scarce slot since bucket charges admission only |
| IAM caching | Write-through invalidation | TTL-only staleness | Revocation latency is a security property, not a perf knob |
| DB | Postgres 16 | SQLite | Real constraints/tx semantics under concurrent flusher + API writers; Alembic story |
| AI serving | Ollama | llama.cpp direct / vLLM | vLLM needs GPU; Ollama gives model mgmt + HTTP streaming for free |
| Auth tokens | JWT + refresh rotation | Server-side sessions | Stateless access verification keeps hot path Redis-free except cache |
| Multi-tenancy boundary | Org gate layered before the existing permission check (orthogonal) | Fold org into every permission/scope check | Regular principals belong to exactly one org, so "global" scope already means "global within my org" once membership is verified upstream — avoids rewriting `ResolvedPermissions.allows()`'s core semantics |
| Principal/org onboarding | Admin/owner-controlled creation only | Public self-serve signup | Matches "single host I control" threat model; removes an entire unauthenticated attack surface for a personal instance |
| Chunk store scope | Org-agnostic (dedupe across orgs) | Per-org chunk namespace | Content addressing already makes cross-tenant dedupe safe (same bytes, same hash); a per-org namespace would only cost disk with no security benefit at this scale |

---

## 8. API Surface

Base: `http://100.x.y.z:8000` · All non-2xx:
`{"error":{"code","message","request_id","retry_after?"}}`

Condensed table below; [`docs/endpoints.md`](endpoints.md) has the full
per-endpoint reference (request/response schemas, who's allowed to call
each route, and why each one exists).

| Method & Path | Permission | Notes |
|---|---|---|
| POST /orgs · GET /orgs · PATCH /orgs/{org} | owner-only (`require_owner`, not the permission catalog) | create/list/disable orgs; not delegable |
| POST /iam/auth/login · /refresh · /logout | — | unscoped, public; JWT 30 m; refresh 30 d rotating; logout revokes chain |
| POST /orgs/{org}/iam/principals | iam.principals.create | owner or org-admin only — replaces public signup; → principal + first keypair (secret once) + viewer binding |
| GET /orgs/{org}/iam/principals · GET/PATCH /orgs/{org}/iam/principals/{id} | iam.principals.read / manage | disable/enable; org-filtered |
| POST /orgs/{org}/iam/keys · GET /orgs/{org}/iam/keys · POST /orgs/{org}/iam/keys/{id}/revoke | iam.keys.manage | named; multiple |
| GET /orgs/{org}/iam/permissions | iam.roles.read | fixed catalog, exposed per-org for symmetry |
| POST/GET/PATCH/DELETE /orgs/{org}/iam/roles[...] | iam.roles.manage (read for GET) | custom roles scoped to this org; the 3 system roles are shared and read-only |
| POST /orgs/{org}/iam/bindings · GET /orgs/{org}/iam/bindings · DELETE /orgs/{org}/iam/bindings/{id} | iam.bindings.manage | scope global \| bucket; bucket-scoped bindings must target a bucket in this org |
| POST /orgs/{org}/storage/buckets · GET /orgs/{org}/storage/buckets · DELETE /orgs/{org}/storage/buckets/{name} | storage.buckets.create/list/delete | delete requires empty |
| PUT /orgs/{org}/storage/buckets/{b}/objects/{key} | storage.objects.write | simple path ≤ 8 MB |
| GET /orgs/{org}/storage/buckets/{b}/objects/{key} | storage.objects.get | streamed from chunks (chunk store itself stays org-agnostic) |
| DELETE /orgs/{org}/storage/buckets/{b}/objects/{key} | storage.objects.delete | refcount-- via wb |
| GET /orgs/{org}/storage/buckets/{b}/objects?prefix&cursor&limit | storage.objects.list | keyset pagination |
| POST /orgs/{org}/storage/uploads | storage.uploads.create | body: bucket, key, size, content_type |
| PUT /orgs/{org}/storage/uploads/{id}/parts/{n} | storage.uploads.create | `X-Part-Sha256`; idempotent |
| GET /orgs/{org}/storage/uploads/{id} | storage.uploads.create | manifest: received/missing; 404 (not 403) if the session belongs to a different org |
| POST /orgs/{org}/storage/uploads/{id}/complete · /abort | storage.uploads.create | atomic; one-shot |
| POST /orgs/{org}/ai/generate | ai.generate | SSE; {prompt, model: fast\|smart, options?} |
| GET /orgs/{org}/ai/models | ai.models.read | availability + mapping |
| GET /healthz | — | process liveness |
| GET /readyz | — | PG+Redis reachable ∧ wb drained ∧ lag < threshold |
| GET /docs · /openapi.json | — | FastAPI auto |

**Bootstrap:** the very first owner principal is created out-of-band by a CLI
(`python -m app.bootstrap_owner`, never reachable over HTTP) — there is no
API path to mint the first credential in a fresh deployment.

**Error codes:** `UNAUTHENTICATED` 401 · `PERMISSION_DENIED` 403 · `NOT_FOUND`
404 · `CONFLICT` 409 · `PAYLOAD_TOO_LARGE` 413 · `CHECKSUM_MISMATCH` 422 ·
`RATE_LIMITED` 429 (+Retry-After) · `STORAGE_FULL` 507 · `UPSTREAM_UNAVAILABLE`
503 (+Retry-After).

---

## 9. Detailed Design Notes

*(See `docs/LLD.md` for the fully expanded low-level design.)*

### 9.1 Postgres schema

Principals, api_keys, refresh_tokens, permissions, roles, role_permissions,
role_bindings, buckets, chunks, objects, upload_sessions — full DDL in
`docs/LLD.md` §3 / Alembic migration `0001`.

### 9.2 Token bucket Lua (shape)

```lua
-- KEYS[1]=rl:{pid} ARGV: now_ms, cap=5, rate=1.0
local t = redis.call('HMGET', KEYS[1], 'tokens','ts')
local tokens = math.min(cap, (t[1] or cap) + (now-(t[2] or now))/1000*rate)
if tokens >= 1 then
  redis.call('HSET', KEYS[1],'tokens',tokens-1,'ts',now); redis.call('PEXPIRE',KEYS[1],60000)
  return {1,0}
else return {0, math.ceil((1-tokens)/rate)} end   -- {allowed, retry_after_s}
```

### 9.3 Chunk store

Path `chunks/<sha[0:2]>/<sha[2:4]>/<sha256>`; write = tmp file + fsync + atomic
rename; existence check = dedupe; GC deletes only refcount==0 rows inside an
advisory-locked sweep, file unlink after row delete (orphan files are
re-adoptable, orphan rows are not — delete order matters).

### 9.4 Concurrency & CPU discipline

sha256 hashing and argon2 run in a bounded ThreadPoolExecutor (max 2) to keep the
event loop responsive on 2 cores; Ollama `num_thread: 2`; uvicorn single worker
(asyncio), no gunicorn multi-worker (RAM).

### 9.5 Disk watermark

Writes and part uploads check cached `statvfs` (10 s TTL): usage > 80 % ⇒ 507
`STORAGE_FULL`; GET/DELETE always allowed (deletes are the cure).

---

## 10. Observability

- **Logging:** structlog JSON to stdout → journald. Every line: `ts, level,
  request_id, principal_id?, path, code, dur_ms, module`. No secrets, no object
  payloads.
- **Metrics:** Prometheus `/metrics` (Tailscale-only): `astronoma_requests_total`,
  `request_duration_seconds`, `rate_limit_rejections_total`, `wb_stream_lag`,
  `wb_flush_batch_size`, `wb_flush_failures_total`, `upload_sessions_active`,
  `chunk_gc_deleted_total`, `disk_used_ratio`, `ollama_tokens_per_second`.
- **Dashboards/alerts (v1-lite):** no Grafana by default (RAM); `make top` curls
  `/metrics`; the two page-worthy conditions surface through `/readyz` (wb lag
  breach, disk watermark).
- **Audit trail:** IAM mutations and auth events → `audit` stream → PG table via
  the same flusher.

---

## 11. Testing Strategy

| Layer | Coverage |
|---|---|
| Unit | token-bucket math (property-based), HMAC string-to-sign vectors, permission-union resolution, manifest verification |
| Integration (pytest + testcontainers) | owner bootstrap→org creation→principal creation→login→refresh rotation→reuse-detection; cross-org isolation + owner bypass; role CRUD + org-scoped binding; write-behind convergence; part idempotency |
| E2E (flagship) | 2 GB upload; `docker kill` gateway mid-part; restart; resume; complete; byte-compare download. `kill -9` Redis after ACK, assert loss ≤ 4 s and never a corrupt object |
| Failure injection | PG down during flush; Ollama down (503 + Retry-After); disk-full (tmpfs) |
| Load (locust, LAN) | NFR1/NFR3/NFR5; rate-limiter burst correctness (exactly 5 immediate, 6th 429) |

CI: GitHub Actions — ruff, mypy, unit+integration on push; e2e nightly on
self-hosted runner (the laptop).

---

## 12. Deployment & Operations

- **Stack:** `docker-compose.prod.yml` — gateway, postgres:16 (named volume),
  redis:7 (`appendonly yes, appendfsync everysec, maxmemory 512mb,
  maxmemory-policy noeviction`), ollama (models volume). Gateway bind
  enforcement is fail-closed under `ASTRONOMA_ENV=prod`, but *where* it's
  enforced depends on `BIND_GUARD` (default `host`):
  - `host` (bare metal): `BIND_HOST=<tailscale-ip>` resolved via
    `tailscale ip -4`; refuse to boot if absent or mismatched.
  - `container` (this compose stack): the gateway container has no
    tailscale binary and no tailnet interface in its network namespace, so
    the in-process check is meaningless there — it would either fail
    closed permanently or have to be weakened. Instead the gateway binds
    `0.0.0.0` inside the container, and Tailscale-only exposure is
    enforced at the host boundary by the compose port mapping
    (`"${BIND_HOST}:8000:8000"`, bound to the tailnet IP — never
    `0.0.0.0` on the host side). `container` mode still refuses to boot if
    the process isn't verifiably inside a container, so it can't be
    pointed at a bare-metal deployment by mistake.
  - `off`: no enforcement; refuses to boot under `ASTRONOMA_ENV=prod`
    regardless (dev-only escape hatch).
- **Host:** systemd `astronoma.service` → `docker compose up`; `Restart=always`;
  lid-ignore, AC auto-power-on; unattended-upgrades.
- **Migrations:** Alembic on start, advisory-locked.
- **Backups (DR):** PG nightly `pg_dump | zstd` → NAS (14 daily + 8 weekly);
  chunk store nightly restic → NAS; Redis not backed up by design. Restore
  runbook: fresh host → compose up → `pg_restore` → restic restore → readyz green
  → `make verify-store`.
- **DR scenarios:** SSD death ⇒ rebuild from NAS (lose ≤ 24 h); laptop death ⇒
  same on any x86 box; NAS death ⇒ primary unaffected.

---

## 13. Risks

| Risk | Mitigation |
|---|---|
| Flusher failure silently exceeds 4 s window | wb_stream_lag metric + /readyz gate + noeviction backpressure |
| GC vs complete() race | refcounts mutate only in object-insert tx; sweep under advisory lock; delete order rows→files |
| Redis OOM | maxmemory+noeviction ⇒ writes fail loudly (503) |
| 2-core saturation | bounded threadpool, Ollama thread cap, load-test verified |
| Disk full kills PG | 80 % watermark 507s writes first |
| Single-copy backups | documented accepted risk; v2 second target |
| JWT secret leak | .env 600, startup entropy check; rotation runbook |

---

## 14. Roadmap

**v1:** everything above (M1–M7 per commit plan).
**v2 candidates:** Cloudflare Tunnel · Grafana Cloud · S3 wire-protocol adapter ·
per-object ACLs · web console · second backup target · RS256 + service-to-service
tokens.

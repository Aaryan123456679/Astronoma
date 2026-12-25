# Astronoma — API Endpoint Reference

Companion to [`HLD.md`](HLD.md) (§8 has the condensed table) and
[`LLD.md`](LLD.md) (§13 has the request/response schemas). This document is
the exhaustive, per-endpoint reference: every route, what it's for, who can
call it, and its request/response shape. Base URL: `http://<tailnet-ip>:8000`.

All non-2xx responses use the envelope `{"error":{"code","message",
"request_id","retry_after?"}}` (`core/errors.py`). Every route not listed as
public requires either `Authorization: Bearer <jwt>` or the
`ASTRONOMA-HMAC-SHA256` API-key scheme (`docs/LLD.md` §6).

**Org-scoped vs. unscoped:** everything under `/orgs/{org}/...` first checks
that the caller belongs to `{org}` (or is the instance owner) *before* the
specific permission below is checked — a caller with the right permission but
the wrong org still gets `403`. `/orgs` itself (no `{org}` segment) and
`/iam/auth/*` are the only IAM-adjacent routes without an org segment.

---

## Bootstrap (not an HTTP endpoint)

There is no API route to create the very first credential in a fresh
deployment — by design, there's no unauthenticated path to obtaining a
principal at all. The one-time owner is minted out-of-band:

```bash
uv run python -m app.bootstrap_owner --email you@example.com --password '...' --display-name 'You'
```

Prints the owner's principal id and a first API key secret, **shown once**.
Everything below is reachable only after this.

---

## Organizations — `iam/orgs_router.py` (owner-only)

Org lifecycle is deliberately **not** in the permission catalog — these
routes are gated by `require_owner` (checks `principal.is_owner` directly),
not by any delegable role or binding. No org-admin, however senior, can
create or disable an org.

| Method & Path | Auth | Request body | Response | Purpose |
|---|---|---|---|---|
| `POST /orgs` | owner only | `CreateOrgReq {slug, display_name}` | `201 OrgOut` | Create a new organization. `slug` is the URL segment used everywhere else (`^[a-z0-9][a-z0-9-]{1,62}$`) and doubles as the org's primary key. |
| `GET /orgs` | owner only | — | `200 list[OrgOut]` | List every organization on the instance. |
| `GET /orgs/{org}` | owner only | — | `200 OrgOut` | Fetch one organization's details. |
| `PATCH /orgs/{org}` | owner only | `PatchOrgReq {disabled}` | `200 OrgOut` | Enable/disable an org. A disabled org blocks new logins and new-principal creation for its members (checked in `AuthService`), but doesn't proactively kill already-cached permission sessions — see `LLD.md` §5.3. |

`OrgOut`: `{slug, display_name, disabled, created_at, updated_at}`.

---

## Auth — `iam/router.py::auth_router` (unscoped, public)

The only routes reachable without a credential. No signup here or anywhere
else — see [Principals](#principals--org-scoped) for how a principal
actually comes into existence.

| Method & Path | Auth | Request body | Response | Purpose |
|---|---|---|---|---|
| `POST /iam/auth/login` | public | `LoginReq {email, password}` | `200 TokenResp` | Exchange credentials for a 30-minute access JWT and a 30-day rotating refresh token. Unknown-email and wrong-password both take the same constant-time path (a precomputed dummy argon2 hash) to resist enumeration timing. If the principal belongs to a disabled org, `401`. |
| `POST /iam/auth/refresh` | public (bearer refresh token in body) | `RefreshReq {refresh_token}` | `200 TokenResp` | Rotate a refresh token: the presented token is marked `ROTATED` and a new pair is issued. Presenting an already-`ROTATED` or `REVOKED` token (reuse — signals theft) revokes the *entire* rotation chain and returns `401`. |
| `POST /iam/auth/logout` | public (bearer refresh token in body) | `LogoutReq {refresh_token}` | `204` | Revoke the refresh token's whole chain. |

`TokenResp`: `{access_token, refresh_token, expires_in: 1800}`.

---

## Principals — `iam/router.py::router` (org-scoped)

Base: `/orgs/{org}/iam`. No public signup — a principal only comes into
existence via an owner or an org-admin explicitly creating one inside a
specific org.

| Method & Path | Permission | Request body | Response | Purpose |
|---|---|---|---|---|
| `POST /orgs/{org}/iam/principals` | `iam.principals.create` | `CreatePrincipalReq {email, password, display_name, key_name="default"}` | `201 PrincipalCreated` | Create a new principal inside `{org}`, with a default **viewer** global role binding and its first named API key (secret shown once). This is the endpoint that replaced public signup. |
| `GET /orgs/{org}/iam/principals` | `iam.principals.read` | — | `200 list[PrincipalOut]` | List every principal in `{org}` (owner sees them too, but only when calling with `{org}` set to that org — the owner has no "list everything" shortcut here). |
| `GET /orgs/{org}/iam/principals/{principal_id}` | `iam.principals.read` | — | `200 PrincipalOut` | Fetch one principal. Service-layer check also verifies the target principal actually belongs to `{org}` (catches cross-org id-guessing even if the URL-level org gate were somehow satisfied). |
| `PATCH /orgs/{org}/iam/principals/{principal_id}` | `iam.principals.manage` | `PatchPrincipalReq {disabled}` | `200 PrincipalOut` | Enable/disable a principal. Disabling is write-through: `iamcache:{pid}` is invalidated in the same request, so it takes effect on the very next call, not after a TTL. |

`PrincipalOut`: `{id, kind, email, display_name, disabled, org_id, is_owner, created_at, updated_at}`.
`PrincipalCreated`: `{principal: PrincipalOut, api_key: {id, name, secret}}`.

---

## API keys — `iam/router.py::router` (org-scoped, acts on the caller's own principal)

Base: `/orgs/{org}/iam`. Every named key belongs to the *authenticated
caller* — there's no "create a key for someone else" route.

| Method & Path | Permission | Request body | Response | Purpose |
|---|---|---|---|---|
| `POST /orgs/{org}/iam/keys` | `iam.keys.manage` | `CreateKeyReq {name}` | `201 ApiKeyCreated` | Mint an additional named API key for the caller. Secret shown once; only a `sha256` lookup index and an AES-GCM-encrypted copy (needed to reproduce HMAC signatures) are stored — see `LLD.md` §6.3. |
| `GET /orgs/{org}/iam/keys` | `iam.keys.manage` | — | `200 list[ApiKeyOut]` | List the caller's own keys (id, name, status, timestamps — never the secret again). |
| `POST /orgs/{org}/iam/keys/{key_id}/revoke` | `iam.keys.manage` | — | `204` | Revoke a key. Write-through: `iamcache` invalidated same-request, so a revoked key fails on its very next use. |

`ApiKeyCreated`: `{id, name, secret}`. `ApiKeyOut`: `{id, name, status, created_at, last_used_at}`.

---

## Permission catalog — `iam/router.py::router` (org-scoped)

| Method & Path | Permission | Response | Purpose |
|---|---|---|---|
| `GET /orgs/{org}/iam/permissions` | `iam.roles.read` | `200 dict[str, str]` (`{permission_name: description}`) | The fixed, global permission catalog (`iam/permissions.py`) — identical for every org, exposed per-org purely for URL-scheme symmetry with everything else. Custom roles may only reference names from this set. |

---

## Roles — `iam/router.py::router` (org-scoped: system roles shared, custom roles per-org)

Base: `/orgs/{org}/iam`. The three system roles (`viewer`, `editor`,
`admin`) are shared across every org (`org_id IS NULL`) and read-only —
attempting to `PATCH`/`DELETE` one is rejected. Custom roles belong to
exactly one org; role *names* are unique per-org, not globally, so two
different orgs may each define an `auditor` role independently.

| Method & Path | Permission | Request body | Response | Purpose |
|---|---|---|---|---|
| `POST /orgs/{org}/iam/roles` | `iam.roles.manage` | `CreateRoleReq {name, description="", permissions: set[str]}` | `201 RoleOut` | Create a custom role scoped to `{org}`, composed from any subset of the permission catalog. |
| `GET /orgs/{org}/iam/roles` | `iam.roles.read` | — | `200 list[RoleOut]` | List every role visible to `{org}`: the 3 shared system roles plus this org's own custom roles. |
| `GET /orgs/{org}/iam/roles/{role_id}` | `iam.roles.read` | — | `200 RoleOut` | Fetch one role and its resolved permission set. |
| `PATCH /orgs/{org}/iam/roles/{role_id}` | `iam.roles.manage` | `UpdateRoleReq {name?, description?, permissions?}` | `200 RoleOut` | Update a custom role (name/description/permission set). System roles reject this. |
| `DELETE /orgs/{org}/iam/roles/{role_id}` | `iam.roles.manage` | — | `204` | Delete a custom role. Blocked if any binding still references it. System roles reject this. |

`RoleOut`: `{id, name, description, is_system, org_id, permissions: list[str], created_at, updated_at}`.

---

## Role bindings — `iam/router.py::router` (org-scoped)

Base: `/orgs/{org}/iam`. A binding attaches one role to one principal at
either `global` scope (every bucket) or `bucket` scope (one named bucket).

| Method & Path | Permission | Request body | Response | Purpose |
|---|---|---|---|---|
| `POST /orgs/{org}/iam/bindings` | `iam.bindings.manage` | `CreateBindingReq {principal_id, role_id, scope_type: "global"\|"bucket", scope_bucket?}` | `201 BindingOut` | Grant a role to a principal. A `bucket`-scoped binding's target bucket must exist inside the *bound principal's own org* — rejected otherwise, closing an otherwise-possible cross-org grant. |
| `GET /orgs/{org}/iam/bindings` | `iam.bindings.manage` | — | `200 list[BindingOut]` | List every binding in `{org}`. |
| `DELETE /orgs/{org}/iam/bindings/{binding_id}` | `iam.bindings.manage` | — | `204` | Revoke a binding. Write-through cache invalidation, same as key/principal disable. |

`BindingOut`: `{id, principal_id, role_id, scope_type, scope_bucket, created_at}`.

---

## Buckets — `storage/router.py` (org-scoped)

Base: `/orgs/{org}/storage`. Bucket names are unique per-org
(`PRIMARY KEY (org_id, name)`), not globally — two different orgs can each
have a bucket named `photos`.

| Method & Path | Permission | Request body | Response | Purpose |
|---|---|---|---|---|
| `POST /orgs/{org}/storage/buckets` | `storage.buckets.create` | `CreateBucketReq {name}` (`^[a-z0-9][a-z0-9-]{1,62}$`) | `201 BucketOut` | Create a bucket in `{org}`, owned by the calling principal. |
| `GET /orgs/{org}/storage/buckets` | `storage.buckets.list` | — | `200 list[BucketOut]` | List `{org}`'s buckets. |
| `DELETE /orgs/{org}/storage/buckets/{bucket}` | `storage.buckets.delete` (bucket-scoped) | — | `204` | Delete an empty bucket (`object_count` must be 0). |

`BucketOut`: `{org, name, owner_id, created_at, object_count}`.

---

## Objects — `storage/router.py` (org-scoped, simple path ≤ 8 MB)

Base: `/orgs/{org}/storage/buckets/{bucket}/objects`. For anything bigger,
use [multipart uploads](#multipart-uploads--storagerouterpy-org-scoped)
below.

| Method & Path | Permission | Request | Response | Purpose |
|---|---|---|---|---|
| `PUT /orgs/{org}/storage/buckets/{bucket}/objects/{key}` | `storage.objects.write` (bucket-scoped) | raw body, ≤ 8 MB (`413` above) | `200/201 ObjectOut` | Single-shot object write. Streamed to the content-addressed chunk store, then queued write-behind (Redis cache updated synchronously, Postgres converges within ~2 s). The client-facing object `id` is minted once and threaded through the async write so it stays stable even after the read cache expires. |
| `GET /orgs/{org}/storage/buckets/{bucket}/objects/{key}` | `storage.objects.get` (bucket-scoped) | — | `200` streamed bytes, `Content-Length`, `ETag=whole_sha256` | Download an object, read-through Redis cache (`objcache:{org}:{bucket}:{key}`, 300 s TTL) → Postgres on miss. |
| `DELETE /orgs/{org}/storage/buckets/{bucket}/objects/{key}` | `storage.objects.delete` (bucket-scoped) | — | `204` | Delete an object (write-behind; underlying chunk `refcount--`, reclaimed later by GC once it hits zero). |
| `GET /orgs/{org}/storage/buckets/{bucket}/objects?prefix=&cursor=&limit=` | `storage.objects.list` (bucket-scoped) | query params | `200 ObjectListOut` | Keyset-paginated listing (`limit` default 100, max 1000; `next_cursor` is the last key when a fuller page was truncated). Reads Postgres directly — this path isn't cached. |

`ObjectOut`: `{id, org, bucket, key, size_bytes, content_type, whole_sha256, created_at, updated_at}`.
`ObjectListOut`: `{objects: list[ObjectOut], next_cursor}`.

---

## Public buckets — `storage/public_router.py` (anonymous, read-only)

| Endpoint | Auth | Response | Purpose |
|---|---|---|---|
| `GET`/`HEAD /public/{org}/{bucket}/{key}` | none | `200` object bytes, `304`, `404`, `429` | Read an object from a bucket named in `PUBLIC_BUCKETS` (`<org>/<bucket>`, comma-separated, empty by default). Any other bucket answers the same `404` as a missing one. Listing and writing are never anonymous. Responses are cacheable for a year and allow any origin, so keys must never be reused for different content. All anonymous readers share one rate limit (`PUBLIC_RL_CAPACITY`, `PUBLIC_RL_REFILL_PER_S`). |

`uv run python -m app.provision_uploader --org <org> --bucket <bucket>` creates the org and bucket if needed,
and prints an API key that can write to that bucket only.

---

## Multipart uploads — `storage/router.py` (org-scoped)

Base: `/orgs/{org}/storage/uploads`. Session truth lives in Redis
(24 h idle expiry); a Postgres row mirrors it for audit. Every route past
`create_upload` first checks the session's *own* recorded org against the
URL's `{org}` and returns `404` (not `403`, to avoid confirming a
cross-org id exists) before doing anything else.

| Method & Path | Permission | Request | Response | Purpose |
|---|---|---|---|---|
| `POST /orgs/{org}/storage/uploads` | `storage.uploads.create` (bucket comes from the body, checked explicitly since it can't be read off the URL path) | `CreateUploadReq {bucket, key, size, content_type, chunk_size=8MB}` | `201 UploadCreated` | Start a resumable session; `parts_total = ceil(size / chunk_size)`. |
| `PUT /orgs/{org}/storage/uploads/{upload_id}/parts/{part_n}` | (session-scope checked, then `storage.uploads.create`) | raw body + `X-Part-Sha256` header | `200 PartAccepted` | Upload one part, any order. Re-sending the same part with an identical sha is an idempotent no-op (`200`); a different sha for an already-received part number is a `409` conflict. |
| `GET /orgs/{org}/storage/uploads/{upload_id}` | (session-scope checked, then `storage.uploads.create`) | — | `200 UploadManifestOut` | Inspect progress: which parts are received vs. still missing. |
| `POST /orgs/{org}/storage/uploads/{upload_id}/complete` | (session-scope checked, then `storage.uploads.create`) | — | `201 ObjectOut` | One-shot completion: verifies every part is present and the total size matches, then commits chunk refcounts + the object row in one Postgres transaction. Fails back to `PENDING` (with a `409`/`422` detail) if verification fails, so the client can resume. |
| `POST /orgs/{org}/storage/uploads/{upload_id}/abort` | (session-scope checked, then `storage.uploads.create`) | — | `204` | One-shot abort. Any chunks already written become file-orphans, reclaimed later by GC. |

`UploadCreated`: `{upload_id, parts_total, chunk_size, expires_at}`.
`UploadManifestOut`: `{status, parts_total, parts_received: list[int], parts_missing: list[int], expires_at}`.
`PartAccepted`: `{status}`.

---

## AI — `ai/router.py` (org-scoped)

Base: `/orgs/{org}/ai`. The `{org}` segment here only gates authorization
(caller must belong to `{org}`, or be the owner) — the AI service itself
holds no org-specific state; inference isn't partitioned by org.

| Method & Path | Permission | Request body | Response | Purpose |
|---|---|---|---|---|
| `POST /orgs/{org}/ai/generate` | `ai.generate` | `GenerateReq {prompt, model: "fast"\|"smart"="smart", options?}` | `200` SSE stream (`event:data {token}` ... `event:done {usage, duration}`) | Streamed local-model text generation, relayed from Ollama. A client disconnect cancels the upstream Ollama request — no orphaned inference eating the 2-core budget. Ollama unreachable → `503` + `Retry-After: 5`. |
| `GET /orgs/{org}/ai/models` | `ai.models.read` | — | `200 ModelsResp` | List the `fast`/`smart` aliases, their backing Ollama model tags, and live availability (`GET /api/tags` against Ollama). |

`GenerateReq.model` maps via `AI_MODEL_FAST` / `AI_MODEL_SMART` config to actual Ollama tags (defaults `qwen2.5:0.5b` / `llama3.2:1b`).
`ModelsResp`: `{models: [{alias, backend, available}, ...]}`.

---

## Observability — `observability/health.py` (unscoped, public)

No org segment, no auth — these exist for the process/orchestration layer,
not application clients.

| Method & Path | Auth | Response | Purpose |
|---|---|---|---|
| `GET /healthz` | public | `200 {"status":"ok"}` | Liveness only — no dependency checks. Answers "is the process up," not "is it usable." |
| `GET /readyz` | public | `200`/`503 {ready, checks:{postgres, redis, write_behind}, wb_lag_msgs, wb_oldest_pending_age_s}` | Readiness — `200` only once Postgres and Redis both respond *and* the write-behind stream's lag/oldest-pending-age are under threshold. Used as the boot-to-ready gate (won't go green until crash-recovery replay finishes) and by anything deciding whether to route traffic here. |
| `GET /metrics` | public | `200` Prometheus text exposition | `astronoma_requests_total`, `request_duration_seconds`, `rate_limit_rejections_total`, `wb_stream_lag`, `upload_sessions_active`, `chunk_gc_deleted_total`, `disk_used_ratio`, and friends. `make top` curls and pretty-prints this. Bound on the same Tailscale-only interface as everything else — never assume it's safe to expose separately. |

---

## Auto-generated reference

FastAPI also serves interactive docs directly from the same route
definitions above — useful for exploring request/response schemas
hands-on, but this file is the source of truth for *why* each route exists
and who's allowed to call it:

| Path | What |
|---|---|
| `GET /docs` | Swagger UI |
| `GET /openapi.json` | Raw OpenAPI schema |

---

## Route registration order (`app/main.py`)

`health_router → auth_router → orgs_router → iam_router → storage_router →
ai_router`. Order doesn't affect matching (FastAPI dispatches by path
pattern, not registration order) — listed here only because it's the order
`make run`'s startup log and `/openapi.json` will show them in.

# Astronoma — Low-Level Design v1.0

**Status:** Draft for build · **Owner:** Aaryan Mahajan · **Companion to:** `docs/HLD.md`

This document is the implementation-level contract for Astronoma. It specifies
package structure, the full Postgres schema, every Redis key, the
dependency-inverted interfaces, exact algorithms (Lua scripts, HMAC canon,
write-behind flusher, GC sweep), request/response schemas, config, and startup
sequencing. It is written so a developer can build each module without further
decisions.

---

## 0. Conventions

- **Language/runtime:** Python 3.12, FastAPI, `asyncpg` (raw pool, no ORM for the
  hot path), `redis.asyncio`, `httpx`, `structlog`, `pydantic v2`.
- **IDs:** `ULID` (lexicographically sortable) for all entity primary keys except
  the permission catalog (natural string keys). Rendered as 26-char Crockford
  base32 strings; stored as `TEXT` (portable) — a `uuid`/`bytea` optimization is
  deferred.
- **Time:** all timestamps UTC, `TIMESTAMPTZ` in PG, RFC3339 on the wire, epoch
  milliseconds inside Redis Lua.
- **Naming:** permissions are `<module>.<resource>.<verb>` (e.g.
  `storage.objects.write`). Redis keys are colon-namespaced (`rl:`, `sess:`,
  `iamcache:`, `nonce:`, `wb:stream`, `audit:stream`).
- **Errors:** every non-2xx is the envelope in §9.1. Handlers raise typed
  `AstronomaError` subclasses; a single exception middleware renders them.

---

## 1. Package / Module Structure

The monolith's boundaries are enforced by package layout + interfaces. A module
never imports another module's `service`/`repo` concretely — only its `ports`
(Protocols). Wiring happens once in `app/container.py`.

```
astronoma/
├── app/
│   ├── main.py                # FastAPI app factory, lifespan, router mount
│   ├── container.py           # composition root: build concretes, inject ports
│   ├── config.py              # Settings (pydantic-settings); fail-closed checks
│   ├── bootstrap_owner.py     # CLI-only: mints the first owner principal (no HTTP path)
│   ├── middleware/
│   │   ├── request_id.py      # ULID → request.state + X-Request-Id
│   │   ├── auth.py            # JWT + HMAC → Principal; sets request.state.principal
│   │   ├── ratelimit.py       # EVALSHA token_bucket; 429 + Retry-After
│   │   ├── logging.py         # structlog binding + access log line
│   │   └── errors.py          # AstronomaError → envelope
│   └── deps.py                # FastAPI Depends() helpers (get_principal, require_perm,
│                               # require_owner, and the org-membership gate)
├── core/
│   ├── errors.py              # AstronomaError hierarchy + code registry
│   ├── ids.py                 # ulid_new(), is_ulid()
│   ├── clock.py               # Clock protocol (now_utc, now_ms) — injectable for tests
│   ├── hashing.py             # argon2id, sha256_stream, hmac_sha256, constant_time_eq
│   └── threadpool.py          # bounded ThreadPoolExecutor(max_workers=2) + run_cpu()
├── iam/
│   ├── ports.py               # PrincipalRepo, KeyRepo, RoleRepo, BindingRepo, OrgRepo, TokenStore (Protocols)
│   ├── models.py              # Organization, Principal, ApiKey, Role, Binding, Permission (pydantic)
│   ├── service.py             # AuthService, IamService (business logic)
│   ├── repo_pg.py             # asyncpg implementations of the *Repo ports
│   ├── cache.py               # IamCache (Redis): permission-set get/set/invalidate
│   ├── permissions.py         # PERMISSION_CATALOG (frozen), SYSTEM_ROLES
│   ├── orgs_router.py         # /orgs endpoints (owner-only org lifecycle)
│   └── router.py              # auth_router (/iam/auth/*, public) + router (/orgs/{org}/iam/*)
├── storage/
│   ├── ports.py               # ObjectRepo, BucketRepo, ChunkRepo, UploadSessionStore, ChunkBlobStore
│   ├── models.py              # Bucket, Object, Chunk, UploadSession, PartManifest (all org-scoped except Chunk)
│   ├── service.py             # BucketService, ObjectService, UploadService
│   ├── repo_pg.py             # PG metadata repos
│   ├── sessions_redis.py      # UploadSessionStore over Redis (Lua-guarded)
│   ├── chunkstore.py          # ChunkBlobStore: sha-addressed FS, tmp→fsync→rename (org-agnostic by design)
│   ├── gc.py                  # advisory-locked refcount==0 sweep
│   └── router.py              # /orgs/{org}/storage/* endpoints
├── ai/
│   ├── ports.py               # InferenceBackend (Protocol)
│   ├── ollama.py              # httpx streaming client; cancel-on-disconnect
│   ├── service.py             # model map resolve; SSE relay generator
│   └── router.py              # /orgs/{org}/ai/* endpoints (org param only gates membership)
├── writebehind/
│   ├── ports.py               # WriteBehindBus (enqueue), Flusher
│   ├── bus_redis.py           # XADD via MULTI with the cache write
│   ├── flusher.py             # asyncio consumer-group loop; XREADGROUP→PG→XACK→XTRIM
│   ├── ops.py                 # WB op registry: op_id → idempotent PG applier
│   └── recovery.py            # XAUTOCLAIM replay on boot; readiness gate
├── observability/
│   ├── metrics.py             # prometheus_client collectors
│   └── health.py              # /healthz, /readyz probes
├── db/
│   ├── pool.py                # asyncpg pool factory (min=2,max=8)
│   ├── migrations/            # Alembic (0001_init.py ...)
│   └── advisory.py            # pg_advisory_lock helpers (typed lock keys)
└── tests/                     # unit / integration (testcontainers) / e2e / load
```

**Dependency rule (enforced by import-linter in CI):**
`router → service → ports ← repo_pg / redis impl`. Services depend on Protocols,
never on `repo_pg`. `core/*` may be imported anywhere; nothing imports `app/*`
except `app` itself.

---

## 2. Configuration (`app/config.py`)

`pydantic-settings`, sourced from env (`.env`, chmod 600). Startup **fails
closed** on any invariant below.

| Setting | Env | Default | Validation |
|---|---|---|---|
| `bind_host` | `BIND_HOST` | — (required) | must equal `tailscale ip -4` output; refuse `0.0.0.0`/empty |
| `bind_port` | `BIND_PORT` | `8000` | 1–65535 |
| `pg_dsn` | `PG_DSN` | — | asyncpg-parseable; host ∈ {127.0.0.1, postgres} |
| `redis_url` | `REDIS_URL` | — | host ∈ {127.0.0.1, redis} |
| `ollama_url` | `OLLAMA_URL` | `http://ollama:11434` | http(s) URL |
| `jwt_secret` | `JWT_SECRET` | — | ≥ 32 bytes, not in weak-secret denylist |
| `jwt_access_ttl_s` | — | `1800` | 30 min |
| `refresh_ttl_s` | — | `2592000` | 30 d |
| `argon2_time_cost` | — | `2` | tuned so hash ≤ ~120 ms on i7-5600U |
| `argon2_memory_kib` | — | `65536` (64 MiB) | fits RAM budget |
| `argon2_parallelism` | — | `1` | 2-core discipline |
| `rl_capacity` | `RL_CAPACITY` | `5` | burst tokens |
| `rl_refill_per_s` | `RL_REFILL` | `1.0` | steady rate |
| `wb_flush_interval_s` | — | `2.0` | ≤ NFR6 budget |
| `wb_flush_max_batch` | — | `500` | messages/tx |
| `wb_lag_msgs_threshold` | — | `5000` | /readyz trips |
| `wb_lag_age_s_threshold` | — | `60` | /readyz trips |
| `disk_watermark` | — | `0.80` | 507 above this |
| `statvfs_ttl_s` | — | `10` | disk check cache |
| `hmac_skew_s` | — | `300` | ±5 min |
| `nonce_ttl_s` | — | `600` | > 2×skew |
| `simple_put_max_bytes` | — | `8388608` | 8 MB PUT ceiling |
| `default_chunk_size` | — | `8388608` | 8 MB |
| `session_idle_ttl_s` | — | `86400` | 24 h |
| `cpu_threadpool_workers` | — | `2` | hashing/argon2 |

Weak-secret denylist includes `""`, `"changeme"`, `"secret"`, and the string
`"astronoma"`. Boot aborts with a clear message if `BIND_HOST` cannot be
resolved from `tailscale ip -4` (fail-closed, no accidental public bind).

---

## 3. Postgres Schema (Alembic `0001_init` + `0002_organizations`)

All tables `TEXT` PKs (ULID) unless noted. `updated_at` maintained by trigger
`set_updated_at()`. `0002_organizations` is additive except for
`buckets`/`objects`/`upload_sessions`, which it drops and recreates (no
in-place composite-PK ALTER) — safe only because nothing was deployed with
real data yet; the migration's downgrade is symmetric and round-trip tested.

```sql
-- ── organizations (0002) ──────────────────────────────────────
CREATE TABLE organizations (
  slug          TEXT PRIMARY KEY,                         -- same charset rule as bucket names
  display_name  TEXT NOT NULL,
  disabled      BOOLEAN NOT NULL DEFAULT FALSE,            -- owner can disable a whole org
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- + trg_organizations_updated (reuses set_updated_at())

-- ── principals ────────────────────────────────────────────────
CREATE TABLE principals (
  id            TEXT PRIMARY KEY,                         -- ULID
  kind          TEXT NOT NULL CHECK (kind IN ('user','service_account')),
  email         TEXT UNIQUE,                              -- NULL for service accounts
  display_name  TEXT NOT NULL,
  password_hash TEXT,                                     -- argon2id; NULL for SA
  disabled      BOOLEAN NOT NULL DEFAULT FALSE,
  org_id        TEXT REFERENCES organizations(slug),       -- (0002) NULL only for owners
  is_owner      BOOLEAN NOT NULL DEFAULT FALSE,             -- (0002) instance-wide, non-delegable
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_owner_org CHECK (is_owner = (org_id IS NULL))
);
CREATE INDEX idx_principals_org ON principals(org_id);      -- (0002)

-- ── api_keys (named, multiple per principal) ──────────────────
CREATE TABLE api_keys (
  id            TEXT PRIMARY KEY,                         -- AKA_<ulid> exposed as Credential
  principal_id  TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  secret_hash   TEXT NOT NULL,                            -- sha256(secret)
  status        TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','REVOKED')),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at    TIMESTAMPTZ,
  last_used_at  TIMESTAMPTZ,
  UNIQUE (principal_id, name)
);
CREATE INDEX idx_api_keys_principal ON api_keys(principal_id);

-- ── refresh_tokens (rotating chain) ───────────────────────────
CREATE TABLE refresh_tokens (
  id            TEXT PRIMARY KEY,                         -- ULID
  principal_id  TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  token_hash    TEXT NOT NULL UNIQUE,                     -- sha256(opaque token)
  rotated_from  TEXT REFERENCES refresh_tokens(id),       -- prev in chain
  chain_id      TEXT NOT NULL,                            -- shared across a rotation chain
  status        TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','ROTATED','REVOKED')),
  expires_at    TIMESTAMPTZ NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_refresh_chain ON refresh_tokens(chain_id);

-- ── permission catalog (fixed, seeded) ────────────────────────
CREATE TABLE permissions (
  name          TEXT PRIMARY KEY,                         -- e.g. storage.objects.write
  description   TEXT NOT NULL
);

-- ── roles (system + custom) ───────────────────────────────────
CREATE TABLE roles (
  id            TEXT PRIMARY KEY,                         -- ULID; system roles use fixed ids
  name          TEXT NOT NULL,                            -- e.g. "viewer", "photo-uploader"
  description   TEXT NOT NULL DEFAULT '',
  is_system     BOOLEAN NOT NULL DEFAULT FALSE,           -- immutable if TRUE
  org_id        TEXT REFERENCES organizations(slug),      -- (0002) NULL for the 3 shared system roles
  created_by    TEXT REFERENCES principals(id),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_role_org CHECK (is_system = (org_id IS NULL))
);
-- (0002) name uniqueness is scoped, not global: system roles share one
-- namespace, custom roles are unique per-org (two orgs may each have "auditor")
CREATE UNIQUE INDEX idx_roles_system_name ON roles(name) WHERE is_system;
CREATE UNIQUE INDEX idx_roles_org_name ON roles(org_id, name) WHERE NOT is_system;

CREATE TABLE role_permissions (
  role_id       TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission    TEXT NOT NULL REFERENCES permissions(name),
  PRIMARY KEY (role_id, permission)
);

-- ── role bindings (global | bucket scope) ─────────────────────
CREATE TABLE role_bindings (
  id            TEXT PRIMARY KEY,                         -- ULID
  principal_id  TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  role_id       TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  scope_type    TEXT NOT NULL CHECK (scope_type IN ('global','bucket')),
  scope_bucket  TEXT,                                     -- bucket name when scope_type='bucket'
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((scope_type = 'bucket') = (scope_bucket IS NOT NULL)),
  UNIQUE (principal_id, role_id, scope_type, scope_bucket)
);
CREATE INDEX idx_bindings_principal ON role_bindings(principal_id);

-- ── buckets ─── (0002: dropped + recreated with a composite PK) ─
CREATE TABLE buckets (
  org_id        TEXT NOT NULL REFERENCES organizations(slug),
  name          TEXT NOT NULL,                             -- DNS-ish, ^[a-z0-9][a-z0-9-]{1,62}$
  owner_id      TEXT NOT NULL REFERENCES principals(id),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  object_count  BIGINT NOT NULL DEFAULT 0,                  -- maintained in object tx
  PRIMARY KEY (org_id, name)                                -- bucket names are unique per-org, not globally
);

-- ── chunks (content-addressed, refcounted) ────────────────────
-- deliberately UNCHANGED by 0002 — org-agnostic by design (see §7.1 note):
-- two orgs uploading byte-identical content share the same disk chunk.
CREATE TABLE chunks (
  sha256        TEXT PRIMARY KEY,                         -- 64 hex
  size_bytes    BIGINT NOT NULL,
  refcount      BIGINT NOT NULL DEFAULT 0 CHECK (refcount >= 0),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_chunks_zero_ref ON chunks(sha256) WHERE refcount = 0;  -- GC scan

-- ── objects ─── (0002: dropped + recreated) ────────────────────
CREATE TABLE objects (
  id            TEXT PRIMARY KEY,                         -- ULID
  org_id        TEXT NOT NULL,
  bucket        TEXT NOT NULL,
  key           TEXT NOT NULL,
  size_bytes    BIGINT NOT NULL,
  content_type  TEXT NOT NULL DEFAULT 'application/octet-stream',
  whole_sha256  TEXT NOT NULL,                            -- full-object hash
  manifest      JSONB NOT NULL,                           -- ["<sha>", ...] ordered part shas
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, bucket, key),                            -- last-writer-wins overwrite, per-org
  FOREIGN KEY (org_id, bucket) REFERENCES buckets(org_id, name) ON DELETE RESTRICT
);
CREATE INDEX idx_objects_list ON objects(org_id, bucket, key);    -- keyset pagination

-- ── upload_sessions (audit mirror of Redis truth) ─── (0002: + org_id) ─
CREATE TABLE upload_sessions (
  id            TEXT PRIMARY KEY,                         -- upload_id (ULID)
  org_id        TEXT NOT NULL,
  bucket        TEXT NOT NULL,
  key           TEXT NOT NULL,
  principal_id  TEXT NOT NULL REFERENCES principals(id),
  size_bytes    BIGINT NOT NULL,
  chunk_size    BIGINT NOT NULL,
  parts_total   INT NOT NULL,
  status        TEXT NOT NULL CHECK (status IN ('PENDING','COMPLETED','ABORTED','EXPIRED')),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  terminal_at   TIMESTAMPTZ
);

-- ── audit (flushed from audit:stream) ─── (0002: + org_id) ────
CREATE TABLE audit_log (
  id            TEXT PRIMARY KEY,                         -- ULID = stream op id
  ts            TIMESTAMPTZ NOT NULL,
  principal_id  TEXT,
  org_id        TEXT,                                     -- nullable: owner-level actions may have none
  action        TEXT NOT NULL,                            -- e.g. iam.keys.revoke
  target        TEXT,
  request_id    TEXT,
  detail        JSONB
);
```

**Concurrency invariants**

- `chunks.refcount` is only ever mutated inside the object-insert / object-delete
  transaction. GC reads `refcount=0` under advisory lock (§7.3).
- `objects (org_id,bucket,key)` unique ⇒ overwrite = upsert; old manifest's
  chunks are `refcount--` in the same tx that `refcount++`s the new ones.
- `buckets.object_count` is incremented/decremented in the same tx; bucket DELETE
  asserts `object_count = 0`.
- Bucket-scoped role bindings additionally require the target bucket to exist
  within the bound principal's own org (`IamService.create_binding`) — a
  cross-org bucket-scope grant is rejected before it reaches the DB, since it
  would otherwise be a real privilege-escalation path once the org gate itself
  is bypassed by nothing (there's no other check on `scope_bucket`'s org).

---

## 4. Redis Key Map

| Key | Type | TTL | Purpose | Writer |
|---|---|---|---|---|
| `rl:{principal_id}` | Hash `{tokens, ts}` | 60 s PEXPIRE | token bucket | ratelimit Lua |
| `iamcache:{principal_id}` | String (JSON perm-set) | 300 s | resolved permissions | AuthService |
| `nonce:{nonce}` | String `1` | 600 s | HMAC replay guard | auth middleware (SETNX) |
| `sess:{upload_id}` | Hash (see below) | 24 h idle | upload session truth | UploadSessionStore |
| `sess:{upload_id}:parts` | Bitfield / Hash `{n: sha}` | 24 h idle | received parts + shas | part handler |
| `objcache:{org}:{bucket}:{key}` | Hash (obj metadata) | 300 s | read cache | wb bus / ObjectService |
| `wb:stream` | Stream | trimmed on XACK | write-behind ops | wb bus |
| `audit:stream` | Stream | trimmed on XACK | audit + IAM events | services |

**Session hash fields:** `org, bucket, key, principal_id, size, chunk_size,
parts_total, status, created_at, last_activity`. The router's
`_check_session_scope()` reads `org` back and 404s (not 403 — avoids leaking
cross-org existence) if it doesn't match the URL's `{org}`, before the normal
permission check runs. `last_activity` is bumped on
every part PUT; the idle sweeper (24 h) and Redis key TTL both key off it — the
TTL is refreshed on each activity (`PEXPIRE sess:{id} 86400`).

`objcache` and `iamcache` are the only evict-tolerant keys, but `maxmemory-policy
noeviction` means we never silently drop them; instead a full Redis fails writes
loudly (503) — acceptable, since it means something is wrong.

---

## 5. IAM Module

### 5.1 Permission catalog (frozen, `iam/permissions.py`)

```python
PERMISSION_CATALOG: frozenset[str] = frozenset({
    # iam
    "iam.principals.read", "iam.principals.manage", "iam.principals.create",
    "iam.keys.manage",
    "iam.roles.read", "iam.roles.manage",
    "iam.bindings.manage",
    # storage
    "storage.buckets.create", "storage.buckets.list", "storage.buckets.delete",
    "storage.objects.write", "storage.objects.get",
    "storage.objects.delete", "storage.objects.list",
    "storage.uploads.create",
    # ai
    "ai.generate", "ai.models.read",
})
```

Custom roles may reference only names in this set (validated on role create).
`iam.principals.create` is required to create a principal inside an org (an
org-admin needs it bound; the owner bypasses the catalog entirely). Org
lifecycle (`create`/`list`/`disable` an org) is deliberately **not** in the
catalog at all — it's gated by `require_owner`, outside the delegable RBAC
system, matching "controlled by the host."

**System roles (immutable, `is_system=TRUE`, `org_id IS NULL`, shared across
every org, seeded once):**

| Role | Permissions |
|---|---|
| `viewer` | `*.read`, `*.list`, `storage.objects.get`, `ai.models.read` |
| `editor` | viewer + `storage.objects.write/delete`, `storage.uploads.create`, `storage.buckets.create`, `ai.generate` |
| `admin` | entire catalog |

A principal created via `POST /orgs/{org}/iam/principals` gets a **`viewer`**
global binding, scoped by the principal's own `org_id` the same way every
other binding is. The **owner** principal (created only by
`app/bootstrap_owner.py`) gets **no binding at all** — `is_owner` bypasses
`ResolvedPermissions.allows()` unconditionally, so a role would be inert.

### 5.2 Ports (`iam/ports.py`)

```python
class OrgRepo(Protocol):                                   # (0002)
    async def create(self, o: Organization) -> None: ...
    async def get(self, slug: str) -> Organization | None: ...
    async def list_all(self) -> list[Organization]: ...
    async def set_disabled(self, slug: str, disabled: bool) -> None: ...

class PrincipalRepo(Protocol):
    async def create(self, p: Principal) -> None: ...       # p.org_id/is_owner set by caller
    async def get(self, pid: str) -> Principal | None: ...
    async def get_by_email(self, email: str) -> Principal | None: ...
    async def list_by_org(self, org_id: str) -> list[Principal]: ...   # was list_all()
    async def set_disabled(self, pid: str, disabled: bool) -> None: ...

class KeyRepo(Protocol):
    async def create(self, k: ApiKey) -> None: ...
    async def get(self, key_id: str) -> ApiKey | None: ...
    async def list_for(self, pid: str) -> list[ApiKey]: ...
    async def revoke(self, key_id: str) -> None: ...       # write-through
    async def touch_last_used(self, key_id: str) -> None: ...

class RoleRepo(Protocol):
    async def create(self, r: Role, perms: set[str]) -> None: ...   # r.org_id: None ⇒ system role
    async def get_by_name(self, name: str, org_id: str | None) -> Role | None: ...
        # org_id=None looks up a shared system role; otherwise a custom role scoped to that org
    async def get(self, role_id: str) -> Role | None: ...
    async def list_visible_to_org(self, org_id: str) -> list[Role]: ...  # was list_all()
        # system roles (org_id IS NULL) ∪ this org's custom roles
    async def update_perms(self, role_id: str, perms: set[str]) -> None: ...
    async def delete(self, role_id: str) -> None: ...       # blocked if bound

class BindingRepo(Protocol):
    async def create(self, b: Binding) -> None: ...
    async def delete(self, binding_id: str) -> None: ...
    async def list_by_org(self, org_id: str) -> list[Binding]: ...    # was list_all()
    async def resolve_permissions(self, pid: str) -> ResolvedPermissions: ...
        # → global/bucket perm sets + disabled + org_id + is_owner (see §5.3)

class TokenStore(Protocol):                                # refresh tokens
    async def issue(self, pid: str, chain_id: str | None) -> tuple[str, str]: ...  # (token, id)
    async def rotate(self, presented_hash: str) -> RotateResult: ...
    async def revoke_chain(self, chain_id: str) -> None: ...
```

### 5.3 Permission resolution & cache (`iam/cache.py`)

The resolved permission object cached in `iamcache:{pid}` (schema version
bumped to `v: 2` when `org_id`/`is_owner` were added — a `ValidationError` on
`model_validate_json` against a stale `v: 1` shape is treated as a cache miss,
not a crash, so old cache entries left over from before an upgrade degrade
gracefully instead of 500ing):

```json
{
  "global": ["storage.buckets.list", "..."],
  "buckets": { "photos": ["storage.objects.write", "..."] },
  "disabled": false,
  "org_id": "acme",
  "is_owner": false,
  "v": 2
}
```

**Resolve (cache miss):**

```sql
SELECT disabled, org_id, is_owner FROM principals WHERE id = $1;

SELECT rb.scope_type, rb.scope_bucket, rp.permission
FROM role_bindings rb
JOIN role_permissions rp ON rp.role_id = rb.role_id
WHERE rb.principal_id = $1;
```

Union per scope; a `global` grant satisfies any scope check, a `bucket:X` grant
satisfies only checks against bucket `X`. `org_id`/`is_owner` are carried
through unchanged from the principal row — they aren't derived from bindings,
since owner status and org membership sit outside the RBAC system entirely.
Cache `SET iamcache:{pid} <json> EX 300`.

**Permission check is now two gates, run in this order** — the org-membership
gate first (`app/deps.py::check_permission`), then the pre-existing
allow/deny logic (`ResolvedPermissions.allows`), unchanged in its own
semantics:

```python
# app/deps.py — gate 1: org membership (new in 0002)
def check_permission(perms, need: str, *, org: str | None = None, bucket: str | None = None) -> None:
    if org is not None and not perms.is_owner and perms.org_id != org:
        raise PermissionDenied(need)          # caller isn't in this org, and isn't the owner
    if not perms.allows(need, bucket=bucket):
        raise PermissionDenied(need)

# iam/models.py — gate 2: the original scope logic, +1 short-circuit
class ResolvedPermissions(BaseModel):
    def allows(self, need: str, *, bucket: str | None = None) -> bool:
        if self.disabled:
            return False
        if self.is_owner:
            return True                        # owner bypasses everything unconditionally
        if need in self.global_:
            return True
        return bool(bucket and need in self.buckets.get(bucket, frozenset()))
```

Router handlers never call `check_permission` directly — `require_perm(...)`
(a `Depends()` factory) reads the `{org}` path param automatically
(`org_path_param="org"` by default) and passes it through, so every
`/orgs/{org}/...` route gets the membership gate for free without a
per-route change. `require_owner` is a separate dependency for the `/orgs`
lifecycle routes — it checks `perms.is_owner` directly and never consults
the permission catalog at all (org lifecycle isn't a delegable permission).

**Why the org gate can be a thin pre-check instead of a rewrite:** a regular
principal belongs to exactly one org, so its `global`/`bucket` grants are
already implicitly "within my org" — nothing in `role_bindings` or
`role_permissions` needed an `org_id` column of its own. The one place an
org boundary had to be enforced explicitly beyond the two gates above is
`IamService.create_binding`: a bucket-scoped binding's `scope_bucket` is a
free-text bucket name, not derived from the URL, so it's checked against the
bound principal's own `org_id` before the binding is written — otherwise a
caller could grant themselves access to a same-named bucket in a different
org.

**Invalidation (write-through, the security exemption):** any of key revoke,
principal disable, role perm change, binding create/delete calls
`iamcache.invalidate(pid)` = `DEL iamcache:{pid}` **after** the PG commit, in the
same request. For role/perm changes affecting many principals, invalidate all
principals bound to that role (`DEL` a computed set) — bounded and rare.
Disabling an org (`PATCH /orgs/{org}`) does **not** eagerly invalidate every
member's cache entry — `AuthService.login` checks the org's `disabled` flag
directly on every login, and a cached, still-`allows()`-true permission set
for an already-logged-in principal of a disabled org simply expires within
the existing 300 s TTL like any other cache entry. This is a deliberate
latency/complexity trade, not an oversight: org disablement is a rare, owner-
only, non-urgent operation, unlike key revocation.

### 5.4 Auth flows (`iam/service.py::AuthService`)

- **create_principal_in_org(org_id, ...)** (replaces the old public
  `signup`): validate the org exists and isn't disabled → validate email
  unique → argon2id(password) → INSERT principal with `org_id` set,
  `is_owner=False` → generate first API keypair (`AKA_<ulid>` + 32-byte
  secret, store `sha256`) → INSERT `viewer` global binding → return
  `{principal, api_key:{id, secret}}` (secret shown once). Reachable only via
  `POST /orgs/{org}/iam/principals`, gated by `iam.principals.create` (owner
  or an org-admin holding that permission — never public).
- **create_owner_principal(...)** (bootstrap-only, never reachable over
  HTTP): INSERT principal with `org_id=None`, `is_owner=True` → generate
  first API keypair → **no role binding** (owner bypasses the catalog, so a
  binding would be inert). Both paths share one internal `_create_principal`
  helper; only the org/owner/binding decision differs.
- **login:** fetch by email → argon2 verify (constant time, always run a dummy
  verify on unknown email to avoid user enumeration timing — the dummy hash
  is precomputed once at `AuthService.__init__`, not per-request, so an
  enumeration attack can't force a fresh argon2 hash onto the event loop on
  its hot path) → if the principal has an `org_id`, reject with
  `UNAUTHENTICATED` if that org is `disabled` → issue access JWT + refresh
  token (new `chain_id`).
- **refresh:** hash presented token → `TokenStore.rotate`:
  - token `ACTIVE` & unexpired → mark `ROTATED`, issue successor
    (`rotated_from=old.id`, same `chain_id`), return new pair.
  - token `ROTATED` or `REVOKED` (**reuse detected**) → `revoke_chain(chain_id)`
    → return 401 `UNAUTHENTICATED`. (§HLD 4.4 theft detection.)
  - expired → 401.
- **logout:** revoke the whole `chain_id`.

### 5.5 JWT (`core/hashing.py` + AuthService)

- **Alg:** HS256, `JWT_SECRET`. **Claims:** `sub`(principal_id), `iat`, `exp`
  (iat+1800), `kind`, `jti`(ULID). No permissions embedded — permissions are
  always resolved server-side (so revocation is instant, not baked into a 30-min
  token).
- **Access verification** (auth middleware): decode+verify sig+exp → `sub` →
  fetch permission set from `iamcache` (miss → resolve). If principal `disabled`,
  reject 401.

---

## 6. Auth Middleware & HMAC (`app/middleware/auth.py`)

Two credential schemes, dispatched on the `Authorization` header prefix:

### 6.1 Bearer JWT
`Authorization: Bearer <jwt>` → §5.5 verification.

### 6.2 API-key HMAC
```
Authorization: ASTRONOMA-HMAC-SHA256 Credential=AKA_xxx, Signature=<hex>
X-Astronoma-Date:  <RFC3339>
X-Astronoma-Nonce: <uuid4>
```

**Server verification algorithm:**

```
1. Parse Credential (key_id) + Signature.
2. now = clock.now_utc(); reject if |now - X-Astronoma-Date| > 300s  → 401 (skew)
3. SETNX nonce:{nonce} 1 EX 600; if key already existed → 401 (replay)
4. key = KeyRepo.get(key_id); reject if None / status != ACTIVE      → 401
5. body_sha = sha256(request.body)      # streamed bodies: sha of the exact bytes
6. string_to_sign = f"{METHOD}\n{PATH}\n{body_sha}\n{date}\n{nonce}"
7. expected = hmac_sha256(key.secret, string_to_sign)   # secret is NOT stored;
   -- correction: we store sha256(secret); HMAC needs the secret. See note.
8. constant_time_eq(expected, Signature)  → else 401
9. principal = key.principal_id; touch_last_used (async, best-effort)
```

> **Secret-storage note (design decision):** HMAC verification needs the raw
> secret, but §6.3 of the HLD stores only `sha256(secret)`. v1 resolves this by
> storing the secret **encrypted at rest** (AES-256-GCM with a key derived from
> `JWT_SECRET` via HKDF), not hashed, for keys used with HMAC — a hash is
> one-way and cannot reproduce the HMAC. `sha256` remains the lookup index.
> Passwords and refresh tokens stay hashed (they are verified by equality/hash,
> never re-signed). This is the one place the HLD's "only hashes at rest" is
> relaxed, and is documented as such. *(Alternative if that trade-off is
> unacceptable: switch API keys to bearer-secret + TLS-equivalent — rejected
> because HMAC gives request integrity + replay protection the HLD threat model
> requires.)*

The result of either scheme: `request.state.principal = Principal(...)` and
`request.state.perms` loaded. Missing/invalid → 401 before rate limiting.

**Order matters:** RequestID → Logging(bind) → **Auth** → **RateLimit** →
router. Rate limiting is per-principal, so it must run after auth (rejected
requests from unauthenticated clients never reach the bucket — they 401 first,
which is itself protection).

---

## 7. Storage Module

### 7.1 Chunk blob store (`storage/chunkstore.py`)

```
root = /srv/astronoma/chunks
path(sha) = root / sha[0:2] / sha[2:4] / sha           # 2-level fan-out
```

**Write (idempotent, crash-safe):**

```python
async def put(self, expected_sha: str, data: AsyncIterator[bytes]) -> ChunkWriteResult:
    final = self.path(expected_sha)
    if final.exists():                       # dedupe: already have it
        return ChunkWriteResult(sha=expected_sha, deduped=True)
    tmp = self.tmpdir / f"{ulid_new()}.part"
    hasher = sha256()
    async with aopen(tmp, "wb") as f:
        async for block in data:
            hasher.update(block)             # runs in bounded threadpool (§8)
            await f.write(block)
        await f.flush(); os.fsync(f.fileno())
    actual = hasher.hexdigest()
    if actual != expected_sha:
        tmp.unlink(); raise ChecksumMismatch(expected_sha, actual)   # 422
    final.parent.mkdir(parents=True, exist_ok=True)
    os.rename(tmp, final)                     # atomic on same fs
    return ChunkWriteResult(sha=actual, deduped=False)
```

The chunk file existing does **not** imply a `chunks` row / refcount — the row +
refcount are written at object `complete()`/simple-PUT time inside the PG tx. An
orphan file (written, session aborted) is re-adoptable and cleaned by GC's
file-orphan pass.

**Org-agnostic by design (0002):** neither the chunk path nor the `chunks`
table carries an `org_id`. Content addressing means two different orgs
uploading byte-identical bytes dedupe onto the same file and the same
refcounted row — a deliberate space/simplicity trade at this scale, not an
oversight. Every other storage table (`buckets`, `objects`,
`upload_sessions`) does carry `org_id`; only the content-addressed layer
underneath them doesn't.

### 7.2 Upload session store (`storage/sessions_redis.py`) — Lua-guarded

Session truth lives in Redis; a PG audit row is written via write-behind on
create and on terminal transition.

**create:** `POST /orgs/{org}/storage/uploads {bucket, key, size, content_type,
chunk_size?}`
```
parts_total = ceil(size / chunk_size)
upload_id   = ulid_new()
HSET sess:{id} org .. bucket .. status=PENDING last_activity=now created_at=now
PEXPIRE sess:{id} 86400000
wb enqueue: upload_session_create(audit row, includes org)
→ 201 {upload_id, parts_total, chunk_size, expires_at}
```

**part PUT** `PUT /orgs/{org}/storage/uploads/{id}/parts/{n}` header
`X-Part-Sha256`. Before any of this runs, `_check_session_scope()` reads the
session's own `org` field back from Redis and 404s if it doesn't match the
URL's `{org}` (see §4's Redis key map note) — a session id is opaque and
guessable-looking, so it's treated the same as any other cross-org id
reference, not just checked at the URL level:
Lua guard ensures the session is PENDING before accepting; the chunk write
happens outside Lua (I/O), then a second Lua CAS records the part.

```lua
-- accept_part.lua : KEYS[1]=sess:{id} KEYS[2]=sess:{id}:parts
-- ARGV: part_n, sha, now_ms, parts_total
if redis.call('HGET', KEYS[1],'status') ~= 'PENDING' then return {0,'NOT_PENDING'} end
local prev = redis.call('HGET', KEYS[2], ARGV[1])
if prev and prev == ARGV[2] then                         -- idempotent re-PUT, same sha
  return {1,'DUP_OK'}
elseif prev and prev ~= ARGV[2] then
  return {0,'PART_SHA_CONFLICT'}
end
redis.call('HSET', KEYS[2], ARGV[1], ARGV[2])            -- record sha for part n
redis.call('HSET', KEYS[1], 'last_activity', ARGV[3])
redis.call('PEXPIRE', KEYS[1], 86400000)
redis.call('PEXPIRE', KEYS[2], 86400000)
return {1,'STORED'}
```

Handler flow: verify session PENDING (cheap `HGET`) → stream part to chunkstore
(verifies `X-Part-Sha256`, 422 on mismatch) → `EVALSHA accept_part`. Re-PUT of a
part already stored with the same sha → 200 idempotent no-op. Different sha for
same part number → 409 `CONFLICT`.

**GET manifest** `GET /orgs/{org}/storage/uploads/{id}` →
```json
{ "status": "PENDING",
  "parts_total": 263,
  "parts_received": [1,2,3, ...],
  "parts_missing": [98,99, ...],
  "expires_at": "..." }
```

**complete** `POST /orgs/{org}/storage/uploads/{id}/complete` — one-shot CAS:
```lua
-- complete.lua : flip PENDING→COMPLETING atomically; returns 0 if not PENDING
if redis.call('HGET', KEYS[1],'status') ~= 'PENDING' then return 0 end
redis.call('HSET', KEYS[1],'status','COMPLETING'); return 1
```
Then, outside Lua, in a single PG transaction:
```
1. assert all parts 1..parts_total present in sess:{id}:parts
2. assert Σ chunk.size == declared size
3. compute whole_sha256 by hashing part shas in order? No — whole-object sha is
   computed by streaming the assembled chunks once (threadpool) OR carried by the
   client as X-Object-Sha256 and re-verified lazily. v1: verify Σsize + each part
   sha (already checked at PUT), and record whole_sha256 as sha256 over the
   ordered concatenation of part shas (a Merkle-style object id) — cheap, and
   sufficient as an integrity tag since every byte was already sha-verified per
   part.
4. PG tx:
     for sha in manifest: INSERT chunks(sha,size,refcount=1)
        ON CONFLICT (sha256) DO UPDATE SET refcount = chunks.refcount + 1;
     INSERT objects(...) ON CONFLICT (bucket,key) DO UPDATE  -- overwrite:
        -- decrement old manifest chunk refcounts first (read old.manifest)
     UPDATE buckets SET object_count = object_count + (new?1:0);
     UPDATE upload_sessions SET status='COMPLETED', terminal_at=now;  -- audit (wb)
5. HSET sess:{id} status=COMPLETED; PEXPIRE short (cleanup)
→ 201 {object}
```
If step 1/2 fails → flip back `COMPLETING→PENDING`, return 422/409 with the
missing/mismatch detail (client can resume).

**abort** `POST /orgs/{org}/storage/uploads/{id}/abort` — one-shot CAS PENDING→ABORTED; parts
written to chunkstore but never refcounted become file-orphans, reclaimed by GC.

**Idle sweeper** (asyncio task, every 5 min): scans sessions whose
`last_activity` is > 24 h old (or relies on Redis TTL expiry) → marks EXPIRED
(audit row via wb). Chunk files for expired sessions are file-orphans → GC.

### 7.3 Garbage collection (`storage/gc.py`)

Two passes, both under a Postgres advisory lock so only one sweep runs at a time
(single node, but correctness habit + guards against a manual re-run):

```
GC(): pg_advisory_lock(LOCK_GC)   -- typed constant
  # Pass A — dead rows: refcount==0 chunks
  rows = SELECT sha256 FROM chunks WHERE refcount = 0 LIMIT 1000;
  for sha in rows:
    DELETE FROM chunks WHERE sha256 = sha AND refcount = 0;   -- re-check in tx
    if deleted: chunkstore.unlink(sha)                        -- rows→files order
  # Pass B — file orphans: files on disk with no chunk row (aborted/expired parts)
  for file in walk(chunks_root) older_than 1h:                # grace: in-flight writes
    if not EXISTS(SELECT 1 FROM chunks WHERE sha256 = file.name):
        file.unlink()
  pg_advisory_unlock(LOCK_GC)
```

**Delete order is load-bearing:** row deleted before file. An orphan file (row
gone, file remains) is harmless and re-adoptable on a future identical upload; an
orphan row (row remains, file gone) would be a dangling reference that breaks
GET. The 1 h grace in Pass B avoids racing an in-flight part write whose PG row
lands at `complete()`.

GC is invoked by a periodic asyncio task (every 15 min) and exposed as
`make gc-now` for manual runs. Metric: `chunk_gc_deleted_total`.

### 7.4 Object read (`GET /orgs/{org}/storage/buckets/{bucket}/objects/{key}`)

`objcache:{bucket}:{key}` hit → return metadata + stream chunks. Miss → PG →
cache (EX 300) → stream. Streaming: read each `manifest` chunk file in order,
`StreamingResponse`, `Content-Length = size_bytes`, `ETag = whole_sha256`.
Supports `Range` for single-range requests (seek across chunk boundaries).

### 7.5 Simple PUT (`PUT /orgs/{org}/storage/buckets/{bucket}/objects/{key}`, ≤ 8 MB)

Single-shot: stream body → chunkstore (one chunk, sha computed) → enqueue
write-behind op `object_put` (HSET objcache + XADD wb:stream). Body > 8 MB → 413
`PAYLOAD_TOO_LARGE` (must use multipart). Disk watermark checked first (§9.5 HLD)
→ 507.

### 7.6 List (keyset pagination)

`GET /orgs/{org}/storage/buckets/{bucket}/objects?prefix=&cursor=&limit=` →
```sql
SELECT id,key,size_bytes,content_type,whole_sha256,created_at
FROM objects
WHERE bucket=$1 AND key > $cursor AND key LIKE $prefix || '%'
ORDER BY key ASC LIMIT $limit + 1;   -- limit default 100, max 1000
```
`next_cursor` = last key if `limit+1` rows returned, else null. This path reads
PG directly (list is not cached; the read cache is per-object).

---

## 8. Concurrency & CPU Discipline (`core/threadpool.py`)

```python
CPU_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="cpu")
async def run_cpu(fn, *a):                 # sha256 blocks, argon2 hash/verify
    return await asyncio.get_running_loop().run_in_executor(CPU_POOL, fn, *a)
```

- **sha256** over uploaded blocks and **argon2id** run in `CPU_POOL` (max 2) so
  the event loop never blocks both cores. On a 2C/4T CPU this keeps request
  admission responsive during a large hashing upload.
- **asyncpg pool:** `min_size=2, max_size=8`. The flusher shares this pool but
  uses a dedicated connection during its transaction.
- **uvicorn:** single worker, `--loop uvloop`, no gunicorn (RAM). Concurrency
  comes from asyncio, not processes.
- **Ollama:** `num_thread: 2` (leave headroom for the gateway).
- **Backpressure:** part-upload concurrency is naturally bounded by the token
  bucket (admission) + the 8 MB streaming buffer per request; ≥ 20 concurrent
  sessions (NFR5) verified by load test.

---

## 9. Cross-Cutting: Errors, Rate Limit, Write-Behind

### 9.1 Error envelope (`core/errors.py`)

```python
class AstronomaError(Exception):
    code: str; http_status: int; retry_after: int | None = None
    def __init__(self, message: str, retry_after: int | None = None): ...

# registry
UNAUTHENTICATED   = (401, "UNAUTHENTICATED")
PERMISSION_DENIED = (403, "PERMISSION_DENIED")
NOT_FOUND         = (404, "NOT_FOUND")
CONFLICT          = (409, "CONFLICT")
PAYLOAD_TOO_LARGE = (413, "PAYLOAD_TOO_LARGE")
CHECKSUM_MISMATCH = (422, "CHECKSUM_MISMATCH")
RATE_LIMITED      = (429, "RATE_LIMITED")      # + retry_after
STORAGE_FULL      = (507, "STORAGE_FULL")
UPSTREAM_UNAVAILABLE = (503, "UPSTREAM_UNAVAILABLE")  # + retry_after
```

Rendered by `middleware/errors.py`:
```json
{ "error": { "code": "RATE_LIMITED",
             "message": "rate limit exceeded",
             "request_id": "01J...",
             "retry_after": 2 } }
```
`retry_after` also set as the `Retry-After` header for 429/503.

### 9.2 Token bucket (`app/middleware/ratelimit.py`)

Loaded once via `SCRIPT LOAD`; called with `EVALSHA`. Full script:

```lua
-- token_bucket.lua
-- KEYS[1] = rl:{principal_id}
-- ARGV[1] = now_ms   ARGV[2] = capacity(5)   ARGV[3] = refill_per_s(1.0)
local key   = KEYS[1]
local now   = tonumber(ARGV[1])
local cap   = tonumber(ARGV[2])
local rate  = tonumber(ARGV[3])
local data  = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts     = tonumber(data[2])
if tokens == nil then tokens = cap; ts = now end
local elapsed = (now - ts) / 1000.0
tokens = math.min(cap, tokens + elapsed * rate)
if tokens >= 1.0 then
  tokens = tokens - 1.0
  redis.call('HSET', key, 'tokens', tokens, 'ts', now)
  redis.call('PEXPIRE', key, 60000)
  return {1, 0}
else
  local need = 1.0 - tokens
  local retry = math.ceil(need / rate)
  redis.call('HSET', key, 'tokens', tokens, 'ts', now)   -- persist decayed state
  redis.call('PEXPIRE', key, 60000)
  return {0, retry}
end
```

Middleware: on `{0, retry}` → raise `RATE_LIMITED(retry_after=retry)`. Health/
readiness/docs endpoints are exempt (no principal). **Correctness property**
(tested): with cap=5, rate=1/s, a burst of 6 identical-time requests → exactly 5
`{1,..}` then one `{0,1}`.

### 9.3 Write-behind bus (`writebehind/bus_redis.py`)

Every storage-metadata mutation is one atomic Redis `MULTI`:
```
MULTI
  HSET objcache:{bucket}:{key} <fields>      -- (or HDEL on delete)
  XADD wb:stream * op <op_name> id <op_id> payload <json> request_id <rid>
EXEC
```
`op_id` = ULID, unique per logical mutation. The op payload is self-contained
(everything the PG applier needs). Return 2xx to the client immediately after
`EXEC` (~1 ms).

**WB op registry (`writebehind/ops.py`)** — each op is an idempotent PG applier
keyed by `op_id`:

| op | PG effect (idempotent) |
|---|---|
| `object_put` | UPSERT objects (keyed by `org_id,bucket,key`); chunk refcount++ / old refcount--; bucket count adjust |
| `object_delete` | DELETE object (`org_id,bucket,key`); chunk refcount--; bucket count-- |
| `upload_session_create` | INSERT upload_sessions (audit, incl. `org_id`) ON CONFLICT DO NOTHING |
| `upload_session_terminal` | UPDATE upload_sessions status/terminal_at |
| `object_complete` | (same as object_put path; from multipart complete) |

Every payload carries `"org"` (0002) alongside `bucket`/`key` — it's read at
apply time by `put_object_tx`/`delete_object_tx`, not re-derived, following
the same "anything computed at enqueue time and needed for identity at apply
time must be threaded through the payload" rule that also applies to the
object `id` (§ id-stability note below).

`object_put`'s payload also carries the client-minted object `id` (not just
`org`/`bucket`/`key`): the handler mints one `id` up front for both the
immediate cached response and the eventual PG row, so a GET that lands after
`objcache`'s 300 s TTL expires still sees the same `id` the original PUT
returned — `put_object_tx` only generates a fresh `id` itself on a genuine
first insert with no id supplied; an overwrite always keeps the existing
row's `id` regardless.

Idempotency: an `applied_ops(op_id TEXT PRIMARY KEY, applied_at)` table records
every applied op inside the flush tx; the applier `INSERT ... ON CONFLICT DO
NOTHING` and skips already-applied ops. This makes replay after a crash exactly
-once in effect.

> **Note on complete():** the multipart `complete()` (§7.2) does its PG work
> **synchronously** inside the request (it must verify + return the object). It
> is *not* write-behind — only lightweight metadata cache mutations
> (simple-PUT, delete) go through the async bus. This keeps the ≤4 s window
> about cache→PG lag for high-frequency small ops, while the durable multipart
> path commits before responding.

### 9.4 Flusher (`writebehind/flusher.py`)

```python
GROUP = "pg"; CONSUMER = "flusher-1"
# ensure group at startup:  XGROUP CREATE wb:stream pg 0 MKSTREAM
async def loop():
    while running:
        msgs = await redis.xreadgroup(GROUP, CONSUMER, {"wb:stream": ">"},
                                      count=cfg.wb_flush_max_batch,
                                      block=int(cfg.wb_flush_interval_s*1000))
        if not msgs: continue
        entries = msgs[0][1]                       # [(id, {fields}), ...]
        async with pool.acquire() as con, con.transaction():
            for msg_id, fields in entries:
                op = OPS[fields["op"]]
                await op.apply(con, fields)         # ON CONFLICT DO NOTHING on op_id
        await redis.xack("wb:stream", GROUP, *[i for i,_ in entries])
        await redis.xtrim("wb:stream", minid=entries[-1][0])   # trim acked prefix
    # metrics each cycle: wb_flush_batch_size, wb_flush_failures_total
```

- **Batching:** up to 500 ops or 2 s, whichever first → one PG transaction →
  `XACK` → `XTRIM`. Ordering within `wb:stream` is preserved (single stream,
  single consumer).
- **PG down:** the transaction raises; entries stay **unacked** (pending). The
  loop retries with exponential backoff. `wb:stream` grows (bounded by Redis
  `maxmemory`; `noeviction` ⇒ new writes 503 once full — loud, not silent).
- **Lag exposure:** `wb_stream_lag` = `XLEN` − delivered, and oldest-pending age
  via `XINFO STREAM`. `/readyz` flips to 503 at lag > 5000 or oldest > 60 s.

### 9.5 Crash recovery (`writebehind/recovery.py`)

On boot, **before** `/readyz` returns 200:
```
XGROUP CREATE wb:stream pg 0 MKSTREAM   (idempotent, ignore BUSYGROUP)
loop:
  claimed = XAUTOCLAIM wb:stream pg flusher-1 0 0   -- reclaim orphaned pending
  apply claimed in a PG tx (idempotent via applied_ops) → XACK
  until no pending remain
mark wb_drained = True
```
Only after the pending backlog drains does readiness go green (NFR10:
boot-to-ready < 60 s including this drain). This guarantees no acked-but-unapplied
op is lost across a restart.

---

## 10. AI Module

### 10.1 Model map (`ai/service.py`)
```python
MODEL_MAP = {"fast": "qwen2.5:0.5b", "smart": "llama3.2:1b"}
DEFAULT = "smart"
```
`GET /ai/models` → `{"models":[{"alias":"fast","backend":"qwen2.5:0.5b",
"available":true}, ...]}` (availability from Ollama `/api/tags`).

### 10.2 Streaming relay (`POST /ai/generate`)
```python
# admission: charge 1 token via the same bucket path (429 if empty)
model = MODEL_MAP.get(body.model, MODEL_MAP[DEFAULT])
async def gen():
    async with httpx.AsyncClient(timeout=None) as c:
        async with c.stream("POST", f"{ollama}/api/generate",
                             json={"model": model, "prompt": body.prompt,
                                   "stream": True, "options": body.options or {}}) as r:
            if r.status_code != 200:
                raise UPSTREAM_UNAVAILABLE(retry_after=5)
            async for line in r.aiter_lines():
                tok = json.loads(line)
                yield sse("data", {"token": tok["response"]})
                if tok.get("done"):
                    yield sse("done", {"usage": {...}, "duration_ms": ...})
return EventSourceResponse(gen())     # sse-starlette
```
**Client disconnect** (`await request.is_disconnected()` / generator
`GeneratorExit`) → the `httpx` stream context exits → the upstream Ollama request
is cancelled → **no orphaned inference** (protects the 2-core budget). Ollama
`UPSTREAM_UNAVAILABLE` (down/timeout) → 503 + `Retry-After: 5`.

---

## 11. Observability (`observability/`)

### 11.1 Health probes
- `GET /healthz` → 200 iff the process is up (no dependency checks). Liveness.
- `GET /readyz` → 200 iff: PG `SELECT 1` ok **and** Redis `PING` ok **and**
  `wb_drained` **and** `wb_stream_lag < 5000` **and** oldest-pending age < 60 s.
  Any false → 503 with a `{checks:{...}}` body naming the failed gate.

### 11.2 Metrics (`/metrics`, prometheus_client)
```
astronoma_requests_total{path,method,code}         Counter
astronoma_request_duration_seconds{path}           Histogram (buckets .005..2)
rate_limit_rejections_total{principal_kind}        Counter
wb_stream_lag                                       Gauge
wb_flush_batch_size                                 Histogram
wb_flush_failures_total                             Counter
upload_sessions_active                              Gauge
chunk_gc_deleted_total                              Counter
disk_used_ratio                                     Gauge
ollama_tokens_per_second                            Gauge
```
`/metrics` binds the same Tailscale-only interface. `make top` curls and
pretty-prints.

### 11.3 Logging
structlog JSON to stdout → journald. Bound context per request:
`{ts, level, request_id, principal_id?, path, method, code, dur_ms, module}`.
Never logs secrets, JWTs, HMAC signatures, object payloads, or prompts.

---

## 12. Startup / Lifespan Sequence (`app/main.py`)

```
lifespan startup:
  1. Settings.load()                     # fail-closed: BIND_HOST==tailscale ip, secrets ok
  2. db.pool = create_pool(min=2,max=8)
  3. alembic upgrade head                # advisory-locked (LOCK_MIGRATE)
  4. redis = create_redis()
  5. load Lua scripts → SHAs (token_bucket, accept_part, complete)
  6. seed permissions + system roles (idempotent upsert)
  7. XGROUP CREATE wb:stream pg 0 MKSTREAM (idempotent)
  8. recovery.replay_pending()           # XAUTOCLAIM drain → wb_drained=True
  9. start background tasks: flusher, idle_sweeper, gc_periodic, disk_watermark_refresh
 10. uvicorn binds Settings.bind_host    # ONLY tailscale0
  → /readyz can now go green
lifespan shutdown:
  - stop accepting; flush wb:stream to empty (best-effort within grace);
    cancel background tasks; close redis + pool.
```

---

## 13. Request/Response Schemas (representative, pydantic v2)

[`docs/endpoints.md`](endpoints.md) has the exhaustive per-endpoint version
of this section (every route, not a representative sample), cross-referenced
against the actual `*/schemas.py` files.

```python
# ── orgs (0002; owner-only) ──
class CreateOrgReq(BaseModel):
    slug: constr(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$"); display_name: str
class PatchOrgReq(BaseModel):
    disabled: bool | None = None
class OrgOut(BaseModel):
    slug: str; display_name: str; disabled: bool; created_at: datetime

# ── auth (0002: signup removed — no public path to a principal) ──
class CreatePrincipalReq(BaseModel):                # POST /orgs/{org}/iam/principals
    email: EmailStr; password: SecretStr; display_name: str; key_name: str = "default"
class PrincipalCreated(BaseModel):
    principal: PrincipalOut
    api_key: ApiKeyCreated            # {id, name, secret}  ← secret shown once
class LoginResp(BaseModel):
    access_token: str; refresh_token: str; expires_in: int = 1800

# ── keys ──
class CreateKeyReq(BaseModel): name: str
class ApiKeyCreated(BaseModel): id: str; name: str; secret: str  # once
class ApiKeyOut(BaseModel): id: str; name: str; status: str; created_at: datetime; last_used_at: datetime | None

# ── roles / bindings ──
class CreateRoleReq(BaseModel):
    name: str; description: str = ""; permissions: set[str]
    @field_validator("permissions")
    def known(cls, v): assert v <= PERMISSION_CATALOG; return v
class CreateBindingReq(BaseModel):
    principal_id: str; role_id: str
    scope_type: Literal["global","bucket"]; scope_bucket: str | None = None

# ── storage (org comes from the URL path, not the body — see §8) ──
class CreateBucketReq(BaseModel):
    name: constr(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
class BucketOut(BaseModel):
    org: str; name: str; owner_id: str; created_at: datetime; object_count: int
class CreateUploadReq(BaseModel):
    bucket: str; key: str; size: conint(gt=0)
    content_type: str = "application/octet-stream"
    chunk_size: conint(gt=0) = 8*1024*1024
class UploadCreated(BaseModel):
    upload_id: str; parts_total: int; chunk_size: int; expires_at: datetime
class UploadManifest(BaseModel):
    status: str; parts_total: int
    parts_received: list[int]; parts_missing: list[int]; expires_at: datetime
class ObjectOut(BaseModel):
    id: str; org: str; bucket: str; key: str; size_bytes: int
    content_type: str; whole_sha256: str; created_at: datetime

# ── ai ──
class GenerateReq(BaseModel):
    prompt: str; model: Literal["fast","smart"] = "smart"
    options: dict[str, Any] | None = None
```

Part upload uses raw body + `X-Part-Sha256` header (not JSON). GET object streams
bytes. All 4xx/5xx use the §9.1 envelope.

---

## 14. Testing Hooks (maps to HLD §11)

| Target | Concrete test |
|---|---|
| token bucket | property: `refill` monotone in elapsed; burst 5-then-429; `retry_after = ceil((1-tokens)/rate)` exact |
| HMAC | golden `string_to_sign` vectors; skew ±301 s → 401; nonce reuse → 401 |
| perm resolution | `resolve_permissions` union; global vs bucket scope matrix; disabled short-circuit; owner bypasses everything with no grants at all; owner still denied when disabled |
| org isolation (0002) | cross-org principal/role/binding access denied at the service layer even when the URL-level org gate is somehow satisfied; bucket-scoped binding to another org's bucket rejected; custom role name collision allowed across two different orgs but not within one; principal creation/login rejected against an unknown or disabled org; owner reaches every org's routes |
| bootstrap CLI (0002) | `create_owner_principal` end-to-end: `is_owner`/`org_id is None`, returned key secret authenticates via real HMAC, resulting permissions bypass everything |
| refresh rotation | issue→refresh→reuse-old → chain revoked; expired → 401 |
| chunk store | `put` dedupe (2nd is no-op); wrong sha → 422 + tmp cleaned; fsync+rename crash sim |
| session Lua | part on non-PENDING → NOT_PENDING; same-sha re-PUT DUP_OK; diff-sha CONFLICT; complete one-shot |
| write-behind | mutate → kill flusher → restart → `applied_ops` shows exactly-once, PG converged |
| GC | refcount==0 deleted; row-before-file order; file-orphan grace; advisory-lock mutual exclusion |
| e2e flagship | 2 GB upload, `docker kill` gateway mid-part, restart, resume, complete, byte-compare |
| crash window | `kill -9` Redis post-ACK → loss ≤ 4 s, never a corrupt object (absent only) |
| failure inject | PG down → stream grows + /readyz flips; Ollama down → 503+Retry-After; tmpfs full → 507 |

Testcontainers spins ephemeral PG + Redis; e2e runs on the laptop's self-hosted
runner.

---

## 15. Open Items / Decisions Deferred to Build

1. **API-key secret at rest** (§6 note): confirm AES-GCM-encrypted secret vs
   pure-hash + accept that HMAC needs recoverable secret. **Recommend:**
   encrypted-at-rest, documented exception to "hashes only."
2. **Whole-object sha** for multipart: Merkle-of-part-shas (chosen, cheap) vs
   full re-hash on complete (expensive on 2 cores for 2 GB). v1 = Merkle tag;
   `make verify-store` does a full re-hash offline for DR spot checks.
3. **objcache invalidation on WB apply**: the applier updates PG; the cache was
   already written at enqueue. On WB failure + retry, cache and PG can briefly
   diverge only if the op is later dropped — impossible under noeviction +
   replay, so cache stays authoritative for reads within the window (documented).
4. **Range requests** across chunk boundaries: v1 supports single range; multi
   -range 200-with-full-body fallback.
```

Any of these can be locked during M1.

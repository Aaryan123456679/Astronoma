# Astronoma

A single-node, multi-tenant personal cloud platform: S3-style resumable
object storage, GCP-style IAM with user-composable custom roles, token-bucket
rate limiting, write-behind caching, and streaming local AI inference — all
on one machine, reachable only over Tailscale.

**Multi-tenancy model:** one instance hosts many **organizations**, each with
its own bucket namespace, principals, and custom roles. Org creation and
principal creation are both admin-controlled (no public signup) — an
**owner** tier sits above every org, controlled by whoever runs the instance,
and can act on or disable anything across all orgs. Every storage and IAM
route is explicitly org-scoped in the URL: `/orgs/{org}/storage/...`,
`/orgs/{org}/iam/...`.

Full design docs: [`docs/HLD.md`](docs/HLD.md) (architecture, requirements,
alternatives considered), [`docs/LLD.md`](docs/LLD.md) (schema, algorithms,
every Lua script, package-level implementation contract), and
[`docs/endpoints.md`](docs/endpoints.md) (every API endpoint, what it's for,
who can call it, request/response shapes).

## What's here

| Capability | Where |
|---|---|
| Multi-tenancy: organizations, an instance-wide owner tier, per-org isolation | [`iam/orgs_router.py`](iam/orgs_router.py), [`app/deps.py`](app/deps.py) |
| Auth: admin-created principals (no public signup), JWT + HMAC-signed API keys, refresh-token rotation with theft detection | [`iam/`](iam) |
| Authorization: fixed permission catalog, per-org custom roles, global/bucket-scoped bindings | [`iam/`](iam) |
| Object storage: org-scoped buckets, simple PUT/GET, content-addressed chunk store, GC | [`storage/`](storage) |
| Resumable multipart uploads: idempotent parts, crash/resume, one-shot complete/abort | [`storage/`](storage) |
| Write-behind cache: Redis Streams → Postgres, crash recovery, exactly-once apply | [`writebehind/`](writebehind) |
| Per-principal rate limiting: token bucket in Lua, atomic in Redis | [`app/middleware/ratelimit.py`](app/middleware/ratelimit.py) |
| Streaming AI: SSE relay to Ollama, cancel-on-disconnect | [`ai/`](ai) |
| Observability: `/healthz`, `/readyz`, Prometheus `/metrics`, structured JSON logs | [`observability/`](observability) |

Every module above is wired together and integration-tested against real
Postgres/Redis (via testcontainers) — not mocked.

## Quickstart

Requires Docker, [`uv`](https://docs.astral.sh/uv/), and Python 3.12.

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # run twice,
```

Paste the two generated values into `.env` as `JWT_SECRET` and
`API_KEY_ENC_SECRET`. Then:

```bash
make deps      # uv sync
make dev       # starts postgres + redis in Docker
make run       # runs the gateway locally with --reload
```

`make run` applies Alembic migrations and seeds the permission catalog on
startup. The AI module expects an Ollama instance reachable at
`OLLAMA_URL` (defaults to `http://localhost:11434`) — either run one
natively on the host, or use `make up` for the fully containerized stack
(gateway + postgres + redis + ollama, via Docker Compose's `full` profile).

Verify it's up:

```bash
curl http://127.0.0.1:8000/healthz
curl http://127.0.0.1:8000/readyz    # 200 once PG/Redis/write-behind are all healthy
```

### Bootstrapping the owner

There's no public signup — the very first thing a fresh deployment needs is
an **owner** principal, created once via a CLI script (not reachable over
HTTP), analogous to `docker compose exec gateway python -m app.bootstrap_owner`
in a containerized deployment:

```bash
uv run python -m app.bootstrap_owner \
  --email you@example.com --password 'correct-horse-battery' --display-name 'You'
```

Prints the owner's principal id and a first API key secret **shown once**.
Everything else — creating orgs, creating principals inside them — flows
through the API afterward, authenticated as this owner.

### First request

```bash
# log in as the owner
curl -X POST http://127.0.0.1:8000/iam/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"correct-horse-battery"}'
# -> {"access_token": ..., "refresh_token": ...}

# create an org (owner-only)
curl -X POST http://127.0.0.1:8000/orgs \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' -d '{"slug":"acme","display_name":"Acme"}'

# create a principal inside it (owner or an org admin — no public signup)
curl -X POST http://127.0.0.1:8000/orgs/acme/iam/principals \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"email":"user@acme.com","password":"correct-horse-battery","display_name":"Acme User"}'
# -> principal (starts as viewer within acme) + API key secret, shown once

# that principal logs in and uses storage, scoped to its own org
curl -X POST http://127.0.0.1:8000/iam/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"user@acme.com","password":"correct-horse-battery"}'

curl -X POST http://127.0.0.1:8000/orgs/acme/storage/buckets \
  -H "Authorization: Bearer $USER_ACCESS_TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"photos"}'

curl -X PUT http://127.0.0.1:8000/orgs/acme/storage/buckets/photos/objects/hello.txt \
  -H "Authorization: Bearer $USER_ACCESS_TOKEN" --data-binary 'hello astronoma'

curl http://127.0.0.1:8000/orgs/acme/storage/buckets/photos/objects/hello.txt \
  -H "Authorization: Bearer $USER_ACCESS_TOKEN"
```

A principal from a different org gets `403` on any of `acme`'s routes, even
holding the exact same permission grants — org membership is checked before
the permission itself. The owner can reach any org's routes.

Interactive API docs are at `/docs` once the gateway is running.

## Project layout

```
app/            FastAPI wiring: config, middleware, composition root, lifespan
core/           Framework-free primitives: errors, ULIDs, crypto, threadpool
db/             asyncpg pool, advisory locks, Alembic migrations
iam/            Principals, API keys, roles, bindings, permission resolution
storage/        Buckets, objects, chunk store, multipart sessions, GC
writebehind/    Redis Streams bus → Postgres flusher, crash recovery
ai/             Ollama client, SSE streaming, model alias map
observability/  /healthz, /readyz, /metrics
tests/          unit/ (pure Python) + integration/ (testcontainers)
docs/           HLD.md, LLD.md
```

Each domain module (`iam`, `storage`, `ai`) follows the same shape:
`ports.py` (Protocols the service depends on) → `service.py` (business
logic, framework-free) → `repo_pg.py` / Redis adapters (concrete
implementations) → `router.py` (FastAPI endpoints). Services never import
concrete adapters directly — enforced by `import-linter` (`make lint`).

## Common commands

```bash
make dev            # start postgres + redis for local dev
make run             # run the gateway with --reload
make migrate         # apply Alembic migrations manually
make test            # run the full test suite (spins up testcontainers)
make lint             # ruff + import-linter (architecture boundaries)
make typecheck        # mypy --strict
make top              # curl /metrics, pretty-printed
make gc-now           # run the chunk GC sweep once, standalone
make verify-store     # re-hash every chunk on disk against its own content
                       # address; catches corruption/missing chunks (add
                       # --sample N to check a random subset instead of all)
make up               # full containerized stack (gateway+pg+redis+ollama)
make down             # stop the containerized stack
```

## Testing

```bash
make test
```

Runs 87 tests: pure-Python unit tests (HMAC vectors, permission-union
logic, ULIDs, AES-GCM roundtrips, bind-guard/container-detection) plus
integration tests that spin up real Postgres and Redis containers via
`testcontainers` and exercise the actual service layer — owner
bootstrap→org creation→admin-created-principal→login→refresh-rotation-
with-reuse-detection, cross-org isolation and owner bypass across IAM and
storage, bucket-scoped custom roles scoped per-org, the token bucket's
burst/refill/concurrency properties, a full multipart upload with
simulated crash + resume + byte-compared download, GC reclaiming only
zero-refcount chunks, and a simulated flusher crash whose pending
write-behind op is correctly reclaimed and applied exactly once on
recovery.

## Configuration

All settings are environment variables (see `.env.example` for the full
list with defaults). A few worth knowing about:

- `ASTRONOMA_ENV=dev` skips the bind guard entirely and defaults
  `BIND_HOST` to `127.0.0.1`. Under `ASTRONOMA_ENV=prod`, `BIND_GUARD`
  (default `host`) picks how exposure is enforced — every mode has a
  refusal condition, none of them fall through to "just boot":
  - `host` — bare metal: requires `tailscale` on `PATH` and refuses to
    boot unless `BIND_HOST` matches `tailscale ip -4`.
  - `container` — containerized (what `docker-compose.yml`'s `gateway`
    service sets): there's no tailscale binary or tailnet interface
    inside the container to check, so this mode binds `0.0.0.0` instead
    and relies on the *host-side* compose port mapping
    (`"${BIND_HOST}:8000:8000"`, bound to the tailnet IP) to actually
    restrict exposure. It refuses to boot if the process isn't verifiably
    inside a container (`/.dockerenv` or a docker/containerd marker in
    `/proc/1/cgroup`), so it can't be used to accidentally weaken a
    bare-metal deployment.
  - `off` — no bind enforcement at all. Dev-only: refuses to boot if
    `ASTRONOMA_ENV=prod`.
- `RL_CAPACITY` / `RL_REFILL` control the per-principal token bucket
  (default: burst of 5, refill 1/s).
- `PUBLIC_BUCKETS` (default empty) lists buckets anyone may read at
  `/public/<org>/<bucket>/<key>`, as `<org>/<bucket>`, comma-separated.
- `DISK_WATERMARK` (default `0.80`) is the disk-usage ratio above which
  writes start returning `507 STORAGE_FULL`. On macOS/APFS, `statvfs`
  reports usage very differently from `df` because of purgeable/snapshot
  space — if local writes 507 unexpectedly on a Mac, that's why; it
  doesn't happen on the Linux (ext4/xfs) target deployment.
- `AI_MODEL_FAST` / `AI_MODEL_SMART` map the `fast`/`smart` aliases in
  `/ai/generate` to actual Ollama model tags (defaults: `qwen2.5:0.5b` /
  `llama3.2:1b`). Override to whatever's already pulled locally.

## Deployment

Target: a single Ubuntu 24.04 host (originally sized for an Intel i7-5600U
laptop, 8 GB RAM), reachable only via Tailscale. `docker-compose.yml`
defines the full stack; `Dockerfile` builds the gateway image. See
`docs/HLD.md` §12 for the systemd unit, backup strategy, and DR runbook,
and `docs/LLD.md` for the exact boot sequence (migrations under an
advisory lock, write-behind recovery replay, then `/readyz` goes green).

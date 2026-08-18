"""init: full v1 schema (principals, iam, storage, write-behind audit)

Revision ID: 0001
Revises:
Create Date: 2026-08-18
"""

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
        BEGIN
          NEW.updated_at = now();
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        """
    )

    # ── principals ────────────────────────────────────────────────
    op.execute(
        """
        CREATE TABLE principals (
          id            TEXT PRIMARY KEY,
          kind          TEXT NOT NULL CHECK (kind IN ('user','service_account')),
          email         TEXT UNIQUE,
          display_name  TEXT NOT NULL,
          password_hash TEXT,
          disabled      BOOLEAN NOT NULL DEFAULT FALSE,
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
          updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        """
    )
    op.execute(
        "CREATE TRIGGER trg_principals_updated BEFORE UPDATE ON principals "
        "FOR EACH ROW EXECUTE FUNCTION set_updated_at();"
    )

    # ── api_keys ──────────────────────────────────────────────────
    op.execute(
        """
        CREATE TABLE api_keys (
          id                TEXT PRIMARY KEY,
          principal_id      TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
          name              TEXT NOT NULL,
          secret_enc        BYTEA NOT NULL,
          status            TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','REVOKED')),
          created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
          revoked_at        TIMESTAMPTZ,
          last_used_at      TIMESTAMPTZ,
          UNIQUE (principal_id, name)
        );
        """
    )
    op.execute("CREATE INDEX idx_api_keys_principal ON api_keys(principal_id);")

    # ── refresh_tokens ────────────────────────────────────────────
    op.execute(
        """
        CREATE TABLE refresh_tokens (
          id            TEXT PRIMARY KEY,
          principal_id  TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
          token_hash    TEXT NOT NULL UNIQUE,
          rotated_from  TEXT REFERENCES refresh_tokens(id),
          chain_id      TEXT NOT NULL,
          status        TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','ROTATED','REVOKED')),
          expires_at    TIMESTAMPTZ NOT NULL,
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        """
    )
    op.execute("CREATE INDEX idx_refresh_chain ON refresh_tokens(chain_id);")

    # ── permission catalog ───────────────────────────────────────
    op.execute(
        """
        CREATE TABLE permissions (
          name          TEXT PRIMARY KEY,
          description   TEXT NOT NULL
        );
        """
    )

    # ── roles ─────────────────────────────────────────────────────
    op.execute(
        """
        CREATE TABLE roles (
          id            TEXT PRIMARY KEY,
          name          TEXT NOT NULL UNIQUE,
          description   TEXT NOT NULL DEFAULT '',
          is_system     BOOLEAN NOT NULL DEFAULT FALSE,
          created_by    TEXT REFERENCES principals(id),
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
          updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        """
    )
    op.execute(
        "CREATE TRIGGER trg_roles_updated BEFORE UPDATE ON roles "
        "FOR EACH ROW EXECUTE FUNCTION set_updated_at();"
    )

    op.execute(
        """
        CREATE TABLE role_permissions (
          role_id       TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
          permission    TEXT NOT NULL REFERENCES permissions(name),
          PRIMARY KEY (role_id, permission)
        );
        """
    )

    # ── role_bindings ────────────────────────────────────────────
    op.execute(
        """
        CREATE TABLE role_bindings (
          id            TEXT PRIMARY KEY,
          principal_id  TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
          role_id       TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
          scope_type    TEXT NOT NULL CHECK (scope_type IN ('global','bucket')),
          scope_bucket  TEXT,
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
          CHECK ((scope_type = 'bucket') = (scope_bucket IS NOT NULL)),
          UNIQUE (principal_id, role_id, scope_type, scope_bucket)
        );
        """
    )
    op.execute("CREATE INDEX idx_bindings_principal ON role_bindings(principal_id);")

    # ── buckets ──────────────────────────────────────────────────
    op.execute(
        """
        CREATE TABLE buckets (
          name          TEXT PRIMARY KEY,
          owner_id      TEXT NOT NULL REFERENCES principals(id),
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
          object_count  BIGINT NOT NULL DEFAULT 0
        );
        """
    )

    # ── chunks ───────────────────────────────────────────────────
    op.execute(
        """
        CREATE TABLE chunks (
          sha256        TEXT PRIMARY KEY,
          size_bytes    BIGINT NOT NULL,
          refcount      BIGINT NOT NULL DEFAULT 0 CHECK (refcount >= 0),
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        """
    )
    op.execute(
        "CREATE INDEX idx_chunks_zero_ref ON chunks(sha256) WHERE refcount = 0;"
    )

    # ── objects ──────────────────────────────────────────────────
    op.execute(
        """
        CREATE TABLE objects (
          id            TEXT PRIMARY KEY,
          bucket        TEXT NOT NULL REFERENCES buckets(name) ON DELETE RESTRICT,
          key           TEXT NOT NULL,
          size_bytes    BIGINT NOT NULL,
          content_type  TEXT NOT NULL DEFAULT 'application/octet-stream',
          whole_sha256  TEXT NOT NULL,
          manifest      JSONB NOT NULL,
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
          updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
          UNIQUE (bucket, key)
        );
        """
    )
    op.execute("CREATE INDEX idx_objects_list ON objects(bucket, key);")
    op.execute(
        "CREATE TRIGGER trg_objects_updated BEFORE UPDATE ON objects "
        "FOR EACH ROW EXECUTE FUNCTION set_updated_at();"
    )

    # ── upload_sessions (audit mirror of Redis truth) ──────────────
    op.execute(
        """
        CREATE TABLE upload_sessions (
          id            TEXT PRIMARY KEY,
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
        """
    )

    # ── audit_log (flushed from audit:stream) ──────────────────────
    op.execute(
        """
        CREATE TABLE audit_log (
          id            TEXT PRIMARY KEY,
          ts            TIMESTAMPTZ NOT NULL,
          principal_id  TEXT,
          action        TEXT NOT NULL,
          target        TEXT,
          request_id    TEXT,
          detail        JSONB
        );
        """
    )

    # ── applied_ops (write-behind exactly-once ledger, LLD §9.3) ───
    op.execute(
        """
        CREATE TABLE applied_ops (
          op_id         TEXT PRIMARY KEY,
          applied_at    TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS applied_ops;")
    op.execute("DROP TABLE IF EXISTS audit_log;")
    op.execute("DROP TABLE IF EXISTS upload_sessions;")
    op.execute("DROP TABLE IF EXISTS objects;")
    op.execute("DROP TABLE IF EXISTS chunks;")
    op.execute("DROP TABLE IF EXISTS buckets;")
    op.execute("DROP TABLE IF EXISTS role_bindings;")
    op.execute("DROP TABLE IF EXISTS role_permissions;")
    op.execute("DROP TABLE IF EXISTS roles;")
    op.execute("DROP TABLE IF EXISTS permissions;")
    op.execute("DROP TABLE IF EXISTS refresh_tokens;")
    op.execute("DROP TABLE IF EXISTS api_keys;")
    op.execute("DROP TABLE IF EXISTS principals;")
    op.execute("DROP FUNCTION IF EXISTS set_updated_at();")

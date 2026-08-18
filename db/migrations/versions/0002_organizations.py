"""organizations: multi-tenancy, owner tier, per-org custom roles

Astronoma is not deployed anywhere with real data yet, so this migration
drops and recreates buckets/objects/upload_sessions to get a composite
(org_id, name) bucket key rather than attempting an in-place composite-PK
ALTER. If this is ever run against a real deployment, back up first.

Revision ID: 0002
Revises: 0001
Create Date: 2026-08-19
"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ── organizations ────────────────────────────────────────────
    op.execute(
        """
        CREATE TABLE organizations (
          slug          TEXT PRIMARY KEY,
          display_name  TEXT NOT NULL,
          disabled      BOOLEAN NOT NULL DEFAULT FALSE,
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
          updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        """
    )
    op.execute(
        "CREATE TRIGGER trg_organizations_updated BEFORE UPDATE ON organizations "
        "FOR EACH ROW EXECUTE FUNCTION set_updated_at();"
    )

    # ── principals: org membership + owner tier ────────────────────
    op.execute(
        """
        ALTER TABLE principals
          ADD COLUMN org_id   TEXT REFERENCES organizations(slug),
          ADD COLUMN is_owner BOOLEAN NOT NULL DEFAULT FALSE,
          ADD CONSTRAINT chk_owner_org CHECK (is_owner = (org_id IS NULL));
        """
    )
    op.execute("CREATE INDEX idx_principals_org ON principals(org_id);")

    # ── roles: system roles stay global (org_id NULL); custom roles
    #    are scoped per-org and only unique within their org ──────
    op.execute(
        """
        ALTER TABLE roles
          ADD COLUMN org_id TEXT REFERENCES organizations(slug),
          ADD CONSTRAINT chk_role_org CHECK (is_system = (org_id IS NULL));
        """
    )
    op.execute("ALTER TABLE roles DROP CONSTRAINT roles_name_key;")
    op.execute(
        "CREATE UNIQUE INDEX idx_roles_system_name ON roles(name) WHERE is_system;"
    )
    op.execute(
        "CREATE UNIQUE INDEX idx_roles_org_name ON roles(org_id, name) WHERE NOT is_system;"
    )

    # ── buckets/objects/upload_sessions: composite (org, name) key ─
    op.execute("DROP TABLE objects;")
    op.execute("DROP TABLE upload_sessions;")
    op.execute("DROP TABLE buckets;")

    op.execute(
        """
        CREATE TABLE buckets (
          org_id        TEXT NOT NULL REFERENCES organizations(slug),
          name          TEXT NOT NULL,
          owner_id      TEXT NOT NULL REFERENCES principals(id),
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
          object_count  BIGINT NOT NULL DEFAULT 0,
          PRIMARY KEY (org_id, name)
        );
        """
    )

    op.execute(
        """
        CREATE TABLE objects (
          id            TEXT PRIMARY KEY,
          org_id        TEXT NOT NULL,
          bucket        TEXT NOT NULL,
          key           TEXT NOT NULL,
          size_bytes    BIGINT NOT NULL,
          content_type  TEXT NOT NULL DEFAULT 'application/octet-stream',
          whole_sha256  TEXT NOT NULL,
          manifest      JSONB NOT NULL,
          created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
          updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
          UNIQUE (org_id, bucket, key),
          FOREIGN KEY (org_id, bucket) REFERENCES buckets(org_id, name) ON DELETE RESTRICT
        );
        """
    )
    op.execute("CREATE INDEX idx_objects_list ON objects(org_id, bucket, key);")
    op.execute(
        "CREATE TRIGGER trg_objects_updated BEFORE UPDATE ON objects "
        "FOR EACH ROW EXECUTE FUNCTION set_updated_at();"
    )

    op.execute(
        """
        CREATE TABLE upload_sessions (
          id            TEXT PRIMARY KEY,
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
        """
    )

    # ── audit_log: org attribution (nullable — owner-level actions
    #    may not have one) ─────────────────────────────────────────
    op.execute("ALTER TABLE audit_log ADD COLUMN org_id TEXT;")


def downgrade() -> None:
    op.execute("ALTER TABLE audit_log DROP COLUMN org_id;")
    op.execute("DROP TABLE upload_sessions;")
    op.execute("DROP TABLE objects;")
    op.execute("DROP TABLE buckets;")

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

    op.execute("DROP INDEX idx_roles_org_name;")
    op.execute("DROP INDEX idx_roles_system_name;")
    op.execute("ALTER TABLE roles ADD CONSTRAINT roles_name_key UNIQUE (name);")
    op.execute("ALTER TABLE roles DROP CONSTRAINT chk_role_org;")
    op.execute("ALTER TABLE roles DROP COLUMN org_id;")

    op.execute("DROP INDEX idx_principals_org;")
    op.execute("ALTER TABLE principals DROP CONSTRAINT chk_owner_org;")
    op.execute("ALTER TABLE principals DROP COLUMN is_owner;")
    op.execute("ALTER TABLE principals DROP COLUMN org_id;")

    op.execute("DROP TABLE organizations;")

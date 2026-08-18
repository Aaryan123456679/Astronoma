PERMISSION_CATALOG: dict[str, str] = {
    # iam
    "iam.principals.read": "Read principal records",
    "iam.principals.create": "Create principals within an org",
    "iam.principals.manage": "Enable/disable principals",
    "iam.keys.manage": "Create, list, and revoke API keys",
    "iam.roles.read": "Read the permission catalog and roles",
    "iam.roles.manage": "Create, update, and delete custom roles",
    "iam.bindings.manage": "Create and delete role bindings",
    # storage
    "storage.buckets.create": "Create buckets",
    "storage.buckets.list": "List buckets",
    "storage.buckets.delete": "Delete (empty) buckets",
    "storage.objects.write": "Write (PUT) objects",
    "storage.objects.get": "Read (GET) objects",
    "storage.objects.delete": "Delete objects",
    "storage.objects.list": "List objects in a bucket",
    "storage.uploads.create": "Create/manage multipart upload sessions",
    # ai
    "ai.generate": "Generate streamed AI completions",
    "ai.models.read": "List available AI models",
}

PERMISSION_NAMES: frozenset[str] = frozenset(PERMISSION_CATALOG)

_READ_LIST_PERMS = {
    p
    for p in PERMISSION_NAMES
    if p.endswith(".read") or p.endswith(".list")
} | {"storage.objects.get", "ai.models.read"}

_EDITOR_ADD_PERMS = {
    "storage.objects.write",
    "storage.objects.delete",
    "storage.uploads.create",
    "storage.buckets.create",
    "ai.generate",
}

# System role ids are fixed (not ULIDs) so seeding is idempotent and referable
# from code/tests without a lookup.
SYSTEM_ROLE_VIEWER = "sysrole_viewer"
SYSTEM_ROLE_EDITOR = "sysrole_editor"
SYSTEM_ROLE_ADMIN = "sysrole_admin"

SYSTEM_ROLES: dict[str, tuple[str, str, frozenset[str]]] = {
    # id -> (name, description, permissions)
    SYSTEM_ROLE_VIEWER: (
        "viewer",
        "Read-only access to everything.",
        frozenset(_READ_LIST_PERMS),
    ),
    SYSTEM_ROLE_EDITOR: (
        "editor",
        "Viewer plus the ability to write/delete objects and generate AI completions.",
        frozenset(_READ_LIST_PERMS | _EDITOR_ADD_PERMS),
    ),
    SYSTEM_ROLE_ADMIN: (
        "admin",
        "Full access to the entire permission catalog.",
        frozenset(PERMISSION_NAMES),
    ),
}

from iam.models import ResolvedPermissions
from iam.permissions import PERMISSION_CATALOG, PERMISSION_NAMES, SYSTEM_ROLES


def _perms(*, disabled=False, global_=(), buckets=None) -> ResolvedPermissions:
    return ResolvedPermissions(
        disabled=disabled, global_=frozenset(global_), buckets=buckets or {}
    )


def test_global_grant_allows_any_bucket():
    p = _perms(global_={"storage.objects.write"})
    assert p.allows("storage.objects.write")
    assert p.allows("storage.objects.write", bucket="photos")
    assert p.allows("storage.objects.write", bucket="anything-else")


def test_bucket_scoped_grant_is_scoped():
    p = _perms(buckets={"photos": frozenset({"storage.objects.write"})})
    assert p.allows("storage.objects.write", bucket="photos")
    assert not p.allows("storage.objects.write", bucket="videos")
    assert not p.allows("storage.objects.write")  # no bucket given, no global grant


def test_missing_permission_denied():
    p = _perms(global_={"storage.objects.get"})
    assert not p.allows("storage.objects.write")


def test_disabled_principal_denied_even_with_grants():
    p = _perms(disabled=True, global_={"storage.objects.write"})
    assert not p.allows("storage.objects.write")
    assert not p.allows("storage.objects.write", bucket="photos")


def test_union_of_global_and_multiple_bucket_scopes():
    p = _perms(
        global_={"storage.buckets.list"},
        buckets={
            "photos": frozenset({"storage.objects.write"}),
            "videos": frozenset({"storage.objects.delete"}),
        },
    )
    assert p.allows("storage.buckets.list", bucket="photos")  # global satisfies any bucket
    assert p.allows("storage.objects.write", bucket="photos")
    assert not p.allows("storage.objects.write", bucket="videos")
    assert p.allows("storage.objects.delete", bucket="videos")
    assert not p.allows("storage.objects.delete", bucket="photos")


def test_system_roles_only_reference_known_permissions():
    for _role_id, (_name, _desc, perms) in SYSTEM_ROLES.items():
        assert perms <= PERMISSION_NAMES


def test_admin_role_has_full_catalog():
    from iam.permissions import SYSTEM_ROLE_ADMIN

    _, _, perms = SYSTEM_ROLES[SYSTEM_ROLE_ADMIN]
    assert perms == PERMISSION_NAMES


def test_viewer_role_has_no_write_permissions():
    from iam.permissions import SYSTEM_ROLE_VIEWER

    _, _, perms = SYSTEM_ROLES[SYSTEM_ROLE_VIEWER]
    assert "storage.objects.write" not in perms
    assert "storage.objects.get" in perms


def test_permission_catalog_names_consistent():
    assert set(PERMISSION_CATALOG) == PERMISSION_NAMES

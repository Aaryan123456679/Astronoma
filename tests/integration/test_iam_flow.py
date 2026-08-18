import hashlib
import hmac

import pytest

from core.errors import Conflict, NotFound, PermissionDenied, Unauthenticated
from iam.permissions import SYSTEM_ROLE_ADMIN, SYSTEM_ROLE_VIEWER

pytestmark = pytest.mark.asyncio


async def _make_org(iam_service, slug: str = "acme"):
    return await iam_service.create_org(slug=slug, display_name=slug.title())


def _sign(secret: str, sts: str) -> str:
    return hmac.new(secret.encode(), sts.encode(), hashlib.sha256).hexdigest()


async def test_create_principal_login_and_permission_resolution(iam):
    auth, iam_service = iam
    await _make_org(iam_service)
    principal, key, secret = await auth.create_principal_in_org(
        org_id="acme", email="a@example.com", password="hunter22222", display_name="A"
    )
    assert principal.email == "a@example.com"
    assert principal.org_id == "acme"
    assert not principal.is_owner
    assert secret  # shown once, not empty
    assert key.principal_id == principal.id

    access, refresh = await auth.login(email="a@example.com", password="hunter22222")
    assert auth.verify_access_jwt(access) == principal.id
    assert refresh

    perms = await auth.get_permissions(principal.id)
    assert perms.org_id == "acme"
    assert not perms.is_owner
    assert perms.allows("storage.objects.get")  # viewer, granted by default
    assert not perms.allows("storage.objects.write")


async def test_create_principal_duplicate_email_conflicts(iam):
    auth, iam_service = iam
    await _make_org(iam_service)
    await auth.create_principal_in_org(
        org_id="acme", email="dup@example.com", password="hunter22222", display_name="A"
    )
    with pytest.raises(Conflict):
        await auth.create_principal_in_org(
            org_id="acme", email="dup@example.com", password="other", display_name="B"
        )


async def test_create_principal_in_unknown_org_rejected(iam):
    auth, _iam_service = iam
    with pytest.raises(NotFound):
        await auth.create_principal_in_org(
            org_id="no-such-org", email="x@example.com", password="hunter22222",
            display_name="X",
        )


async def test_create_principal_in_disabled_org_rejected(iam):
    auth, iam_service = iam
    await _make_org(iam_service)
    await iam_service.set_org_disabled("acme", True)
    with pytest.raises(Conflict):
        await auth.create_principal_in_org(
            org_id="acme", email="x@example.com", password="hunter22222", display_name="X",
        )


async def test_login_blocked_when_org_disabled(iam):
    auth, iam_service = iam
    await _make_org(iam_service)
    await auth.create_principal_in_org(
        org_id="acme", email="x@example.com", password="hunter22222", display_name="X",
    )
    await iam_service.set_org_disabled("acme", True)
    with pytest.raises(Unauthenticated):
        await auth.login(email="x@example.com", password="hunter22222")


async def test_login_wrong_password_rejected(iam):
    auth, iam_service = iam
    await _make_org(iam_service)
    await auth.create_principal_in_org(
        org_id="acme", email="b@example.com", password="hunter22222", display_name="B"
    )
    with pytest.raises(Unauthenticated):
        await auth.login(email="b@example.com", password="wrong-password")


async def test_login_unknown_email_rejected_same_as_wrong_password(iam):
    auth, _iam = iam
    with pytest.raises(Unauthenticated):
        await auth.login(email="nobody@example.com", password="whatever")


async def test_unknown_email_login_reuses_a_precomputed_dummy_hash(iam):
    """Regression test: the unknown-email timing-safety branch used to call
    hasher.hash("dummy") as a plain (synchronous) expression before handing
    it to the CPU pool, so the argon2 hash ran directly on the event loop —
    exactly on the path an enumeration attack would hammer. The fix
    precomputes the dummy hash once at construction; login() must reuse that
    exact value on every call rather than hashing anew each time (argon2's
    hash() also salts randomly, so seeing the same value twice is itself
    proof no fresh hash() call happened on this path)."""
    auth, _iam = iam
    assert auth._dummy_hash.startswith("$argon2")  # computed at __init__, not on first use

    before = auth._dummy_hash
    for email in ("nobody1@example.com", "nobody2@example.com"):
        with pytest.raises(Unauthenticated):
            await auth.login(email=email, password="whatever")
        assert auth._dummy_hash == before  # unchanged: never re-hashed per call


async def test_refresh_rotation_reuse_detection_revokes_chain(iam):
    auth, iam_service = iam
    await _make_org(iam_service)
    await auth.create_principal_in_org(
        org_id="acme", email="c@example.com", password="hunter22222", display_name="C"
    )
    _access, refresh1 = await auth.login(email="c@example.com", password="hunter22222")

    _access2, refresh2 = await auth.refresh(refresh1)
    assert refresh2 != refresh1

    # reusing the now-rotated refresh1 is theft signal -> revokes whole chain
    with pytest.raises(Unauthenticated):
        await auth.refresh(refresh1)

    # refresh2, though never itself reused, is now also dead (chain revoked)
    with pytest.raises(Unauthenticated):
        await auth.refresh(refresh2)


async def test_refresh_unknown_token_rejected(iam):
    auth, _iam = iam
    with pytest.raises(Unauthenticated):
        await auth.refresh("not-a-real-token")


async def test_api_key_revoke_is_write_through(iam):
    auth, iam_service = iam
    await _make_org(iam_service)
    principal, key, secret = await auth.create_principal_in_org(
        org_id="acme", email="d@example.com", password="hunter22222", display_name="D"
    )

    sts = f"GET\n/x\n{hashlib.sha256(b'').hexdigest()}\n2026-01-01T00:00:00Z\nn1"
    assert await auth.verify_hmac(key.id, _sign(secret, sts), sts) == principal.id

    await auth.revoke_key(key.id)

    sts2 = f"GET\n/x\n{hashlib.sha256(b'').hexdigest()}\n2026-01-01T00:00:00Z\nn2"
    with pytest.raises(Unauthenticated):
        await auth.verify_hmac(key.id, _sign(secret, sts2), sts2)


async def test_custom_role_and_bucket_scoped_binding(iam):
    auth, iam_service = iam
    await _make_org(iam_service)
    principal, _key, _secret = await auth.create_principal_in_org(
        org_id="acme", email="e@example.com", password="hunter22222", display_name="E"
    )

    role = await iam_service.create_role(
        org_id="acme", name="photo-uploader", description="",
        permissions={"storage.objects.write"}, created_by=principal.id,
    )
    await iam_service.create_binding(
        principal_id=principal.id, role_id=role.id,
        scope_type="bucket", scope_bucket="photos",
        caller_org_id="acme", caller_is_owner=False,
    )

    perms = await auth.get_permissions(principal.id)
    assert perms.allows("storage.objects.write", bucket="photos")
    assert not perms.allows("storage.objects.write", bucket="other-bucket")


async def test_role_create_rejects_unknown_permission(iam):
    _auth, iam_service = iam
    await _make_org(iam_service)
    with pytest.raises(Conflict):
        await iam_service.create_role(
            org_id="acme", name="bogus", description="",
            permissions={"not.a.real.permission"}, created_by="whoever",
        )


async def test_role_name_scoped_per_org_not_globally(iam):
    """Same custom role name is allowed in two different orgs — only a
    reserved system-role name or a same-org duplicate is rejected."""
    auth, iam_service = iam
    await _make_org(iam_service, "acme")
    await _make_org(iam_service, "beta")
    creator, _key, _secret = await auth.create_principal_in_org(
        org_id="acme", email="creator@example.com", password="hunter22222", display_name="C"
    )

    r1 = await iam_service.create_role(
        org_id="acme", name="uploader", description="",
        permissions={"storage.objects.write"}, created_by=creator.id,
    )
    r2 = await iam_service.create_role(
        org_id="beta", name="uploader", description="",
        permissions={"storage.objects.write"}, created_by=creator.id,
    )
    assert r1.id != r2.id

    with pytest.raises(Conflict):
        await iam_service.create_role(
            org_id="acme", name="uploader", description="",
            permissions=set(), created_by=creator.id,
        )
    with pytest.raises(Conflict):
        await iam_service.create_role(
            org_id="acme", name="admin", description="",
            permissions=set(), created_by=creator.id,
        )


async def test_system_role_is_immutable(iam):
    _auth, iam_service = iam
    await _make_org(iam_service)
    with pytest.raises(PermissionDenied):
        await iam_service.update_role(
            SYSTEM_ROLE_VIEWER, caller_org_id="acme", caller_is_owner=False, permissions=set()
        )


async def test_role_with_active_binding_cannot_be_deleted(iam):
    auth, iam_service = iam
    await _make_org(iam_service)
    principal, _key, _secret = await auth.create_principal_in_org(
        org_id="acme", email="f@example.com", password="hunter22222", display_name="F"
    )
    role = await iam_service.create_role(
        org_id="acme", name="temp-role", description="",
        permissions={"ai.generate"}, created_by=principal.id,
    )
    await iam_service.create_binding(
        principal_id=principal.id, role_id=role.id, scope_type="global", scope_bucket=None,
        caller_org_id="acme", caller_is_owner=False,
    )
    with pytest.raises(Conflict):
        await iam_service.delete_role(role.id, caller_org_id="acme", caller_is_owner=False)


async def test_disabling_principal_invalidates_cache_immediately(iam):
    auth, iam_service = iam
    await _make_org(iam_service)
    principal, _key, _secret = await auth.create_principal_in_org(
        org_id="acme", email="g@example.com", password="hunter22222", display_name="G"
    )
    perms_before = await auth.get_permissions(principal.id)
    assert not perms_before.disabled

    await iam_service.set_principal_disabled(
        principal.id, True, caller_org_id="acme", caller_is_owner=False
    )

    perms_after = await auth.get_permissions(principal.id)
    assert perms_after.disabled
    assert not perms_after.allows("storage.objects.get")


# ── owner tier ───────────────────────────────────────────────────────

async def test_owner_principal_has_no_org_and_bypasses_everything(iam):
    auth, _iam_service = iam
    owner, _key, _secret = await auth.create_owner_principal(
        email="owner@example.com", password="hunter22222", display_name="Owner"
    )
    assert owner.org_id is None
    assert owner.is_owner

    perms = await auth.get_permissions(owner.id)
    assert perms.is_owner
    assert perms.org_id is None
    assert perms.allows("storage.objects.write")  # no grant needed


async def test_owner_creation_grants_no_default_binding(iam):
    """Regression: owners must not get the viewer binding regular principal
    creation grants — the bypass in ResolvedPermissions.allows() makes any
    binding redundant, and an accidental one would be confusing to audit."""
    auth, iam_service = iam
    owner, _key, _secret = await auth.create_owner_principal(
        email="owner2@example.com", password="hunter22222", display_name="Owner2"
    )
    await _make_org(iam_service)
    bindings = await iam_service.list_bindings("acme")
    assert all(b.principal_id != owner.id for b in bindings)


# ── cross-org isolation (defense in depth beyond the router's org gate) ──

async def test_cross_org_get_principal_denied_but_owner_allowed(iam):
    auth, iam_service = iam
    await _make_org(iam_service, "acme")
    await _make_org(iam_service, "beta")
    p_beta, _key, _secret = await auth.create_principal_in_org(
        org_id="beta", email="beta-admin@example.com", password="hunter22222",
        display_name="Beta Admin",
    )

    with pytest.raises(PermissionDenied):
        await iam_service.get_principal(p_beta.id, caller_org_id="acme", caller_is_owner=False)

    got = await iam_service.get_principal(p_beta.id, caller_org_id="acme", caller_is_owner=True)
    assert got.id == p_beta.id


async def test_cross_org_role_access_denied_system_role_always_visible(iam):
    auth, iam_service = iam
    await _make_org(iam_service, "acme")
    await _make_org(iam_service, "beta")
    creator, _key, _secret = await auth.create_principal_in_org(
        org_id="beta", email="creator2@example.com", password="hunter22222", display_name="C"
    )
    beta_role = await iam_service.create_role(
        org_id="beta", name="beta-only", description="",
        permissions={"storage.objects.write"}, created_by=creator.id,
    )

    with pytest.raises(PermissionDenied):
        await iam_service.get_role(beta_role.id, caller_org_id="acme", caller_is_owner=False)

    # system roles remain visible from any org
    role, _perms = await iam_service.get_role(
        SYSTEM_ROLE_VIEWER, caller_org_id="acme", caller_is_owner=False
    )
    assert role.name == "viewer"


async def test_cross_org_create_binding_denied(iam):
    auth, iam_service = iam
    await _make_org(iam_service, "acme")
    await _make_org(iam_service, "beta")
    p_beta, _key, _secret = await auth.create_principal_in_org(
        org_id="beta", email="beta-user@example.com", password="hunter22222", display_name="B",
    )
    with pytest.raises(PermissionDenied):
        await iam_service.create_binding(
            principal_id=p_beta.id, role_id=SYSTEM_ROLE_ADMIN,
            scope_type="global", scope_bucket=None,
            caller_org_id="acme", caller_is_owner=False,
        )

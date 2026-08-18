import pytest

from core.errors import Conflict, PermissionDenied, Unauthenticated
from iam.permissions import SYSTEM_ROLE_VIEWER

pytestmark = pytest.mark.asyncio


async def test_signup_login_and_permission_resolution(iam):
    auth, _iam = iam
    principal, key, secret = await auth.signup(
        email="a@example.com", password="hunter22222", display_name="A"
    )
    assert principal.email == "a@example.com"
    assert secret  # shown once, not empty
    assert key.principal_id == principal.id

    access, refresh = await auth.login(email="a@example.com", password="hunter22222")
    assert auth.verify_access_jwt(access) == principal.id
    assert refresh

    perms = await auth.get_permissions(principal.id)
    assert perms.allows("storage.objects.get")  # viewer, granted at signup
    assert not perms.allows("storage.objects.write")


async def test_signup_duplicate_email_conflicts(iam):
    auth, _iam = iam
    await auth.signup(email="dup@example.com", password="hunter22222", display_name="A")
    with pytest.raises(Conflict):
        await auth.signup(email="dup@example.com", password="other", display_name="B")


async def test_login_wrong_password_rejected(iam):
    auth, _iam = iam
    await auth.signup(email="b@example.com", password="hunter22222", display_name="B")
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
    auth, _iam = iam
    principal, _key, _secret = await auth.signup(
        email="c@example.com", password="hunter22222", display_name="C"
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
    auth, _iam = iam
    principal, key, secret = await auth.signup(
        email="d@example.com", password="hunter22222", display_name="D"
    )

    import hashlib
    import hmac

    def sign(secret: str, sts: str) -> str:
        return hmac.new(secret.encode(), sts.encode(), hashlib.sha256).hexdigest()

    sts = f"GET\n/x\n{hashlib.sha256(b'').hexdigest()}\n2026-01-01T00:00:00Z\nn1"
    assert await auth.verify_hmac(key.id, sign(secret, sts), sts) == principal.id

    await auth.revoke_key(key.id)

    sts2 = f"GET\n/x\n{hashlib.sha256(b'').hexdigest()}\n2026-01-01T00:00:00Z\nn2"
    with pytest.raises(Unauthenticated):
        await auth.verify_hmac(key.id, sign(secret, sts2), sts2)


async def test_custom_role_and_bucket_scoped_binding(iam):
    auth, iam_service = iam
    principal, _key, _secret = await auth.signup(
        email="e@example.com", password="hunter22222", display_name="E"
    )

    role = await iam_service.create_role(
        name="photo-uploader", description="", permissions={"storage.objects.write"},
        created_by=principal.id,
    )
    await iam_service.create_binding(
        principal_id=principal.id, role_id=role.id,
        scope_type="bucket", scope_bucket="photos",
    )

    perms = await auth.get_permissions(principal.id)
    assert perms.allows("storage.objects.write", bucket="photos")
    assert not perms.allows("storage.objects.write", bucket="other-bucket")


async def test_role_create_rejects_unknown_permission(iam):
    _auth, iam_service = iam
    with pytest.raises(Conflict):
        await iam_service.create_role(
            name="bogus", description="", permissions={"not.a.real.permission"},
            created_by="whoever",
        )


async def test_system_role_is_immutable(iam):
    _auth, iam_service = iam
    with pytest.raises(PermissionDenied):
        await iam_service.update_role(SYSTEM_ROLE_VIEWER, permissions=set())


async def test_role_with_active_binding_cannot_be_deleted(iam):
    auth, iam_service = iam
    principal, _key, _secret = await auth.signup(
        email="f@example.com", password="hunter22222", display_name="F"
    )
    role = await iam_service.create_role(
        name="temp-role", description="", permissions={"ai.generate"}, created_by=principal.id
    )
    await iam_service.create_binding(
        principal_id=principal.id, role_id=role.id, scope_type="global", scope_bucket=None
    )
    with pytest.raises(Conflict):
        await iam_service.delete_role(role.id)


async def test_disabling_principal_invalidates_cache_immediately(iam):
    auth, iam_service = iam
    principal, _key, _secret = await auth.signup(
        email="g@example.com", password="hunter22222", display_name="G"
    )
    perms_before = await auth.get_permissions(principal.id)
    assert not perms_before.disabled

    await iam_service.set_principal_disabled(principal.id, True)

    perms_after = await auth.get_permissions(principal.id)
    assert perms_after.disabled
    assert not perms_after.allows("storage.objects.get")

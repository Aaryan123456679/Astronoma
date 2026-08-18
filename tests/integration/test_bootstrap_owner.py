import hashlib
import hmac

import pytest

pytestmark = pytest.mark.asyncio


async def test_create_owner_principal_end_to_end(iam):
    """Exercises the exact same AuthService call app/bootstrap_owner.py's
    run() makes — the CLI script itself is a thin argparse/print wrapper
    around this, already covered structurally by
    test_iam_flow.py::test_owner_principal_has_no_org_and_bypasses_everything.
    This test additionally confirms the returned key can actually
    authenticate via HMAC, the real end-to-end bootstrap flow."""
    auth, _iam_service = iam
    principal, key, secret = await auth.create_owner_principal(
        email="bootstrap-owner@example.com", password="a-strong-password",
        display_name="Bootstrap Owner",
    )
    assert principal.is_owner
    assert principal.org_id is None
    assert key.principal_id == principal.id
    assert secret

    sts = f"GET\n/orgs\n{hashlib.sha256(b'').hexdigest()}\n2026-01-01T00:00:00Z\nn1"
    sig = hmac.new(secret.encode(), sts.encode(), hashlib.sha256).hexdigest()
    verified_pid = await auth.verify_hmac(key.id, sig, sts)
    assert verified_pid == principal.id

    # the freshly-bootstrapped owner can immediately act as owner
    perms = await auth.get_permissions(principal.id)
    assert perms.is_owner
    assert perms.allows("anything.at.all")

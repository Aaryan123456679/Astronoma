"""Creates an app's bucket and an API key that can only write to that bucket.
Like bootstrap_owner this runs on the host, not over HTTP. Running it again
makes an additional key and leaves the org, bucket and files alone.

Usage:
    uv run python -m app.provision_uploader --org bookreels --bucket reels-media

To let anyone read the bucket, also set PUBLIC_BUCKETS=<org>/<bucket> in .env.
"""

import argparse
import asyncio

from app.config import get_settings
from app.container import Container, build_container, close_container
from core.errors import NotFound
from core.hashing import random_secret
from core.ids import ulid_new

_ROLE = "bucket-uploader"


async def provision(c: Container, org: str, bucket: str) -> tuple[str, str]:
    """Returns (key id, secret)."""
    try:
        await c.iam_service.get_org(org)
    except NotFound:
        await c.iam_service.create_org(slug=org, display_name=org)

    # Nobody signs in as this principal, so its password is random and discarded.
    principal, key, secret = await c.auth_service.create_principal_in_org(
        org_id=org, email=f"uploader-{ulid_new().lower()}@{org}.invalid",
        password=random_secret(32), display_name=f"{bucket} uploader", key_name=bucket,
    )
    if bucket not in {b.name for b in await c.bucket_service.list_buckets(org)}:
        await c.bucket_service.create_bucket(org, bucket, principal.id)

    role_id = next(
        (r.id for r in await c.iam_service.list_roles(org) if r.name == _ROLE), None
    )
    if role_id is None:
        role = await c.iam_service.create_role(
            org_id=org, name=_ROLE, description="Write objects to one bucket.",
            permissions={"storage.objects.write"}, created_by=principal.id,
        )
        role_id = role.id
    await c.iam_service.create_binding(
        principal_id=principal.id, role_id=role_id, scope_type="bucket", scope_bucket=bucket,
        caller_org_id=org, caller_is_owner=False,
    )
    return key.id, secret


async def run(org: str, bucket: str) -> int:
    container = await build_container(get_settings())
    try:
        key_id, secret = await provision(container, org, bucket)
    finally:
        await close_container(container)
    print(f"ASTRONOMA_ORG={org}")
    print(f"ASTRONOMA_KEY_ID={key_id}")
    print(f"ASTRONOMA_KEY_SECRET={secret}   # shown once")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--org", required=True)
    parser.add_argument("--bucket", required=True)
    args = parser.parse_args()
    raise SystemExit(asyncio.run(run(args.org, args.bucket)))


if __name__ == "__main__":
    main()

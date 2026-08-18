"""Creates the instance owner — the one principal that sits above every
org and can enable/disable anything. Not reachable over HTTP; this is the
actual first-run command for a fresh deployment. Everything else (creating
orgs, creating principals within them) flows through the API afterward,
authenticated as this owner.

Usage:
    uv run python -m app.bootstrap_owner --email you@example.com \\
        --password '<strong-pw>' --display-name 'You'
"""

import argparse
import asyncio

from app.config import get_settings
from app.container import build_container, close_container


async def run(email: str, password: str, display_name: str) -> int:
    container = await build_container(get_settings())
    try:
        principal, key, secret = await container.auth_service.create_owner_principal(
            email=email, password=password, display_name=display_name,
        )
    finally:
        await close_container(container)

    print(f"Owner principal created: {principal.id} <{principal.email}>")
    print(f"API key: {key.id}")
    print(f"Secret (shown once): {secret}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--email", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--display-name", required=True, dest="display_name")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(run(args.email, args.password, args.display_name)))


if __name__ == "__main__":
    main()

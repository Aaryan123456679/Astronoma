"""Drives the real app (middleware, lifespan, routes) over ASGI."""

import hashlib
import hmac
import uuid
from datetime import UTC, datetime

import httpx
import pytest
import pytest_asyncio

from app.config import get_settings
from app.provision_uploader import provision

pytestmark = pytest.mark.asyncio

BODY = b"ID3 not really audio"
OPEN, CLOSED = "/public/reels/media/audio/a.mp3", "/public/reels/private/audio/a.mp3"


@pytest_asyncio.fixture
async def app(pg_pool, redis_client, monkeypatch, tmp_path):
    from app.main import create_app

    monkeypatch.setenv("PUBLIC_BUCKETS", "reels/media, other/thing")
    monkeypatch.setenv("PUBLIC_RL_CAPACITY", "12")
    monkeypatch.setenv("PUBLIC_RL_REFILL_PER_S", "0.01")
    monkeypatch.setenv("CHUNK_STORE_ROOT", str(tmp_path / "chunks"))
    monkeypatch.setenv("DISK_WATERMARK", "0.999")
    get_settings.cache_clear()
    app = create_app()
    async with app.router.lifespan_context(app):
        yield app
    get_settings.cache_clear()


@pytest_asyncio.fixture
async def http(app):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
        yield client


def signed(method: str, path: str, body: bytes, key_id: str, secret: str) -> dict[str, str]:
    date, nonce = datetime.now(UTC).isoformat(), uuid.uuid4().hex
    text = f"{method}\n{path}\n{hashlib.sha256(body).hexdigest()}\n{date}\n{nonce}"
    sig = hmac.new(secret.encode(), text.encode(), hashlib.sha256).hexdigest()
    return {
        "authorization": f"ASTRONOMA-HMAC-SHA256 Credential={key_id}, Signature={sig}",
        "x-astronoma-date": date, "x-astronoma-nonce": nonce, "content-type": "audio/mpeg",
    }


async def put(http, bucket: str, key: tuple[str, str], body: bytes = BODY, name="audio/a.mp3"):
    path = f"/orgs/reels/storage/buckets/{bucket}/objects/{name}"
    return await http.put(path, content=body, headers=signed("PUT", path, body, *key))


async def test_a_public_bucket_can_be_read_by_anyone_with_cache_and_cors_headers(app, http):
    key = await provision(app.state.container, "reels", "media")
    assert (await put(http, "media", key)).status_code == 200

    r = await http.get(OPEN)
    assert r.status_code == 200 and r.content == BODY
    assert r.headers["content-type"] == "audio/mpeg"
    assert r.headers["access-control-allow-origin"] == "*"
    assert "immutable" in r.headers["cache-control"]
    assert "sandbox" in r.headers["content-security-policy"]

    head = await http.head(OPEN)
    assert head.status_code == 200 and head.content == b""
    assert head.headers["content-length"] == str(len(BODY))
    again = await http.get(OPEN, headers={"if-none-match": r.headers["etag"]})
    assert again.status_code == 304


async def test_everything_else_stays_closed(app, http):
    await provision(app.state.container, "reels", "media")
    key = await provision(app.state.container, "reels", "private")
    assert (await put(http, "private", key)).status_code == 200

    closed, missing = await http.get(CLOSED), await http.get("/public/reels/nope/a.mp3")
    assert closed.status_code == missing.status_code == 404
    assert closed.json()["error"]["message"] == missing.json()["error"]["message"]
    assert (await http.get("/public/reels/media/nope.mp3")).status_code == 404
    assert (await http.get("/public/reels/media/../private/audio/a.mp3")).status_code == 404
    assert (await http.get("/public/reels/media/%2e%2e/private/audio/a.mp3")).status_code == 404
    for method in ("PUT", "POST", "DELETE", "PATCH"):
        assert (await http.request(method, OPEN)).status_code == 401
    normal = "/orgs/reels/storage/buckets/media/objects"
    for path in (normal, f"{normal}/audio/a.mp3", "/publicx/a", "/orgs"):
        assert (await http.get(path)).status_code == 401


async def test_the_uploader_key_writes_to_its_own_bucket_only(app, http):
    media = await provision(app.state.container, "reels", "media")
    await provision(app.state.container, "reels", "private")
    assert (await put(http, "private", media)).status_code == 403
    path = "/orgs/reels/storage/buckets/media/objects/audio/a.mp3"
    denied = await http.delete(path, headers=signed("DELETE", path, b"", *media))
    assert denied.status_code == 403

    second = await provision(app.state.container, "reels", "media")  # safe to repeat
    assert second[0] != media[0]
    assert (await put(http, "media", second)).status_code == 200


async def test_anonymous_reads_share_a_limit_that_does_not_slow_signed_requests(app, http):
    key = await provision(app.state.container, "reels", "media")
    codes = [(await http.get("/public/reels/media/x.mp3")).status_code for _ in range(14)]
    assert codes[:12] == [404] * 12 and codes[12:] == [429] * 2
    assert (await put(http, "media", key)).status_code == 200


async def test_nothing_is_public_by_default():
    from app.config import Settings

    assert Settings.model_fields["public_buckets"].default == ""

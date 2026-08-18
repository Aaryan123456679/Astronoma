import hashlib
import hmac as std_hmac

import pytest
from cryptography.exceptions import InvalidTag

from core.hashing import (
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    constant_time_eq,
    hkdf_derive,
    hmac_sha256_hex,
    sha256_hex,
)

# Golden vectors: string_to_sign follows LLD §6.2's
# METHOD\nPATH\nsha256(body)\nX-Astronoma-Date\nnonce canon.
_EMPTY_BODY_SHA = hashlib.sha256(b"").hexdigest()
_NAME_BODY_SHA = hashlib.sha256(b'{"name":"k"}').hexdigest()
HMAC_VECTORS = [
    (b"secret1", f"GET\n/storage/buckets\n{_EMPTY_BODY_SHA}\n2026-01-01T00:00:00Z\nabc"),
    (b"another-secret", f"POST\n/iam/keys\n{_NAME_BODY_SHA}\n2026-06-15T12:30:00Z\nxyz"),
]


@pytest.mark.parametrize("secret,string_to_sign", HMAC_VECTORS)
def test_hmac_sha256_hex_matches_stdlib(secret, string_to_sign):
    ours = hmac_sha256_hex(secret, string_to_sign)
    reference = std_hmac.new(secret, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    assert ours == reference


def test_hmac_sha256_hex_is_sensitive_to_every_field():
    base = "GET\n/x\n" + hashlib.sha256(b"").hexdigest() + "\n2026-01-01T00:00:00Z\nnonce"
    sig = hmac_sha256_hex(b"secret", base)
    # flip method, path, body hash, date, nonce one at a time
    variants = [
        "POST\n/x\n" + hashlib.sha256(b"").hexdigest() + "\n2026-01-01T00:00:00Z\nnonce",
        "GET\n/y\n" + hashlib.sha256(b"").hexdigest() + "\n2026-01-01T00:00:00Z\nnonce",
        "GET\n/x\n" + hashlib.sha256(b"x").hexdigest() + "\n2026-01-01T00:00:00Z\nnonce",
        "GET\n/x\n" + hashlib.sha256(b"").hexdigest() + "\n2026-01-01T00:00:01Z\nnonce",
        "GET\n/x\n" + hashlib.sha256(b"").hexdigest() + "\n2026-01-01T00:00:00Z\nnonce2",
    ]
    for v in variants:
        assert hmac_sha256_hex(b"secret", v) != sig


def test_constant_time_eq():
    assert constant_time_eq("abc", "abc")
    assert not constant_time_eq("abc", "abd")
    assert not constant_time_eq("abc", "ab")


def test_sha256_hex():
    assert sha256_hex(b"") == hashlib.sha256(b"").hexdigest()
    assert sha256_hex(b"hello") == hashlib.sha256(b"hello").hexdigest()


def test_aes_gcm_roundtrip():
    key = hkdf_derive(b"master-secret-material-that-is-long-enough", info=b"test")
    blob = aes_gcm_encrypt(key, b"top secret api key", aad=b"AKA_123")
    assert aes_gcm_decrypt(key, blob, aad=b"AKA_123") == b"top secret api key"


def test_aes_gcm_aad_mismatch_fails():
    key = hkdf_derive(b"master-secret-material-that-is-long-enough", info=b"test")
    blob = aes_gcm_encrypt(key, b"secret", aad=b"AKA_123")
    with pytest.raises(InvalidTag):
        aes_gcm_decrypt(key, blob, aad=b"AKA_456")


def test_aes_gcm_wrong_key_fails():
    key1 = hkdf_derive(b"master-secret-material-that-is-long-enough", info=b"a")
    key2 = hkdf_derive(b"master-secret-material-that-is-long-enough", info=b"b")
    blob = aes_gcm_encrypt(key1, b"secret")
    with pytest.raises(InvalidTag):
        aes_gcm_decrypt(key2, blob)

from core.hashing import aes_gcm_decrypt, aes_gcm_encrypt, hkdf_derive

_HKDF_INFO = b"astronoma-api-key-enc-v1"


class ApiKeySecretCrypto:
    """AES-256-GCM at rest for API-key secrets (see LLD §6.2/§15.1): HMAC
    verification needs the raw secret, so it cannot be one-way hashed like
    passwords/refresh tokens. AAD binds the ciphertext to its key id so a row's
    secret_enc can't be swapped onto another key's id."""

    def __init__(self, master_secret: str) -> None:
        self._key = hkdf_derive(master_secret.encode("utf-8"), info=_HKDF_INFO)

    def encrypt(self, key_id: str, secret: str) -> bytes:
        return aes_gcm_encrypt(self._key, secret.encode("utf-8"), aad=key_id.encode("utf-8"))

    def decrypt(self, key_id: str, blob: bytes) -> str:
        return aes_gcm_decrypt(self._key, blob, aad=key_id.encode("utf-8")).decode("utf-8")

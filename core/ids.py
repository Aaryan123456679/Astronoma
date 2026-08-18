from ulid import ULID

_CROCKFORD32 = set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")


def ulid_new() -> str:
    return str(ULID())


def is_ulid(value: str) -> bool:
    return len(value) == 26 and set(value.upper()) <= _CROCKFORD32

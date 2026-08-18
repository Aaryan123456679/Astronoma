from core.ids import is_ulid, ulid_new


def test_ulid_new_is_valid():
    u = ulid_new()
    assert is_ulid(u)
    assert len(u) == 26


def test_ulid_new_is_unique():
    ids = {ulid_new() for _ in range(1000)}
    assert len(ids) == 1000


def test_ulid_new_is_lexicographically_sortable_by_time():
    a = ulid_new()
    b = ulid_new()
    assert a <= b  # generated in order, ULID timestamp prefix sorts ascending


def test_is_ulid_rejects_garbage():
    assert not is_ulid("not-a-ulid")
    assert not is_ulid("")
    assert not is_ulid("01ARZ3NDEKTSV4RRFFQ69G5FA")  # 25 chars, one short

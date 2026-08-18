from core.errors import ChecksumMismatch, RateLimited, UpstreamUnavailable


def test_rate_limited_carries_retry_after():
    e = RateLimited(retry_after=3)
    assert e.code == "RATE_LIMITED"
    assert e.http_status == 429
    assert e.retry_after == 3


def test_checksum_mismatch_message_includes_both_hashes():
    e = ChecksumMismatch("expected123", "actual456")
    assert e.expected == "expected123"
    assert e.actual == "actual456"
    assert "expected123" in str(e)
    assert "actual456" in str(e)


def test_upstream_unavailable_default_retry_after():
    e = UpstreamUnavailable()
    assert e.http_status == 503
    assert e.retry_after == 5

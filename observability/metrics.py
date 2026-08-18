from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

REQUESTS_TOTAL = Counter(
    "astronoma_requests_total", "HTTP requests handled", ["path", "method", "code"]
)
REQUEST_DURATION = Histogram(
    "astronoma_request_duration_seconds", "Request duration", ["path"]
)
RATE_LIMIT_REJECTIONS_TOTAL = Counter(
    "astronoma_rate_limit_rejections_total", "429s returned by the token bucket"
)
WB_STREAM_LAG = Gauge(
    "astronoma_wb_stream_lag", "Pending (unacked) write-behind stream messages"
)
WB_FLUSH_BATCH_SIZE = Histogram(
    "astronoma_wb_flush_batch_size", "Ops applied per write-behind flush batch"
)
WB_FLUSH_FAILURES_TOTAL = Counter(
    "astronoma_wb_flush_failures_total", "Write-behind flush batches that raised"
)
UPLOAD_SESSIONS_ACTIVE = Gauge(
    "astronoma_upload_sessions_active", "Multipart upload sessions currently PENDING"
)
CHUNK_GC_DELETED_TOTAL = Counter(
    "astronoma_chunk_gc_deleted_total", "Chunk rows/files reclaimed by GC", ["kind"]
)
DISK_USED_RATIO = Gauge("astronoma_disk_used_ratio", "Chunk store filesystem usage ratio")
OLLAMA_TOKENS_PER_SECOND = Gauge(
    "astronoma_ollama_tokens_per_second", "Tokens/sec of the most recent /ai/generate call"
)


def render_latest() -> tuple[bytes, str]:
    return generate_latest(), CONTENT_TYPE_LATEST

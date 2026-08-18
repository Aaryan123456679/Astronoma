import asyncpg

from storage.repo_pg import delete_object_tx, put_object_tx


class ObjectPutOp:
    name = "object_put"

    async def apply(self, con: asyncpg.Connection, payload: dict) -> None:
        manifest = [(sha, size) for sha, size in payload["manifest"]]
        await put_object_tx(
            con,
            org=payload["org"],
            bucket=payload["bucket"],
            key=payload["key"],
            size_bytes=payload["size_bytes"],
            content_type=payload["content_type"],
            whole_sha256=payload["whole_sha256"],
            manifest=manifest,
            # Must match the id ObjectService already showed the client via
            # the read cache at enqueue time — otherwise the id PG settles
            # on silently diverges from the PUT response once the cache
            # entry expires (see put_object_tx's docstring).
            object_id=payload.get("id"),
        )


class ObjectDeleteOp:
    name = "object_delete"

    async def apply(self, con: asyncpg.Connection, payload: dict) -> None:
        await delete_object_tx(con, payload["org"], payload["bucket"], payload["key"])


OP_REGISTRY: dict[str, object] = {op.name: op for op in [ObjectPutOp(), ObjectDeleteOp()]}

"""MongoDB-backed fixed-window rate limiting.

The counter lives in the database so multiple API instances share it. Keys are
derived from the authenticated principal, or from a proxy-aware client IP for
anonymous callers.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from fastapi import Request
from pymongo import ReturnDocument
from pymongo.database import Database
from pymongo.errors import DuplicateKeyError

from ..config import Settings


def _trusted_proxies(settings: Settings) -> set[str]:
    return {
        item.strip()
        for item in settings.trusted_proxy_ips.split(",")
        if item.strip()
    }


def client_ip(request: Request, settings: Settings) -> str:
    peer = request.client.host if request.client else "unknown"
    if not settings.trust_forwarded_for:
        return peer
    trusted = _trusted_proxies(settings)
    if "*" not in trusted and peer not in trusted:
        return peer

    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        # Use the last hop: a client can prepend spoofed values, but the
        # trusted proxy appends the address it actually observed.
        candidate = forwarded.split(",")[-1].strip()
        if candidate:
            return candidate
    real_ip = request.headers.get("x-real-ip", "").strip()
    return real_ip or peer


def allow_request(
    db: Database,
    key: str,
    limit: int,
    *,
    window_seconds: int = 60,
) -> tuple[bool, int]:
    if limit <= 0:
        return False, window_seconds

    now = time.time()
    window = int(now // window_seconds)
    document_id = f"{key[:180]}:{window}"
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=window_seconds * 2)

    def increment() -> dict | None:
        return db.rate_limits.find_one_and_update(
            {"_id": document_id},
            {
                "$inc": {"count": 1},
                "$setOnInsert": {"expires_at": expires_at},
            },
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )

    try:
        document = increment()
    except DuplicateKeyError:  # concurrent upsert
        document = db.rate_limits.find_one_and_update(
            {"_id": document_id},
            {"$inc": {"count": 1}},
            return_document=ReturnDocument.AFTER,
        )

    count = int((document or {}).get("count", 1))
    if count > limit:
        retry_after = window_seconds - int(now % window_seconds)
        return False, max(1, retry_after)
    return True, 0

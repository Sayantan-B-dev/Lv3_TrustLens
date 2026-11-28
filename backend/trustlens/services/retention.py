"""Bounded retention sweeps.

Retention is declared on investigation and session documents. This module is
the enforcement point: it removes expired investigations together with their
jobs and feedback, expired anonymous sessions, and aged operational records.
"""

from __future__ import annotations

from datetime import timedelta

from pymongo.database import Database

from ..config import Settings
from ..models import utcnow

BATCH_SIZE = 500


def purge_expired(db: Database, settings: Settings) -> dict[str, int]:
    now = utcnow()
    counts = {
        "investigations": 0,
        "sessions": 0,
        "jobs": 0,
        "feedback": 0,
        "audit_events": 0,
    }

    expired_ids = [
        document["_id"]
        for document in db.investigations.find(
            {"expires_at": {"$lte": now}}, {"_id": 1}
        ).limit(BATCH_SIZE)
    ]
    if expired_ids:
        db.jobs.delete_many({"investigation_id": {"$in": expired_ids}})
        db.feedback.delete_many({"investigation_id": {"$in": expired_ids}})
        counts["investigations"] = db.investigations.delete_many(
            {"_id": {"$in": expired_ids}}
        ).deleted_count

    counts["sessions"] = db.sessions.delete_many(
        {"expires_at": {"$lte": now}}
    ).deleted_count

    job_cutoff = now - timedelta(days=settings.job_retention_days)
    counts["jobs"] = db.jobs.delete_many(
        {"status": {"$in": ["succeeded", "failed"]}, "updated_at": {"$lte": job_cutoff}}
    ).deleted_count

    feedback_cutoff = now - timedelta(days=settings.feedback_retention_days)
    counts["feedback"] += db.feedback.delete_many(
        {"created_at": {"$lte": feedback_cutoff}}
    ).deleted_count

    audit_cutoff = now - timedelta(days=settings.audit_retention_days)
    counts["audit_events"] = db.audit_events.delete_many(
        {"created_at": {"$lte": audit_cutoff}}
    ).deleted_count

    return counts

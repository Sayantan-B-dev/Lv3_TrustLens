from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from trustlens.config import get_settings
from trustlens.db import database
from trustlens.models import (
    new_audit_event,
    new_feedback,
    new_investigation,
    new_job,
    new_session,
    utcnow,
)
from trustlens.services.retention import purge_expired


def investigation(*, expires_at) -> dict:
    return new_investigation(
        owner_kind="anonymous",
        owner_id="session-1",
        input_type="url",
        input_value="https://example.com",
        display_value="https://example.com",
        mode="manual",
        status="draft",
        checks_requested=["url.structure"],
        expires_at=expires_at,
    )


def test_purge_removes_expired_investigations_and_children(
    client: TestClient, monkeypatch
) -> None:
    base = utcnow()
    expired = investigation(expires_at=base - timedelta(days=1))
    active = investigation(expires_at=base + timedelta(days=30))
    database.investigations.insert_many([expired, active])

    job = new_job(
        investigation_id=expired["_id"],
        idempotency_key="retention-expired",
        max_attempts=1,
    )
    database.jobs.insert_one(job)
    feedback = new_feedback(
        investigation_id=expired["_id"],
        owner_key="anonymous:session-1",
        kind="helpful",
        comment=None,
    )
    database.feedback.insert_one(feedback)
    session = new_session(expires_at=base + timedelta(days=1))
    database.sessions.insert_one(session)
    monkeypatch.setattr(
        "trustlens.services.retention.utcnow",
        lambda: base + timedelta(days=2),
    )

    counts = purge_expired(database, get_settings())

    assert counts["investigations"] == 1
    assert counts["sessions"] == 1
    assert database.investigations.find_one({"_id": expired["_id"]}) is None
    assert database.investigations.find_one({"_id": active["_id"]}) is not None
    assert database.jobs.find_one({"_id": job["_id"]}) is None
    assert database.feedback.find_one({"_id": feedback["_id"]}) is None
    assert database.sessions.find_one({"_id": session["_id"]}) is None


def test_purge_removes_aged_operational_records(client: TestClient) -> None:
    old = utcnow() - timedelta(days=400)
    job = new_job(investigation_id=None, idempotency_key="aged-job", max_attempts=1)
    database.jobs.insert_one(job)
    database.jobs.update_one(
        {"_id": job["_id"]}, {"$set": {"status": "succeeded", "updated_at": old}}
    )
    feedback = new_feedback(
        investigation_id="gone",
        owner_key="anonymous:session-1",
        kind="helpful",
        comment=None,
    )
    database.feedback.insert_one(feedback)
    database.feedback.update_one(
        {"_id": feedback["_id"]}, {"$set": {"created_at": old}}
    )
    audit_event = new_audit_event(
        actor_kind="anonymous",
        actor_id="session-1",
        action="test",
        target="",
        detail={},
    )
    database.audit_events.insert_one(audit_event)
    database.audit_events.update_one(
        {"_id": audit_event["_id"]}, {"$set": {"created_at": old}}
    )

    counts = purge_expired(database, get_settings())

    assert counts["jobs"] == 1
    assert counts["feedback"] == 1
    assert counts["audit_events"] == 1
    assert database.jobs.find_one({"_id": job["_id"]}) is None
    assert database.feedback.find_one({"_id": feedback["_id"]}) is None
    assert database.audit_events.find_one({"_id": audit_event["_id"]}) is None

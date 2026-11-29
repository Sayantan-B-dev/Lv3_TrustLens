from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from trustlens.db import database
from trustlens.intelligence.correlation import correlate


def completed(investigation_id: str, indicators: list[dict], *, status: str = "completed") -> dict:
    return {"_id": investigation_id, "status": status, "indicators": indicators}


def test_shared_domain_is_correlated_without_exposing_content(client: TestClient) -> None:
    seen = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    database.investigations.insert_many(
        [
            completed(
                "inv-earlier",
                [
                    {
                        "type": "domain",
                        "normalized_value": "shared.example",
                        "created_at": seen,
                    }
                ],
            ),
            completed(
                "inv-later",
                [{"type": "domain", "normalized_value": "shared.example"}],
            ),
            completed(
                "inv-pending",
                [{"type": "domain", "normalized_value": "shared.example"}],
                status="running",
            ),
        ]
    )

    result = correlate(
        database,
        "inv-later",
        [{"type": "domain", "normalized_value": "shared.example"}],
    )

    assert result["matches"] == [
        {
            "type": "domain",
            "value": "shared.example",
            "investigations": 1,
            "first_seen": seen.isoformat(),
            "last_seen": seen.isoformat(),
        }
    ]
    finding = result["findings"][0]
    assert finding["rule_id"] == "correlation.shared_indicator"
    assert finding["authoritative"] is False
    assert "exact after normalisation" in " ".join(finding["limitations"])


def test_shared_email_is_masked_in_the_result(client: TestClient) -> None:
    database.investigations.insert_one(
        completed(
            "inv-earlier",
            [{"type": "email", "normalized_value": "victim@example.com"}],
        )
    )

    result = correlate(
        database,
        "inv-later",
        [{"type": "email", "normalized_value": "victim@example.com"}],
    )

    assert result["matches"][0]["value"] == "v***@example.com"
    assert "victim@example.com" not in json.dumps(result)


def test_no_indicators_returns_an_honest_empty_result(client: TestClient) -> None:
    result = correlate(database, "inv-empty", [])

    assert result["matches"] == []
    assert result["summary"] == "No indicators were available to correlate."

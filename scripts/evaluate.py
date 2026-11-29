#!/usr/bin/env python3
"""Run the labelled evaluation fixtures against a live TrustLens API.

The backend must already be running with its embedded worker (`WORKER_ENABLED=true`):

    python backend/run.py

Then:

    python scripts/evaluate.py --base-url http://127.0.0.1:8000

Results are printed as JSON to stdout. Progress and errors go to stderr.
This runner records observed outcomes; it does not pretend the labels are
ground truth for the whole Internet.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import HTTPCookieProcessor, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "docs" / "evaluation" / "fixtures.json"
FLAGGED = {"Suspicious", "High Risk", "Confirmed Malicious"}
POSITIVE_LABELS = {"suspicious", "malicious"}


def request_json(opener, method: str, url: str, body: Any | None = None) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = Request(url, data=data, method=method)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    with opener.open(request, timeout=30) as response:
        raw = response.read()
        return json.loads(raw) if raw else None


def poll(opener, base_url: str, investigation_id: str, timeout: float) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        detail = request_json(opener, "GET", f"{base_url}/api/v1/investigations/{investigation_id}")
        if detail.get("status") in {"completed", "failed"}:
            return detail
        if time.monotonic() >= deadline:
            raise TimeoutError(f"investigation {investigation_id} did not finish in {timeout}s")
        time.sleep(2)


def summarise(results: list[dict]) -> dict:
    tp = fp = tn = fn = inconclusive = 0
    coverage: list[float] = []
    for item in results:
        if item.get("error"):
            continue
        expected = item["label"] in POSITIVE_LABELS
        flagged = item["risk_classification"] in FLAGGED
        if item["risk_classification"] == "Inconclusive":
            inconclusive += 1
        if expected and flagged:
            tp += 1
        elif expected:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
        if isinstance(item.get("coverage"), (int, float)):
            coverage.append(float(item["coverage"]))

    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    false_positive_rate = fp / (fp + tn) if fp + tn else None
    return {
        "cases": len(results),
        "errors": sum(1 for item in results if item.get("error")),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "inconclusive": inconclusive,
        "precision": precision,
        "recall": recall,
        "false_positive_rate": false_positive_rate,
        "mean_coverage": round(sum(coverage) / len(coverage), 4) if coverage else None,
        "mean_latency_seconds": round(
            sum(item["latency_seconds"] for item in results if "latency_seconds" in item)
            / max(1, sum(1 for item in results if "latency_seconds" in item)),
            3,
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--fixtures", type=Path, default=FIXTURES)
    parser.add_argument("--case", action="append", dest="cases", help="run only this case id")
    parser.add_argument("--mode", choices=("manual", "automatic"), default="manual")
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--output", type=Path, help="also write the JSON result to this path")
    args = parser.parse_args()

    base_url = args.base_url.rstrip("/")
    dataset = json.loads(args.fixtures.read_text(encoding="utf-8"))
    selected = set(args.cases or [])
    cases = [case for case in dataset["cases"] if not selected or case["id"] in selected]
    if not cases:
        print("No matching cases.", file=sys.stderr)
        return 2

    opener = build_opener(HTTPCookieProcessor(CookieJar()))
    request_json(opener, "GET", f"{base_url}/api/v1/auth/me")

    results: list[dict] = []
    for case in cases:
        print(f"running {case['id']} ({case['label']})…", file=sys.stderr)
        started = time.monotonic()
        try:
            submitted = request_json(
                opener,
                "POST",
                f"{base_url}/api/v1/investigations",
                {
                    "input": case["input"],
                    "input_type": case["input_type"],
                    "mode": args.mode,
                },
            )
            investigation = submitted["investigation"]
            if args.mode == "manual":
                request_json(
                    opener,
                    "POST",
                    f"{base_url}/api/v1/investigations/{investigation['id']}/run",
                    {"checks": None},
                )
            detail = poll(opener, base_url, investigation["id"], args.timeout)
            latency = round(time.monotonic() - started, 3)
            results.append(
                {
                    "id": case["id"],
                    "label": case["label"],
                    "rationale": case["rationale"],
                    "input_type": case["input_type"],
                    "status": detail.get("status"),
                    "risk_classification": detail.get("risk_classification"),
                    "score": detail.get("score"),
                    "confidence": detail.get("confidence"),
                    "coverage": detail.get("coverage"),
                    "checks_completed": detail.get("checks_completed"),
                    "checks_total": detail.get("checks_total"),
                    "ai_used": detail.get("ai_used"),
                    "ai_provider": detail.get("ai_provider"),
                    "indicator_count": len(detail.get("indicators") or []),
                    "unavailable_checks": [
                        check.get("check_id")
                        for check in detail.get("checks") or []
                        if check.get("status") in {"unavailable", "error", "not_run", "skipped_by_policy"}
                    ],
                    "cited_evidence": [
                        evidence_id
                        for claim in ((detail.get("ai_explanation") or {}).get("why") or [])
                        for evidence_id in claim.get("evidence_ids") or []
                    ],
                    "latency_seconds": latency,
                }
            )
        except (HTTPError, URLError, TimeoutError, KeyError, ValueError) as exc:
            results.append(
                {
                    "id": case["id"],
                    "label": case["label"],
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )

    report = {
        "schema": "trustlens.evaluation-result/v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_url": base_url,
        "dataset": str(args.fixtures),
        "mode": args.mode,
        "results": results,
        "summary": summarise(results),
    }
    payload = json.dumps(report, indent=2)
    print(payload)
    if args.output:
        args.output.write_text(payload + "\n", encoding="utf-8")
    return 1 if report["summary"]["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

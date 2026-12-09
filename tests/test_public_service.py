import importlib.util
from pathlib import Path
from urllib.parse import urlparse

from fastapi.testclient import TestClient

spec = importlib.util.spec_from_file_location(
    "agent_portfolio", Path(__file__).resolve().parents[1] / "public-service" / "service.py"
)
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)
client = TestClient(service.app)


def test_public_worklist_reports_and_case_evidence():
    health = client.get("/api/health").json()
    assert health == {"status": "ok", "release": "defensive-review-v1", "cases": 3, "disclosures": 2}
    workspace = client.get("/api/workspace").json()
    assert workspace["evidence_count"] == 8
    assert all("evidence" not in c for c in workspace["cases"])
    assert {urlparse(c["url"]).netloc for c in workspace["disclosures"]} == {"www.sec.gov", "www.hhs.gov"}
    assert len(client.get("/api/cases/AS-SAMPLE-001").json()["evidence"]) == 3


def test_only_fixture_reviews_and_no_side_effect_routes():
    expected = {"AS-SAMPLE-001": "Needs corroboration", "AS-SAMPLE-002": "Priority review"}
    for case_id, priority in expected.items():
        path = f"/api/cases/{case_id}/review"
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        assert response.json()["priority"] == priority
        assert response.json()["requires_human_review"] is True
        assert response.json() == client.get(path).json()
        assert client.post(path).status_code == 405
    assert client.get("/api/cases/another-case/review").status_code == 404
    for path in ("docs", "openapi.json", "service.py", "cases.json", "api/connectors", "api/ingest", "api/actions"):
        assert client.get("/" + path).status_code == 404


def test_public_files_and_security_headers():
    routes = ("/", "/index.html", "/style.css", "/workspace.css", "/workspace.js", "/case-study.html")
    for path in routes:
        response = client.get(path)
        assert response.status_code == 200
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
        assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert 'id="incidents"' in client.get("/").text
    assert 'href="./#incidents"' in client.get("/case-study.html").text

"""AgentShield public review portfolio: immutable fixtures, no operator features."""
import json
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, title="AgentShield Portfolio")


class Evidence(BaseModel):
    label: str
    detail: str
    level: Literal["signal", "context", "gap", "confirmed"]


class Case(BaseModel):
    id: str = Field(pattern=r"^AS-SAMPLE-[0-9]{3}$")
    title: str
    area: str
    summary: str
    evidence: list[Evidence] = Field(min_length=1, max_length=10)


def records(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


CASES = {case.id: case for case in map(Case.model_validate, records("cases.json"))}
REPORTS = records("disclosures.json")

for report in REPORTS:
    source = urlparse(report["url"])
    if source.scheme != "https" or source.netloc not in {"www.hhs.gov", "www.sec.gov"}:
        raise RuntimeError("Unexpected public report publisher")


@app.middleware("http")
async def add_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/api/health")
def health():
    return {"status": "ok", "release": "defensive-review-v1", "cases": len(CASES), "disclosures": len(REPORTS)}


@app.get("/api/workspace")
def workspace():
    return {
        "cases": [case.model_dump(exclude={"evidence"}) for case in CASES.values()],
        "disclosures": REPORTS,
        "evidence_count": sum(len(case.evidence) for case in CASES.values()),
    }


def case_for(case_id):
    if len(case_id) != 13 or case_id not in CASES:
        raise HTTPException(status_code=404, detail="Sample case not found")
    return CASES[case_id]


@app.get("/api/cases/{case_id}")
def case_detail(case_id: str):
    return case_for(case_id)


@app.get("/api/cases/{case_id}/review")
def prepare_review(case_id: str):
    case = case_for(case_id)
    confirmed = [row.label for row in case.evidence if row.level == "confirmed"]
    gaps = [row.label for row in case.evidence if row.level == "gap"]
    if confirmed:
        priority = "Priority review"
        reason = "The sample includes a confirmed operational impact. A reviewer should verify recovery before closing the case."
        next_step = "Confirm recovery status with the service owner."
    elif gaps:
        priority = "Needs corroboration"
        reason = "The sample contains an alert but not enough corroboration to make a final determination."
        next_step = "Request confirmation from the responsible owner."
    else:
        priority = "Routine review"
        reason = "No confirmed operational impact or open evidence gap was recorded in this sample."
        next_step = "Review the evidence and document the conclusion."
    return {
        "case_id": case.id, "priority": priority, "reason": reason, "next_step": next_step,
        "confirmed": confirmed, "gaps": gaps, "requires_human_review": True,
    }


PUBLIC_FILES = {"index.html", "style.css", "workspace.css", "workspace.js", "case-study.html"}


@app.get("/")
def index():
    return FileResponse(ROOT / "index.html")


@app.get("/{filename}")
def frontend(filename: str):
    if filename not in PUBLIC_FILES:
        raise HTTPException(status_code=404, detail="Page not found")
    return FileResponse(ROOT / filename)

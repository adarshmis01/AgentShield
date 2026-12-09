# AgentShield

[Read the portfolio case study](CASE_STUDY.md) for the problem, the demo walkthrough, and what this prototype has verified.

AgentShield is a single-workspace security operations service for incident intake, investigation, response coordination, and auditable analyst decisions. It combines a normalized SQLite case store, authenticated JSON event webhooks, ChromaDB response references, and a deterministic LangGraph triage workflow.

## Capabilities

- Create, search, filter, assign, prioritize, and update security incidents.
- Create event-source credentials; rotate or disable them; inspect event count and last-seen time.
- Ingest JSON security events with a unique source event ID. Replays are idempotent. Critical and high severity events open incidents by default.
- Review event history, incident notes, response tasks, evidence integrity references, and incident activity.
- Run a bounded LangGraph workflow that masks email addresses and US SSNs before checkpoint persistence, retrieves sourced response guidance, calculates an explainable deterministic risk score, and waits for an analyst decision.
- Browse source-linked MITRE ATT&CK, CISA, and NIST references in ChromaDB.
- View database-derived workload charts and append-only audit history.
- Use a responsive interface with light and dark appearance.

A connector only reports active telemetry after it receives an authenticated event. A fresh setup creates local storage and sample records. If an operator supplies a prior workspace, imported records preserve their identifiers and history. Neither case represents a live feed.

AgentShield records analyst decisions. It does not execute endpoint isolation, account suspension, or other containment. Evidence registration stores metadata and SHA-256 references; the evidence files remain in storage controlled by the operator.

## Public Render profile

The Render Blueprint publishes a separate, read-only visitor workspace from three explicitly allowlisted static files in public-demo. It presents a fictional incident, a completed review timeline, About, and a case study. It has no API, ingestion, external connectors, user records, secrets, or persistent storage. It does not serve the local Python/React app or operational data. No environment variables are required for the static site.

## Requirements

- Python 3.14 (project dependencies are pinned in `uv.lock`)
- `uv`
- Node.js and npm

## Run locally

From the cloned repository root, open two PowerShell terminals. In terminal 1:

```powershell
uv sync
uv run uvicorn backend.main:app --host 127.0.0.1 --port 8002
```

In terminal 2, start from the cloned repository root:

```powershell
cd frontend
npm ci
npm run dev
```

Open <http://localhost:5175>. OpenAPI documentation is at <http://localhost:8002/docs>.

The default local mode is intended for a private workstation. For a protected single-workspace deployment, configure a long random bearer token and explicit browser origins before starting the API:

```powershell
$env:AGENTSHIELD_ENV = 'production'
$env:AGENTSHIELD_ADMIN_TOKEN = '<long-random-secret>'
$env:AGENTSHIELD_CORS_ORIGINS = 'https://soc.example.com'
uv run uvicorn backend.main:app --host 127.0.0.1 --port 8002
```

The frontend prompts for the bearer token when the API requires it and stores it in that browser’s local storage. Put the service behind HTTPS and a managed reverse proxy. This release is single-workspace with a shared operator token; it does not provide tenant isolation, per-user roles, SSO, or a user directory. Add an identity provider and tenant boundary before offering it as a public multi-customer service. Avoid exposing the development configuration directly to the internet.

## Event intake contract

Create a source in **Event sources**. The returned token is shown once; only its SHA-256 hash is stored in SQLite. Send a request to the generated `/api/ingest/{connector_id}` URL:

```powershell
$headers = @{ 'X-Connector-Token' = '<connector-token>' }
$event = @{
  external_event_id = 'edr-event-94821'
  event_type = 'suspicious_process'
  severity = 'High'
  occurred_at = '2026-12-08T10:15:00Z'
  host = 'workstation-12'
  principal = 'user-42'
  summary = 'Unusual script interpreter started by office process'
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri 'http://localhost:8002/api/ingest/<connector-id>' -Headers $headers -ContentType 'application/json' -Body $event
```

`external_event_id` is unique per connector. Repeated requests return the original event result. Email addresses in summary and principal are masked before persistence. High and Critical events create linked incidents; Medium and Low events are retained in the event store unless `create_incident` is set.

## API map

- `GET /api/health`, `GET /api/metrics`
- `GET|POST /api/incidents`, `GET|PATCH /api/incidents/{id}`
- `POST /api/incidents/{id}/notes`, `/tasks`, `/evidence`
- `PATCH /api/tasks/{id}`
- `GET /api/connectors`, `POST /api/connectors`, `PATCH /api/connectors/{id}`, `POST /api/connectors/{id}/rotate`
- `POST /api/ingest/{connector_id}`, `GET /api/events`
- `POST /api/triage`, `GET /api/runs`, `GET /api/runs/{id}`, `POST /api/runs/{id}/decision`
- `GET /api/intelligence`, `POST /api/intelligence/refresh`, `GET /api/search`
- `GET /api/audit`

Interactive API docs are available at `/docs` while the backend is running.

## Storage, privacy, and operations

- `data/agentshield.sqlite3`: incidents, connectors, normalized events, notes, tasks, evidence references, workflow records, and audit events.
- `data/runs.sqlite`: LangGraph checkpoints. Triage input is masked before it enters the graph.
- `data/chroma/`: indexed source references with stable source IDs and citation metadata.
- Connector tokens are returned only at creation and rotation. Back up the SQLite files and Chroma directory together, and restrict access to the data directory.
- SQLite audit records reject update and delete operations. Use the application API to create records so actions are linked to the audit trail.
- The current event contract is a compact normalized JSON structure informed by OCSF. Vendor-specific parsers and native SIEM/EDR adapters are not included.

## Verification

```powershell
uv run pytest
cd frontend
npm run build
```

## Product references

- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [CISA Incident and Vulnerability Response Playbooks](https://www.cisa.gov/resources-tools/resources/incident-response-playbooks)
- [MITRE ATT&CK STIX and TAXII data access](https://attack.mitre.org/resources/attack-data-and-tools/)
- [MITRE ATT&CK data-source deprecation notice](https://attack.mitre.org/datasources/)
- [Open Cybersecurity Schema Framework](https://ocsf.io/)

## Public Docker workspace

The Docker release serves the existing AgentShield visual design with an isolated
FastAPI workspace. It includes three labeled synthetic cases, evidence cards,
a server-computed rules-based recommendation and an analyst decision timeline.
Decisions are kept in page memory only. Two short reporting summaries link to
the original SEC EDGAR and CMS/HHS disclosures. Published reports and sample
case evidence are separate.

### Run the public build locally

```sh
docker build -t agentshield-public .
docker run --rm -p 10000:10000 agentshield-public
```

Open http://localhost:10000 and choose **Explore incidents**. Pick a case,
select **Prepare review** and then accept or defer the recommendation.
No key, uploaded records, live integrations, operator routes or actual
response actions are available in this release.

### Deploy the Docker workspace to Render

Keep the existing static site while checking the Docker release. In Render,
create a **New Web Service**, select this GitHub repository and its `main`
branch, select **Docker**, choose the **Free** instance type, and set the
health check path to `/api/health`. Use the root Dockerfile and leave the
Docker command unset. No environment variables are required. Share the new
service URL only once the checks pass. The existing `render.yaml` still
describes the legacy static site; importing that Blueprint will not create
the Docker service.

### Verify

Run `python -m pytest tests/test_public_service.py` in a development environment
with FastAPI, pytest and httpx installed. In the browser, check the worklist,
evidence, both review outcomes, report links and About/case-study links.

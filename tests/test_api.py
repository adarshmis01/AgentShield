import sys
import sqlite3
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
import backend.main as backend
from fastapi.testclient import TestClient

client = TestClient(backend.app)

@pytest.fixture(autouse=True)
def isolated_business_database(tmp_path, monkeypatch):
    monkeypatch.setattr(backend, 'OPS_DB', tmp_path / 'agentshield-test.sqlite3')
    checkpoint_conn = sqlite3.connect(str(tmp_path / 'runs.sqlite'), check_same_thread=False)
    checkpointer = backend.SqliteSaver(checkpoint_conn)
    checkpointer.setup()
    monkeypatch.setattr(backend, 'graph', backend.build_graph(checkpointer))
    backend.initialize_ops()
    yield
    checkpoint_conn.close()

def test_health_and_data_derived_metrics():
    assert client.get('/api/health').json()['database'] == 'SQLite'
    metrics = client.get('/api/metrics').json()
    incidents = client.get('/api/incidents').json()['incidents']
    assert metrics['open'] == len(incidents) == 3
    assert metrics['critical'] == sum(x['severity'] == 'Critical' for x in incidents)
    assert metrics['mttr_hours'] is None
    assert metrics['awaiting_review'] == sum(x['status'].lower() == 'needs review' for x in incidents)

def test_triage_redacts_email_and_persists_run():
    response = client.post('/api/triage', json={'incident_id': 'INC-2048', 'text': 'admin login from x@y.com powershell'})
    assert response.status_code == 200
    result = response.json()
    assert result['pii_redacted'] and '[EMAIL REDACTED]' in result['text']
    assert 'raw' not in result and 'x@y.com' not in str(result)
    saved = backend.graph.get_state({'configurable': {'thread_id': result['run_id']}}).values
    assert '[EMAIL REDACTED]' in saved['text'] and 'x@y.com' not in saved['text']
    assert result['status'] == 'awaiting_review'
    assert result['factors'] and result['risk'] == 75
    run_id = result['run_id']
    assert client.get(f'/api/runs/{run_id}').json()['incident_id'] == 'INC-2048'
    assert any(x['run_id'] == run_id for x in client.get('/api/runs').json()['runs'])
    assert any(x['run_id'] == run_id and x['event'] == 'triage_completed' for x in client.get('/api/audit').json()['events'])

def test_approval_is_validated_and_audited():
    run_id = client.post('/api/triage', json={'text': 'Suspicious exfil activity'}).json()['run_id']
    approved = client.post(f'/api/approve/{run_id}')
    assert approved.status_code == 200 and approved.json()['status'] == 'approved'
    assert 'No external containment action' in approved.json()['note']
    assert client.get(f'/api/runs/{run_id}').json()['status'] == 'approved'
    assert client.post(f'/api/approve/{run_id}').status_code == 409
    assert client.post('/api/approve/not-a-run').status_code == 404

def test_unknown_incident_and_bad_search_are_rejected():
    assert client.post('/api/triage', json={'incident_id': 'bad', 'text': 'suspicious login'}).status_code == 404
    assert client.get('/api/search?q=x').status_code == 422
    assert client.get('/api/search?q=malware&limit=99').status_code == 422

def test_rejected_decision_and_reference_refresh():
    run_id = client.post('/api/triage', json={'text': 'Investigate unusual command execution'}).json()['run_id']
    rejected = client.post(f'/api/runs/{run_id}/decision?decision=rejected&note=Insufficient%20context')
    assert rejected.status_code == 200 and rejected.json()['status'] == 'rejected'
    assert client.get(f'/api/runs/{run_id}').json()['status'] == 'rejected'
    refresh = client.post('/api/intelligence/refresh')
    assert refresh.status_code == 200 and refresh.json()['indexed'] >= 5

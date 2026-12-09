import json, sqlite3, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backend.main as api
from fastapi.testclient import TestClient
client=TestClient(api.app)

def test_connector_auth_idempotent_intake_and_redaction(tmp_path,monkeypatch):
 monkeypatch.setattr(api,'OPS_DB',tmp_path/'ops.sqlite'); api.initialize_ops()
 created=client.post('/api/connectors',json={'name':'Test EDR','kind':'EDR'}); assert created.status_code==201
 c=created.json()['connector']; token=created.json()['token']; body={'external_event_id':'evt-100','event_type':'suspicious_login','severity':'High','host':'host-1','principal':'person@example.com','summary':'Repeated failures by person@example.com'}
 assert client.post(f"/api/ingest/{c['id']}",headers={'X-Connector-Token':'wrong'},json=body).status_code==401
 first=client.post(f"/api/ingest/{c['id']}",headers={'X-Connector-Token':token},json=body); assert first.status_code==202 and not first.json()['duplicate']
 replay=client.post(f"/api/ingest/{c['id']}",headers={'X-Connector-Token':token},json=body); assert replay.json()['duplicate'] is True
 detail=client.get('/api/incidents/'+first.json()['incident_id']).json(); assert detail['events'][0]['principal']=='[EMAIL REDACTED]'
 assert detail['events'][0]['summary'].count('person@example.com')==0
 assert len(client.get('/api/events?q=evt-100').json()['events'])==1
 assert len(client.get('/api/events?severity=Low').json()['events'])==0
 assert client.get('/api/health').json()['active_connectors']==1
 rotated=client.post(f"/api/connectors/{c['id']}/rotate").json()['token']
 assert client.post(f"/api/ingest/{c['id']}",headers={'X-Connector-Token':token},json={**body,'external_event_id':'evt-101'}).status_code==401
 assert client.post(f"/api/ingest/{c['id']}",headers={'X-Connector-Token':rotated},json=body).json()['duplicate'] is True
 assert client.patch(f"/api/connectors/{c['id']}?status=disabled").status_code==200
 assert client.post(f"/api/ingest/{c['id']}",headers={'X-Connector-Token':rotated},json={**body,'external_event_id':'evt-101'}).status_code==404
 connector=client.get('/api/connectors').json()['connectors'][0]; assert 'token_hash' not in connector and connector['event_count']==1

def test_case_notes_tasks_evidence_and_audit(tmp_path,monkeypatch):
 monkeypatch.setattr(api,'OPS_DB',tmp_path/'ops.sqlite'); api.initialize_ops()
 incident=client.post('/api/incidents',json={'title':'Suspicious token use','description':'Identity event requiring review','severity':'High','asset':'IDP-2'}); assert incident.status_code==201; ident=incident.json()['id']
 assert client.patch(f'/api/incidents/{ident}',json={'status':'Investigating','owner':'Analyst 1'}).json()['version']==2
 assert client.post(f'/api/incidents/{ident}/notes',json={'body':'Correlate sign-ins'}).status_code==201
 task=client.post(f'/api/incidents/{ident}/tasks',json={'title':'Review MFA events'}).json(); assert client.patch(f"/api/tasks/{task['id']}",json={'status':'done'}).json()['status']=='done'
 evidence=client.post(f'/api/incidents/{ident}/evidence',json={'filename':'auth.csv','description':'Identity export','sha256':'a'*64}); assert evidence.status_code==201
 detail=client.get(f'/api/incidents/{ident}').json(); assert len(detail['notes'])==1 and detail['tasks'][0]['status']=='done' and detail['evidence'][0]['sha256']=='a'*64
 assert any(x['event']=='evidence_registered' for x in client.get('/api/audit').json()['events'])

def test_migrates_existing_records_and_audit_history(tmp_path,monkeypatch):
 path=tmp_path/'legacy.sqlite'; db=sqlite3.connect(path)
 db.executescript('CREATE TABLE incidents(id TEXT PRIMARY KEY,payload_json TEXT NOT NULL); CREATE TABLE workflow_runs(run_id TEXT PRIMARY KEY,incident_id TEXT,status TEXT NOT NULL,risk INTEGER NOT NULL,created_at TEXT NOT NULL,result_json TEXT NOT NULL); CREATE TABLE audit_events(id INTEGER PRIMARY KEY,run_id TEXT NOT NULL,event TEXT NOT NULL,created_at TEXT NOT NULL,details_json TEXT NOT NULL);')
 payload={'id':'INC-KEEP','title':'Existing record','severity':'High','source':'EDR','time':'10:00 UTC','status':'Investigating','signal':'Preserve me','owner':'Ops'}
 db.execute('INSERT INTO incidents VALUES(?,?)',('INC-KEEP',json.dumps(payload))); db.execute('INSERT INTO workflow_runs VALUES(?,?,?,?,?,?)',('run-old','INC-KEEP','awaiting_review',55,'2025-01-01T00:00:00+00:00','{}')); db.execute('INSERT INTO audit_events VALUES(?,?,?,?,?)',(7,'run-old','prior_action','2025-01-01T00:00:00+00:00','{}')); db.commit(); db.close()
 monkeypatch.setattr(api,'OPS_DB',path); api.initialize_ops()
 with api.connect_ops() as db:
  assert db.execute("SELECT title FROM incidents WHERE id='INC-KEEP'").fetchone()[0]=='Existing record'
  assert db.execute("SELECT COUNT(*) FROM workflow_runs WHERE run_id='run-old'").fetchone()[0]==1
  row=db.execute('SELECT event,actor FROM audit_events WHERE id=7').fetchone(); assert tuple(row)==('prior_action','System')

def test_admin_token_gate_is_configurable(monkeypatch,tmp_path):
 monkeypatch.setattr(api,'OPS_DB',tmp_path/'ops.sqlite'); api.initialize_ops(); monkeypatch.setattr(api,'ADMIN_TOKEN','unit-test-secret')
 assert client.get('/api/incidents').status_code==401
 assert client.get('/api/incidents',headers={'Authorization':'Bearer unit-test-secret'}).status_code==200
 assert client.get('/api/health').status_code==200

def test_audit_is_append_only_and_intelligence_has_citations(tmp_path,monkeypatch):
 monkeypatch.setattr(api,'OPS_DB',tmp_path/'ops.sqlite'); api.initialize_ops()
 result=client.get('/api/intelligence').json(); assert result['count']>=5
 attack=next(x for x in result['sources'] if x.get('technique_id')=='T1059'); assert attack['url'].startswith('https://attack.mitre.org/')
 with api.connect_ops() as db:
  db.execute('INSERT INTO audit_events(event,actor,created_at,details_json) VALUES(?,?,?,?)',('test','Analyst',api.utc_now(),'{}'))
  row=db.execute("SELECT id FROM audit_events WHERE event='test'").fetchone()
  import pytest
  with pytest.raises(sqlite3.IntegrityError): db.execute('UPDATE audit_events SET actor=? WHERE id=?',('changed',row['id']))
  with pytest.raises(sqlite3.IntegrityError): db.execute('DELETE FROM audit_events WHERE id=?',(row['id'],))

def test_resolution_metric_uses_resolution_timestamp(tmp_path,monkeypatch):
 monkeypatch.setattr(api,'OPS_DB',tmp_path/'ops.sqlite'); api.initialize_ops()
 record=client.post('/api/incidents',json={'title':'Resolved case','description':'A persisted incident record','severity':'Low'}).json()
 assert client.get('/api/metrics').json()['mttr_hours'] is None
 closed=client.patch('/api/incidents/'+record['id'],json={'status':'Resolved'}).json(); assert closed['resolved_at'] is not None
 assert client.get('/api/metrics').json()['mttr_hours'] is not None

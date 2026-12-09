from __future__ import annotations
import hashlib,json,os,re,secrets,sqlite3,uuid
from datetime import datetime,timezone
from pathlib import Path
from typing import Optional,TypedDict
import chromadb
from fastapi import FastAPI,Header,HTTPException,Request
from fastapi.middleware.cors import CORSMiddleware
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END,START,StateGraph
from pydantic import BaseModel,Field
ROOT=Path(__file__).resolve().parents[1]; DATA=ROOT/'data'; DATA.mkdir(exist_ok=True)
OPS_DB=Path(os.getenv('AGENTSHIELD_DB',str(DATA/'agentshield.sqlite3'))); ADMIN_TOKEN=os.getenv('AGENTSHIELD_ADMIN_TOKEN',''); ENV=os.getenv('AGENTSHIELD_ENV','development').lower()
if ENV=='production' and not ADMIN_TOKEN: raise RuntimeError('AGENTSHIELD_ADMIN_TOKEN is required in production')
client=chromadb.PersistentClient(path=str(DATA/'chroma')); playbooks=client.get_or_create_collection('security_playbooks')
SOURCES=[
{'id':'attack-t1059','source':'MITRE ATT&CK','title':'Command and Scripting Interpreter','url':'https://attack.mitre.org/techniques/T1059/','technique_id':'T1059','text':'Adversaries may abuse command and script interpreters. Review process ancestry, command line, user context, script origin, endpoint timeline, and network connections. Preserve evidence and confirm scope before response.'},
{'id':'attack-t1078','source':'MITRE ATT&CK','title':'Valid Accounts','url':'https://attack.mitre.org/techniques/T1078/','technique_id':'T1078','text':'Adversaries may use valid accounts. Correlate sign-in location, device, MFA events, session history, privilege changes, and account owner.'},
{'id':'attack-t1059-001','source':'MITRE ATT&CK','title':'PowerShell','url':'https://attack.mitre.org/techniques/T1059/001/','technique_id':'T1059.001','text':'Review PowerShell execution policy, encoded commands, parent process, script block logs, user context, downloaded content, and outbound connections. Preserve relevant telemetry before containment.'},
{'id':'cisa-playbook','source':'CISA','title':'Incident Response Playbooks','url':'https://www.cisa.gov/resources-tools/resources/incident-response-playbooks','technique_id':'','text':'Establish incident scope and severity, coordinate response roles, preserve evidence, track decisions, and document recovery. Assign owners and record response actions with timestamps.'},
{'id':'nist-800-61r3','source':'NIST','title':'Incident Response Recommendations','url':'https://csrc.nist.gov/pubs/sp/800/61/r3/final','technique_id':'','text':'Integrate incident response into cybersecurity risk management. Prepare procedures, analyze events, prioritize response, coordinate communications, preserve evidence, and use metrics to improve outcomes.'},
{'id':'cisa-kev','source':'CISA','title':'Known Exploited Vulnerabilities Catalog','url':'https://www.cisa.gov/known-exploited-vulnerabilities-catalog','technique_id':'','text':'Prioritize remediation of vulnerabilities known to be exploited in the wild. Validate affected product versions, asset exposure, compensating controls, and remediation deadlines.'},
{'id':'ir-evidence','source':'CISA','title':'Evidence Preservation Guidance','url':'https://www.cisa.gov/resources-tools/resources/incident-response-playbooks','technique_id':'','text':'Preserve endpoint, identity, and network evidence before containment where operationally possible. Track the source, collector, timestamp, hash, access history, and decision context for evidence.'},
{'id':'ir-approval','source':'CISA','title':'Analyst Decision and Containment Review','url':'https://www.cisa.gov/resources-tools/resources/incident-response-playbooks','technique_id':'','text':'Document decision ownership, affected services, scope, expected impact, rollback criteria, and approval before containment. Maintain a timeline of response actions and recovery checks.'},
{'id':'attack-account-context','source':'MITRE ATT&CK','title':'Valid Account Investigation Context','url':'https://attack.mitre.org/techniques/T1078/','technique_id':'T1078','text':'Correlate unusual authentication with device identity, source network, MFA challenges, session age, privilege changes, and recent credential use. A technique match is context for investigation, not a confirmed incident attribution.'},
{'id':'playbook-0','source':'CISA','title':'Prioritize Known Exploited Vulnerabilities','url':'https://www.cisa.gov/known-exploited-vulnerabilities-catalog','technique_id':'','text':'For an actively exploited vulnerability, verify product version and internet exposure, assign a remediation owner, record compensating controls, and track completion against the applicable remediation window.'},
{'id':'playbook-1','source':'MITRE ATT&CK','title':'Investigate Valid Account Activity','url':'https://attack.mitre.org/techniques/T1078/','technique_id':'T1078','text':'Investigate legitimate credential use that may be abnormal by correlating sign-in geography, device, MFA events, session source, privilege changes, and account owner context.'},
{'id':'playbook-2','source':'MITRE ATT&CK','title':'Review Command and Script Execution','url':'https://attack.mitre.org/techniques/T1059/','technique_id':'T1059','text':'Inspect unusual shell and script execution, parent process, command line, user context, script origin, and outbound connections. Preserve endpoint telemetry before response actions.'},
{'id':'playbook-3','source':'CISA','title':'Coordinate Incident Response','url':'https://www.cisa.gov/resources-tools/resources/incident-response-playbooks','technique_id':'','text':'Coordinate incident scope, ownership, evidence preservation, response decisions, containment planning, communications, and recovery validation. Record each action with an accountable owner.'}]
def seed_intel(): playbooks.upsert(ids=[x['id'] for x in SOURCES],documents=[x['text'] for x in SOURCES],metadatas=[{k:v for k,v in x.items() if k!='text'} for x in SOURCES])
def connect_ops():
 db=sqlite3.connect(OPS_DB,timeout=30); db.row_factory=sqlite3.Row; db.execute('PRAGMA foreign_keys=ON'); return db
def utc_now(): return datetime.now(timezone.utc).isoformat()
def audit(db,event,actor='System',incident_id=None,run_id=None,details=None): db.execute('INSERT INTO audit_events(run_id,incident_id,event,actor,created_at,details_json) VALUES(?,?,?,?,?,?)',(run_id,incident_id,event,actor,utc_now(),json.dumps(details or {})))
def initialize_ops():
 with connect_ops() as db:
  tables={r['name'] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
  if 'incidents' in tables and 'payload_json' in {r['name'] for r in db.execute('PRAGMA table_info(incidents)')}: db.execute('ALTER TABLE incidents RENAME TO incidents_legacy_payload')
  if 'audit_events' in tables and 'actor' not in {r['name'] for r in db.execute('PRAGMA table_info(audit_events)')}: db.execute('ALTER TABLE audit_events RENAME TO audit_events_legacy')
  db.executescript('''
  CREATE TABLE IF NOT EXISTS app_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,title TEXT NOT NULL,description TEXT NOT NULL,severity TEXT NOT NULL,status TEXT NOT NULL,source TEXT NOT NULL,owner TEXT NOT NULL DEFAULT '',asset TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,updated_at TEXT NOT NULL,resolved_at TEXT,external_ref TEXT UNIQUE,version INTEGER NOT NULL DEFAULT 1,origin TEXT NOT NULL DEFAULT 'analyst');
  CREATE TABLE IF NOT EXISTS connectors(id TEXT PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL,status TEXT NOT NULL,token_hash TEXT NOT NULL,created_at TEXT NOT NULL,last_seen_at TEXT,event_count INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE IF NOT EXISTS security_events(id TEXT PRIMARY KEY,connector_id TEXT NOT NULL REFERENCES connectors(id),external_event_id TEXT NOT NULL,event_type TEXT NOT NULL,severity TEXT NOT NULL,occurred_at TEXT NOT NULL,received_at TEXT NOT NULL,host TEXT NOT NULL,principal TEXT NOT NULL,summary TEXT NOT NULL,raw_json TEXT NOT NULL,incident_id TEXT REFERENCES incidents(id),UNIQUE(connector_id,external_event_id));
  CREATE TABLE IF NOT EXISTS incident_notes(id TEXT PRIMARY KEY,incident_id TEXT NOT NULL REFERENCES incidents(id),body TEXT NOT NULL,author TEXT NOT NULL,created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS response_tasks(id TEXT PRIMARY KEY,incident_id TEXT NOT NULL REFERENCES incidents(id),title TEXT NOT NULL,owner TEXT NOT NULL,status TEXT NOT NULL,due_at TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY,incident_id TEXT NOT NULL REFERENCES incidents(id),filename TEXT NOT NULL,description TEXT NOT NULL,sha256 TEXT NOT NULL,source TEXT NOT NULL,added_by TEXT NOT NULL,created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS workflow_runs(run_id TEXT PRIMARY KEY,incident_id TEXT,status TEXT NOT NULL,risk INTEGER NOT NULL,created_at TEXT NOT NULL,result_json TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY AUTOINCREMENT,run_id TEXT,incident_id TEXT,event TEXT NOT NULL,actor TEXT NOT NULL,created_at TEXT NOT NULL,details_json TEXT NOT NULL);
  CREATE INDEX IF NOT EXISTS incident_status_idx ON incidents(status,severity,created_at); CREATE INDEX IF NOT EXISTS event_time_idx ON security_events(received_at); CREATE INDEX IF NOT EXISTS audit_time_idx ON audit_events(created_at);''')
  tables={r['name'] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
  incident_columns={r['name'] for r in db.execute('PRAGMA table_info(incidents)')}
  if 'resolved_at' not in incident_columns: db.execute('ALTER TABLE incidents ADD COLUMN resolved_at TEXT')
  if 'origin' not in incident_columns: db.execute("ALTER TABLE incidents ADD COLUMN origin TEXT NOT NULL DEFAULT 'legacy_import'")
  db.execute("INSERT OR REPLACE INTO app_meta(key,value) VALUES('schema_version','3')")
  if 'audit_events_legacy' in tables:
   for r in db.execute('SELECT * FROM audit_events_legacy').fetchall(): db.execute('INSERT INTO audit_events(id,run_id,event,actor,created_at,details_json) VALUES(?,?,?,?,?,?)',(r['id'],r['run_id'],r['event'],'System',r['created_at'],r['details_json']))
   db.execute('DROP TABLE audit_events_legacy')
  if 'incidents_legacy_payload' in tables:
   for r in db.execute('SELECT id,payload_json FROM incidents_legacy_payload').fetchall():
    p=json.loads(r['payload_json']); sev=p.get('severity','Medium').title(); sev=sev if sev in {'Critical','High','Medium','Low'} else 'Medium'; status=p.get('status','Needs review').title(); status=status if status in {'New','Needs review','Investigating','Contained','Resolved','Closed'} else 'Needs review'; now=utc_now()
    db.execute('INSERT OR IGNORE INTO incidents(id,title,description,severity,status,source,owner,asset,created_at,updated_at,origin) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(p.get('id',r['id']),p.get('title','Imported incident'),p.get('signal',p.get('description','')),sev,status,p.get('source','Imported'),p.get('owner',''),p.get('asset',''),now,now,'legacy_import'))
   db.execute('DROP TABLE incidents_legacy_payload')
  if db.execute('SELECT COUNT(*) FROM incidents').fetchone()[0]==0:
   for p in [('INC-2048','Suspicious PowerShell from finance workstation','Encoded command launched by office process; repeated identity failures.','High','Needs review','EDR','Security Operations','FIN-WS-14'),('INC-2047','Unusual privileged sign-in location','Admin login from new ASN after multiple failed attempts; MFA completed.','Medium','Investigating','Identity','Identity team','IDP-01'),('INC-2046','Known exploited library on internet-facing host','CISA KEV match on exposed service; patch state unknown.','Critical','Needs review','Vulnerability scanner','Platform Security','WEB-02')]:
    now=utc_now(); db.execute('INSERT INTO incidents(id,title,description,severity,status,source,owner,asset,created_at,updated_at,origin) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(*p,now,now,'workspace_initialization')); audit(db,'incident_created','System',p[0],details={'origin':'workspace initialization'})
  db.execute('CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,"audit log is append only"); END'); db.execute('CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT,"audit log is append only"); END')
 seed_intel()
initialize_ops()
class State(TypedDict,total=False): incident_id:str; text:str; pii_redacted:bool; findings:list; risk:int; factors:list; recommendation:str; status:str; steps:list
class RunRequest(BaseModel): text:str=Field(min_length=3,max_length=20000); incident_id:Optional[str]=None
class IncidentCreate(BaseModel): title:str=Field(min_length=3,max_length=240); description:str=Field(min_length=3,max_length=20000); severity:str='Medium'; source:str='Analyst'; owner:str=''; asset:str=''
class IncidentUpdate(BaseModel): status:Optional[str]=None; severity:Optional[str]=None; owner:Optional[str]=None; title:Optional[str]=None; description:Optional[str]=None
class ConnectorCreate(BaseModel): name:str=Field(min_length=2,max_length=120); kind:str=Field(min_length=2,max_length=60)
class IngestEvent(BaseModel): external_event_id:str=Field(min_length=1,max_length=200); event_type:str=Field(min_length=1,max_length=120); severity:str='Medium'; occurred_at:Optional[datetime]=None; host:str=Field(default='',max_length=250); principal:str=Field(default='',max_length=250); summary:str=Field(min_length=3,max_length=10000); create_incident:bool=False
class NoteCreate(BaseModel): body:str=Field(min_length=1,max_length=10000)
class TaskCreate(BaseModel): title:str=Field(min_length=2,max_length=300); owner:str=''; due_at:Optional[datetime]=None
class TaskUpdate(BaseModel): status:str
class EvidenceCreate(BaseModel): filename:str=Field(min_length=1,max_length=255); description:str=Field(min_length=1,max_length=2000); sha256:str=Field(pattern=r'^[a-fA-F0-9]{64}$')
app=FastAPI(title='AgentShield Security Operations',version='2.0.0')
origins=[x.strip() for x in os.getenv('AGENTSHIELD_CORS_ORIGINS','http://localhost:5175,http://127.0.0.1:5175').split(',') if x.strip()]
app.add_middleware(CORSMiddleware,allow_origins=origins,allow_methods=['GET','POST','PATCH','OPTIONS'],allow_headers=['Authorization','Content-Type','X-Connector-Token'])
@app.middleware('http')
async def protect_api(request:Request,call_next):
 if ADMIN_TOKEN and request.url.path.startswith('/api/') and request.url.path!='/api/health' and not request.url.path.startswith('/api/ingest/'):
  if request.headers.get('Authorization')!=f'Bearer {ADMIN_TOKEN}': return __import__('starlette.responses').responses.JSONResponse({'detail':'Authentication required'},status_code=401)
 return await call_next(request)
def incident_detail(db,ident):
 r=db.execute('SELECT * FROM incidents WHERE id=?',(ident,)).fetchone()
 if not r: raise HTTPException(404,'Incident not found')
 d=dict(r)
 for key,sql in [('events','SELECT id,event_type,severity,occurred_at,received_at,host,principal,summary FROM security_events WHERE incident_id=? ORDER BY received_at DESC'),('notes','SELECT * FROM incident_notes WHERE incident_id=? ORDER BY created_at DESC'),('tasks','SELECT * FROM response_tasks WHERE incident_id=? ORDER BY created_at DESC'),('evidence','SELECT * FROM evidence WHERE incident_id=? ORDER BY created_at DESC'),('timeline','SELECT id,event,actor,created_at,details_json FROM audit_events WHERE incident_id=? ORDER BY created_at DESC')]: d[key]=[dict(x) for x in db.execute(sql,(ident,))]
 return d
def public_connector(r): d=dict(r); d.pop('token_hash',None); return d
@app.get('/api/health')
def health():
 with connect_ops() as db:
  n=db.execute('SELECT COUNT(*) FROM incidents').fetchone()[0]; active=db.execute("SELECT COUNT(*) FROM connectors WHERE status='active' AND last_seen_at IS NOT NULL").fetchone()[0]; enabled=db.execute("SELECT COUNT(*) FROM connectors WHERE status='active'").fetchone()[0]
 return {'status':'ok','runtime':'LangGraph deterministic graph','vector_db':'ChromaDB','playbooks':playbooks.count(),'database':'SQLite','access_controlled':bool(ADMIN_TOKEN),'incident_records':n,'active_connectors':active,'enabled_connectors':enabled,'environment':ENV}
@app.get('/api/metrics')
def metrics():
 with connect_ops() as db:
  sev=[dict(r) for r in db.execute('SELECT severity name,COUNT(*) value FROM incidents GROUP BY severity')]; status=[dict(r) for r in db.execute('SELECT status name,COUNT(*) value FROM incidents GROUP BY status')]
  days=[dict(r) for r in db.execute("SELECT substr(created_at,1,10) day,COUNT(*) count FROM incidents WHERE created_at>=datetime('now','-6 days') AND origin IN ('connector','analyst') GROUP BY day ORDER BY day")]
  enabled=db.execute("SELECT COUNT(*) FROM connectors WHERE status='active'").fetchone()[0]; active=db.execute("SELECT COUNT(*) FROM connectors WHERE status='active' AND last_seen_at IS NOT NULL").fetchone()[0]; ev=db.execute('SELECT COUNT(*) FROM security_events').fetchone()[0]; runs_n=db.execute('SELECT COUNT(*) FROM workflow_runs').fetchone()[0]; tasks=db.execute("SELECT COUNT(*) FROM response_tasks WHERE status!='done'").fetchone()[0]
  opened=db.execute("SELECT COUNT(*) FROM incidents WHERE status NOT IN ('Resolved','Closed')").fetchone()[0]; pending=db.execute("SELECT COUNT(*) FROM incidents WHERE status IN ('New','Needs review')").fetchone()[0]; closed=[r['h'] for r in db.execute("SELECT (julianday(resolved_at)-julianday(created_at))*24 h FROM incidents WHERE resolved_at IS NOT NULL AND origin IN ('connector','analyst')")]
 return {'open':opened,'critical':next((x['value'] for x in sev if x['name']=='Critical'),0),'awaiting_review':pending,'workflow_runs':runs_n,'severity':sev,'status':status,'events':days,'active_connectors':active,'enabled_connectors':enabled,'ingested_events':ev,'open_tasks':tasks,'mttr_hours':round(sorted(closed)[len(closed)//2],1) if closed else None,'data_scope':'workspace_database','updated_at':utc_now()}
@app.get('/api/incidents')
def incidents(q:str='',severity:str='',status:str='',limit:int=200,offset:int=0):
 if not 1<=limit<=500 or offset<0: raise HTTPException(422,'Invalid pagination')
 clauses=[]; args=[]
 if q.strip(): clauses.append('(id LIKE ? OR title LIKE ? OR description LIKE ? OR asset LIKE ?)'); args.extend([f'%{q.strip()}%']*4)
 if severity: clauses.append('severity=?'); args.append(severity)
 if status: clauses.append('status=?'); args.append(status)
 where=(' WHERE '+' AND '.join(clauses)) if clauses else ''
 with connect_ops() as db:
  total=db.execute('SELECT COUNT(*) FROM incidents'+where,args).fetchone()[0]; rows=[dict(r) for r in db.execute('SELECT * FROM incidents'+where+' ORDER BY CASE severity WHEN "Critical" THEN 0 WHEN "High" THEN 1 WHEN "Medium" THEN 2 ELSE 3 END,created_at DESC LIMIT ? OFFSET ?',(*args,limit,offset))]
 return {'incidents':rows,'total':total,'limit':limit,'offset':offset}
@app.post('/api/incidents',status_code=201)
def create_incident(body:IncidentCreate,x_actor:str=Header(default='Analyst')):
 if body.severity not in {'Critical','High','Medium','Low'}: raise HTTPException(422,'Invalid severity')
 ident='INC-'+uuid.uuid4().hex[:8].upper(); now=utc_now()
 with connect_ops() as db:
  db.execute('INSERT INTO incidents(id,title,description,severity,status,source,owner,asset,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',(ident,body.title,body.description,body.severity,'New',body.source,body.owner,body.asset,now,now)); audit(db,'incident_created',x_actor,ident,details={'source':body.source}); return incident_detail(db,ident)
@app.get('/api/incidents/{incident_id}')
def get_incident(incident_id:str):
 with connect_ops() as db: return incident_detail(db,incident_id)
@app.patch('/api/incidents/{incident_id}')
def update_incident(incident_id:str,body:IncidentUpdate,x_actor:str=Header(default='Analyst')):
 values=body.model_dump(exclude_none=True)
 if not values: raise HTTPException(422,'Provide at least one field')
 if 'severity' in values and values['severity'] not in {'Critical','High','Medium','Low'}: raise HTTPException(422,'Invalid severity')
 if 'status' in values and values['status'] not in {'New','Needs review','Investigating','Contained','Resolved','Closed'}: raise HTTPException(422,'Invalid status')
 with connect_ops() as db:
  old=db.execute('SELECT version FROM incidents WHERE id=?',(incident_id,)).fetchone()
  if not old: raise HTTPException(404,'Incident not found')
  values.update(updated_at=utc_now(),version=old['version']+1)
  if 'status' in values: values['resolved_at']=utc_now() if values['status'] in {'Resolved','Closed'} else None
  sql=', '.join(f'{k}=?' for k in values); db.execute(f'UPDATE incidents SET {sql} WHERE id=?',(*values.values(),incident_id)); audit(db,'incident_updated',x_actor,incident_id,details={'changes':values}); return incident_detail(db,incident_id)
@app.post('/api/incidents/{incident_id}/notes',status_code=201)
def add_note(incident_id:str,body:NoteCreate,x_actor:str=Header(default='Analyst')):
 with connect_ops() as db:
  if not db.execute('SELECT 1 FROM incidents WHERE id=?',(incident_id,)).fetchone(): raise HTTPException(404,'Incident not found')
  ident=str(uuid.uuid4()); db.execute('INSERT INTO incident_notes VALUES(?,?,?,?,?)',(ident,incident_id,body.body,x_actor,utc_now())); audit(db,'note_added',x_actor,incident_id,details={'note_id':ident}); return dict(db.execute('SELECT * FROM incident_notes WHERE id=?',(ident,)).fetchone())
@app.post('/api/incidents/{incident_id}/tasks',status_code=201)
def add_task(incident_id:str,body:TaskCreate,x_actor:str=Header(default='Analyst')):
 with connect_ops() as db:
  if not db.execute('SELECT 1 FROM incidents WHERE id=?',(incident_id,)).fetchone(): raise HTTPException(404,'Incident not found')
  ident=str(uuid.uuid4()); now=utc_now(); due=body.due_at.isoformat() if body.due_at else None; db.execute('INSERT INTO response_tasks VALUES(?,?,?,?,?,?,?,?)',(ident,incident_id,body.title,body.owner,'open',due,now,now)); audit(db,'task_created',x_actor,incident_id,details={'task_id':ident}); return dict(db.execute('SELECT * FROM response_tasks WHERE id=?',(ident,)).fetchone())
@app.patch('/api/tasks/{task_id}')
def update_task(task_id:str,body:TaskUpdate,x_actor:str=Header(default='Analyst')):
 if body.status not in {'open','in_progress','done'}: raise HTTPException(422,'Invalid task status')
 with connect_ops() as db:
  r=db.execute('SELECT * FROM response_tasks WHERE id=?',(task_id,)).fetchone()
  if not r: raise HTTPException(404,'Task not found')
  db.execute('UPDATE response_tasks SET status=?,updated_at=? WHERE id=?',(body.status,utc_now(),task_id)); audit(db,'task_updated',x_actor,r['incident_id'],details={'task_id':task_id,'status':body.status}); return dict(db.execute('SELECT * FROM response_tasks WHERE id=?',(task_id,)).fetchone())
@app.post('/api/incidents/{incident_id}/evidence',status_code=201)
def add_evidence(incident_id:str,body:EvidenceCreate,x_actor:str=Header(default='Analyst')):
 with connect_ops() as db:
  if not db.execute('SELECT 1 FROM incidents WHERE id=?',(incident_id,)).fetchone(): raise HTTPException(404,'Incident not found')
  ident=str(uuid.uuid4()); now=utc_now(); db.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)',(ident,incident_id,body.filename,body.description,body.sha256.lower(),'Analyst upload reference',x_actor,now)); audit(db,'evidence_registered',x_actor,incident_id,details={'evidence_id':ident,'sha256':body.sha256.lower()}); return dict(db.execute('SELECT * FROM evidence WHERE id=?',(ident,)).fetchone())
@app.get('/api/events')
def events(limit:int=200,q:str='',severity:str='',connector_id:str=''):
 if not 1<=limit<=1000: raise HTTPException(422,'Invalid limit')
 clauses=[]; args=[]
 if q.strip(): clauses.append('(external_event_id LIKE ? OR event_type LIKE ? OR summary LIKE ? OR host LIKE ? OR principal LIKE ?)'); args.extend([f'%{q.strip()}%']*5)
 if severity: clauses.append('severity=?'); args.append(severity)
 if connector_id: clauses.append('connector_id=?'); args.append(connector_id)
 where=(' WHERE '+' AND '.join(clauses)) if clauses else ''
 with connect_ops() as db: return {'events':[dict(r) for r in db.execute('SELECT * FROM security_events'+where+' ORDER BY received_at DESC LIMIT ?',(*args,limit))]}
@app.get('/api/connectors')
def connectors():
 with connect_ops() as db: return {'connectors':[public_connector(r) for r in db.execute('SELECT * FROM connectors ORDER BY created_at DESC')]}
@app.post('/api/connectors',status_code=201)
def create_connector(body:ConnectorCreate,x_actor:str=Header(default='Analyst')):
 ident='con_'+uuid.uuid4().hex[:12]; token='ash_'+secrets.token_urlsafe(32); now=utc_now()
 with connect_ops() as db:
  db.execute('INSERT INTO connectors(id,name,kind,status,token_hash,created_at) VALUES(?,?,?,?,?,?)',(ident,body.name,body.kind,'active',hashlib.sha256(token.encode()).hexdigest(),now)); audit(db,'connector_created',x_actor,details={'connector_id':ident,'kind':body.kind}); row=db.execute('SELECT * FROM connectors WHERE id=?',(ident,)).fetchone()
 return {'connector':public_connector(row),'token':token}
@app.post('/api/connectors/{connector_id}/rotate')
def rotate_connector(connector_id:str,x_actor:str=Header(default='Analyst')):
 token='ash_'+secrets.token_urlsafe(32)
 with connect_ops() as db:
  if not db.execute('SELECT 1 FROM connectors WHERE id=?',(connector_id,)).fetchone(): raise HTTPException(404,'Connector not found')
  db.execute('UPDATE connectors SET token_hash=? WHERE id=?',(hashlib.sha256(token.encode()).hexdigest(),connector_id)); audit(db,'connector_token_rotated',x_actor,details={'connector_id':connector_id}); return {'connector_id':connector_id,'token':token}
@app.patch('/api/connectors/{connector_id}')
def set_connector_status(connector_id:str,status:str,x_actor:str=Header(default='Analyst')):
 if status not in {'active','disabled'}: raise HTTPException(422,'Status must be active or disabled')
 with connect_ops() as db:
  cur=db.execute('UPDATE connectors SET status=? WHERE id=?',(status,connector_id))
  if not cur.rowcount: raise HTTPException(404,'Connector not found')
  audit(db,'connector_status_changed',x_actor,details={'connector_id':connector_id,'status':status}); return public_connector(db.execute('SELECT * FROM connectors WHERE id=?',(connector_id,)).fetchone())
@app.post('/api/ingest/{connector_id}',status_code=202)
def ingest_event(connector_id:str,body:IngestEvent,x_connector_token:str=Header(default='')):
 with connect_ops() as db:
  row=db.execute('SELECT * FROM connectors WHERE id=?',(connector_id,)).fetchone()
  if not row or row['status']!='active': raise HTTPException(404,'Active connector not found')
  supplied=hashlib.sha256(x_connector_token.encode()).hexdigest()
  if not secrets.compare_digest(supplied,row['token_hash']): raise HTTPException(401,'Invalid connector token')
  duplicate=db.execute('SELECT id,incident_id FROM security_events WHERE connector_id=? AND external_event_id=?',(connector_id,body.external_event_id)).fetchone()
  if duplicate: return {'accepted':True,'duplicate':True,'event_id':duplicate['id'],'incident_id':duplicate['incident_id']}
  sev=body.severity.title()
  if sev not in {'Critical','High','Medium','Low'}: raise HTTPException(422,'Invalid severity')
  now=utc_now(); eid=str(uuid.uuid4()); summary=re.sub(r'\b[\w.+-]+@[\w.-]+\.\w+\b','[EMAIL REDACTED]',body.summary); iid=None
  if body.create_incident or sev in {'Critical','High'}:
   iid='INC-'+uuid.uuid4().hex[:8].upper(); db.execute('INSERT INTO incidents(id,title,description,severity,status,source,owner,asset,created_at,updated_at,external_ref,origin) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(iid,body.event_type,summary,sev,'New',row['kind'],'',body.host,now,now,f'{connector_id}:{body.external_event_id}','connector')); audit(db,'incident_created_from_event','Connector',iid,details={'connector_id':connector_id,'external_event_id':body.external_event_id})
  occurred=(body.occurred_at or datetime.now(timezone.utc)).isoformat(); principal=re.sub(r'\b[\w.+-]+@[\w.-]+\.\w+\b','[EMAIL REDACTED]',body.principal); clean=body.model_dump(mode='json'); clean['summary']=summary; clean['principal']=principal
  db.execute('INSERT INTO security_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(eid,connector_id,body.external_event_id,body.event_type,sev,occurred,now,body.host,principal,summary,json.dumps(clean),iid)); db.execute('UPDATE connectors SET last_seen_at=?,event_count=event_count+1 WHERE id=?',(now,connector_id)); audit(db,'event_ingested','Connector',iid,details={'connector_id':connector_id,'event_id':eid}); return {'accepted':True,'duplicate':False,'event_id':eid,'incident_id':iid}
def validate(s):
 if not s.get('text','').strip(): raise ValueError('Incident text cannot be empty')
 return {'steps':['schema validation']}
def redact(s):
 t=re.sub(r'\b[\w.+-]+@[\w.-]+\.\w+\b','[EMAIL REDACTED]',s['text']); t=re.sub(r'\b\d{3}-\d{2}-\d{4}\b','[ID REDACTED]',t); return {'text':t,'pii_redacted':s.get('pii_redacted',False) or t!=s['text'],'steps':s.get('steps',[])+['local PII masking before checkpoint']}
def retrieve(s):
 r=playbooks.query(query_texts=[s['text']],n_results=min(3,playbooks.count())); docs=r['documents'][0] if r.get('documents') else []; metas=r['metadatas'][0] if r.get('metadatas') else []; return {'findings':[{'text':d,**m} for d,m in zip(docs,metas)],'steps':s['steps']+['ChromaDB response reference retrieval']}
def score(s):
 t=s['text'].lower(); rules=[('failed','Repeated authentication failures',20),('admin','Privileged account context',20),('powershell','Unusual script execution',20),('ransom','Ransomware indicator',25),('exfil','Possible data exfiltration',20)]; factors=[{'signal':n,'points':p} for k,n,p in rules if k in t]; return {'risk':min(100,35+sum(x['points'] for x in factors)),'factors':factors,'steps':s['steps']+['deterministic risk rubric']}
def draft(s): return {'recommendation':'Preserve relevant evidence, verify scope and asset ownership, correlate identity and endpoint telemetry, then request analyst approval before containment.','status':'awaiting_review','steps':s['steps']+['human review gate']}
def build_graph(checkpointer):
 builder=StateGraph(State)
 for n,f in [('validate',validate),('redact',redact),('retrieve',retrieve),('score',score),('draft',draft)]: builder.add_node(n,f)
 builder.add_edge(START,'validate'); builder.add_edge('validate','redact'); builder.add_edge('redact','retrieve'); builder.add_edge('retrieve','score'); builder.add_edge('score','draft'); builder.add_edge('draft',END)
 return builder.compile(checkpointer=checkpointer)
checkpoint_conn=sqlite3.connect(str(DATA/'runs.sqlite'),check_same_thread=False); checkpointer=SqliteSaver(checkpoint_conn); checkpointer.setup(); graph=build_graph(checkpointer)
def get_run(run_id:str):
 with connect_ops() as db: r=db.execute('SELECT result_json FROM workflow_runs WHERE run_id=?',(run_id,)).fetchone()
 if not r: raise HTTPException(404,'Workflow run not found')
 return json.loads(r['result_json'])
@app.post('/api/triage')
def triage(body:RunRequest,x_actor:str=Header(default='Analyst')):
 if body.incident_id:
  with connect_ops() as db:
   if not db.execute('SELECT 1 FROM incidents WHERE id=?',(body.incident_id,)).fetchone(): raise HTTPException(404,'Incident not found')
 rid=str(uuid.uuid4()); safe=re.sub(r'\b[\w.+-]+@[\w.-]+\.\w+\b','[EMAIL REDACTED]',body.text); safe=re.sub(r'\b\d{3}-\d{2}-\d{4}\b','[ID REDACTED]',safe); result=graph.invoke({'incident_id':rid,'text':safe,'pii_redacted':safe!=body.text,'steps':[]},config={'configurable':{'thread_id':rid}}); payload={'run_id':rid,**result,'incident_id':body.incident_id}; stamp=utc_now()
 with connect_ops() as db: db.execute('INSERT INTO workflow_runs VALUES(?,?,?,?,?,?)',(rid,body.incident_id,payload['status'],payload['risk'],stamp,json.dumps(payload))); audit(db,'triage_completed',x_actor,body.incident_id,rid,{'risk':payload['risk'],'pii_redacted':payload['pii_redacted']})
 return payload
@app.get('/api/runs')
def runs():
 with connect_ops() as db: return {'runs':[dict(r) for r in db.execute('SELECT run_id,incident_id,status,risk,created_at FROM workflow_runs ORDER BY created_at DESC LIMIT 200')]}
@app.get('/api/runs/{run_id}')
def run_detail(run_id:str): return get_run(run_id)
@app.post('/api/runs/{run_id}/decision')
def decide_run(run_id:str,decision:str,note:str='',x_actor:str=Header(default='Analyst')):
 if decision not in {'approved','rejected'}: raise HTTPException(422,'Decision must be approved or rejected')
 p=get_run(run_id)
 if p['status']!='awaiting_review': raise HTTPException(409,'Workflow run is not awaiting review')
 p['status']=decision
 with connect_ops() as db: db.execute('UPDATE workflow_runs SET status=?,result_json=? WHERE run_id=?',(decision,json.dumps(p),run_id)); audit(db,'analyst_'+decision,x_actor,p.get('incident_id'),run_id,{'note':note,'containment_executed':False})
 return {'run_id':run_id,'status':decision,'note':'Analyst decision recorded. No external containment action was executed.'}
@app.post('/api/approve/{run_id}')
def approve(run_id:str): return decide_run(run_id,'approved',x_actor='Analyst')
@app.get('/api/intelligence')
def intelligence(q:str='',limit:int=100):
 if not 1<=limit<=250: raise HTTPException(422,'Invalid limit')
 if q.strip():
  r=playbooks.query(query_texts=[q],n_results=min(10,playbooks.count())); items=[{'text':d,**m} for d,m in zip(r['documents'][0],r['metadatas'][0])]
 else: items=[{'text':x['text'],**{k:v for k,v in x.items() if k!='text'}} for x in SOURCES]
 return {'sources':items[:limit],'count':len(items)}
@app.post('/api/intelligence/refresh')
def refresh_intelligence(x_actor:str=Header(default='Analyst')):
 seed_intel()
 with connect_ops() as db: audit(db,'intelligence_index_refreshed',x_actor,details={'source_count':len(SOURCES)})
 return {'indexed':playbooks.count(),'sources':len(SOURCES)}
@app.get('/api/search')
def search(q:str,limit:int=3):
 if len(q.strip())<2: raise HTTPException(422,'Enter at least two characters')
 if not 1<=limit<=10: raise HTTPException(422,'Limit must be between 1 and 10')
 r=playbooks.query(query_texts=[q],n_results=min(limit,playbooks.count())); return {'query':q,'results':[{'text':d,**m} for d,m in zip(r['documents'][0],r['metadatas'][0])]}
@app.get('/api/audit')
def audit_log(limit:int=200):
 if not 1<=limit<=1000: raise HTTPException(422,'Invalid limit')
 with connect_ops() as db: rows=db.execute('SELECT * FROM audit_events ORDER BY created_at DESC,id DESC LIMIT ?',(limit,)).fetchall()
 return {'events':[{'id':r['id'],'run_id':r['run_id'],'incident_id':r['incident_id'],'event':r['event'],'actor':r['actor'],'created_at':r['created_at'],'details':json.loads(r['details_json'])} for r in rows]}



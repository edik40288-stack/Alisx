
from __future__ import annotations
import json, threading, urllib.request, urllib.error, os, socket, shutil, subprocess, sys
from pathlib import Path
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
USERS={"A":{"id":"100","email":"a@example.test","role":"user","account_id":"acctA","document_id":"docA","tenant_id":"tenantA","secret":"A_PRIVATE"},"B":{"id":"200","email":"b@example.test","role":"user","account_id":"acctB","document_id":"docB","tenant_id":"tenantB","secret":"B_PRIVATE"},"LOW":{"id":"300","email":"low@example.test","role":"low","account_id":"acctLOW","document_id":"docLOW","tenant_id":"tenantLOW","secret":"LOW_PRIVATE"}}
DOCS={"docA":{"id":"docA","owner_id":"100","tenant_id":"tenantA","title":"A document","secret":"DOC_A_SECRET"},"docB":{"id":"docB","owner_id":"200","tenant_id":"tenantB","title":"B document","secret":"DOC_B_SECRET"},"docLOW":{"id":"docLOW","owner_id":"300","tenant_id":"tenantLOW","title":"LOW document","secret":"DOC_LOW_SECRET"}}
class H(BaseHTTPRequestHandler):
 def log_message(self,*a): pass
 def _actor(self):
  c=self.headers.get('Cookie','')
  return 'B' if 'actor=B' in c else 'LOW' if 'actor=LOW' in c else 'A' if 'actor=A' in c else 'NO_AUTH'
 def _json(self,code,obj,extra=None):
  body=json.dumps(obj).encode(); self.send_response(code); self.send_header('Content-Type','application/json')
  if extra:
   for k,v in extra.items(): self.send_header(k,v)
  self.end_headers(); self.wfile.write(body)
 def do_GET(self):
  actor=self._actor(); p=urlparse(self.path).path
  if p=='/api/private': return self._json(200,{"private":True,"account_id":"acctA","secret":"A_PRIVATE"})
  if p=='/api/me':
   if actor=='NO_AUTH': return self._json(401,{"error":"login"})
   return self._json(200,USERS.get(actor,USERS['A']))
  if p.startswith('/api/users/'):
   uid=p.rsplit('/',1)[-1]; user=next((v for v in USERS.values() if v['id']==uid),None)
   if not user: return self._json(404,{"error":"not found"})
   if actor=='NO_AUTH': return self._json(401,{"error":"login"})
   return self._json(200,user)
  if p.startswith('/api/documents/'):
   did=p.rsplit('/',1)[-1]; doc=DOCS.get(did)
   if not doc: return self._json(404,{"error":"not found"})
   if actor=='NO_AUTH': return self._json(401,{"error":"login"})
   return self._json(200,doc)
  if p=='/api/admin/stats':
   if actor=='NO_AUTH': return self._json(401,{"error":"login"})
   return self._json(200,{"admin":True,"tenant_id":"tenantA","secret":"ADMIN_STATS"})
  if p=='/graphql': return self._json(200,{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}})
  return self._json(404,{"error":"not found"})
 def do_POST(self):
  if urlparse(self.path).path=='/graphql': return self.do_GET()
  return self._json(404,{"error":"not found"})
 def do_PATCH(self):
  actor=self._actor(); p=urlparse(self.path).path; ln=int(self.headers.get('Content-Length','0') or 0); raw=self.rfile.read(ln).decode() if ln else '{}'
  try: data=json.loads(raw or '{}')
  except Exception: data={}
  if p.startswith('/api/users/'):
   uid=p.rsplit('/',1)[-1]; user=next((dict(v) for v in USERS.values() if v['id']==uid),None)
   if not user: return self._json(404,{"error":"not found"})
   user.update(data); return self._json(200,user)
  if p.startswith('/api/orders/'):
   oid=p.rsplit('/',1)[-1]; out={"id":oid,"owner_id":USERS.get(actor,USERS['A'])['id'],"amount":data.get('amount',100),"status":data.get('status','draft'),"state":data.get('state','draft'),"secret":"ORDER_SECRET"}; return self._json(200,out)
  return self._json(404,{"error":"not found"})
 def do_OPTIONS(self):
  origin=self.headers.get('Origin',''); self.send_response(204); self.send_header('Access-Control-Allow-Origin',origin or '*'); self.send_header('Access-Control-Allow-Credentials','true'); self.send_header('Access-Control-Allow-Methods','GET,POST,PATCH,DELETE,OPTIONS'); self.end_headers()
def free_port():
 s=socket.socket(); s.bind(('127.0.0.1',0)); port=s.getsockname()[1]; s.close(); return port
def req(method,url,actor=None,body=None,headers=None):
 h=headers or {}
 if actor: h['Cookie']=f'actor={actor}'
 data=None
 if body is not None: data=json.dumps(body).encode(); h['Content-Type']='application/json'
 r=urllib.request.Request(url,data=data,method=method,headers=h)
 try:
  with urllib.request.urlopen(r,timeout=5) as resp: txt=resp.read().decode(); return resp.status,dict(resp.headers),txt
 except urllib.error.HTTPError as e: txt=e.read().decode(); return e.code,dict(e.headers),txt
def write_capture(root,actor,rows):
 with (root/f'captured_requests_{actor}.jsonl').open('w',encoding='utf-8') as f:
  for row in rows: f.write(json.dumps(row)+'\n')
 state={"actor":actor,"cookies":[{"name":"actor","value":actor,"domain":"127.0.0.1","path":"/"}],"origins":[],"captured_requests_count":len(rows)}
 (root/f'session_{actor}.secrets.json').write_text(json.dumps(state),encoding='utf-8')
def row(actor,method,url,body=None):
 st,h,txt=req(method,url,actor,body); return {"actor":actor,"request_id":f'{actor}-{method}-{url}',"url":url,"method":method,"headers":{"Cookie":f"actor={actor}","Content-Type":"application/json"},"postData":json.dumps(body) if body is not None else None,"resourceType":"Fetch","response":{"status":st,"headers":h,"mimeType":"application/json","body_sample":txt,"body_sha256":""}}
def main():
 port=free_port(); server=ThreadingHTTPServer(('127.0.0.1',port),H); threading.Thread(target=server.serve_forever,daemon=True).start(); base=f'http://127.0.0.1:{port}'
 out=ROOT/'out'/'stage1'
 if (ROOT/'out').exists(): shutil.rmtree(ROOT/'out')
 out.mkdir(parents=True)
 for actor,uid,doc in [('A','100','docA'),('B','200','docB'),('LOW','300','docLOW')]:
  rows=[row(actor,'GET',f'{base}/api/me'),row(actor,'GET',f'{base}/api/users/{uid}'),row(actor,'GET',f'{base}/api/documents/{doc}'),row(actor,'GET',f'{base}/api/private'),row(actor,'GET',f'{base}/api/admin/stats'),row(actor,'POST',f'{base}/graphql',{"query":"query Me { me { id email } }"}),row(actor,'PATCH',f'{base}/api/users/{uid}',{"nickname":"n"}),row(actor,'PATCH',f'{base}/api/orders/order-{uid}',{"amount":100,"status":"draft"})]
  write_capture(out,actor,rows)
 env_text = "\n".join([f"ALISX_TARGET_URL={base}/","ALISX_ALLOWED_HOSTS=127.0.0.1","ALISX_STAGE1_OUTPUT_DIR=out/stage1","ALISX_STAGE2_CONTEXT_PATH=out/stage1/target_context_schema.json","ALISX_STAGE2_OUTPUT_DIR=out/stage2","ALISX_STAGE2_SESSION_STATE_PATH=out/stage1/session_A.secrets.json","ALISX_STAGE2_CONFIRM_AUTHORIZED_TARGET=true","ALISX_STAGE2_ENABLE_NETWORK=true","ALISX_STAGE2_MODE=run","ALISX_STAGE2_STORE_RESPONSE_BODIES=true","ALISX_STAGE2_ALLOWED_METHODS=GET,POST,PUT,PATCH,DELETE,OPTIONS,HEAD","ALISX_STAGE2_MAX_TOTAL_REQUESTS=5000","ALISX_STAGE2_RATE_LIMIT_RPS=100","ALISX_PRO_SESSION_A_PATH=out/stage1/session_A.secrets.json","ALISX_PRO_SESSION_B_PATH=out/stage1/session_B.secrets.json","ALISX_PRO_SESSION_LOW_PATH=out/stage1/session_LOW.secrets.json","ALISX_PROFESSIONAL_REAL_MATRIX_V9_ENABLED=true","ALISX_PROFESSIONAL_REAL_MATRIX_V9_REPLACE_STAGE2=true","ALISX_PROFESSIONAL_V6_ENABLED=false","ALISX_PRO_WORKFLOW_INGEST_ENABLED=true","ALISX_V9_REQUIRE_MULTI_ACTOR=true","ALISX_V9_SELECTOR_MIN_SCORE=75","ALISX_V9_VERIFY_FINDINGS=true","ALISX_V9_VERIFY_REPLAY_COUNT=1"])+"\n"
 (ROOT/'.env').write_text(env_text,encoding='utf-8')
 res=subprocess.run([sys.executable,'-m','alisx_pipeline.cli','real-hunt','--skip-stage3'],cwd=ROOT,text=True,capture_output=True,timeout=120)
 print(res.stdout); print(res.stderr)
 summary=json.loads((ROOT/'out/stage2/professional_real_matrix_v9/summary.json').read_text())
 required={'no_auth_private_access','cross_actor_private_resource_access','low_role_private_resource_access','broken_object_level_authorization','mass_assignment_trusted_field','business_logic_price_amount_tamper','business_logic_state_jump','graphql_schema_exposure'}
 got=set(summary.get('finding_counts',{})); missing=sorted(required-got)
 result={'passed':not missing and summary.get('crash_count')==0 and summary.get('quality_gate',{}).get('passed'), 'missing':missing, 'summary':summary}
 print(json.dumps(result,indent=2))
 if not result['passed']: raise SystemExit(2)
 server.shutdown()
if __name__=='__main__': main()

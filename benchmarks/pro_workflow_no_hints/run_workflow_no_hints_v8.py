from __future__ import annotations
import json, os, sys, time, threading, tempfile
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from stage2_core.config import Stage2Config
from stage2_core.runner import run_stage2

USERS={"A":{"id":"100","account_id":"acct-A","email":"a@example.test","role":"user","document_id":"doc-A","secret":"A_PRIVATE"},"B":{"id":"200","account_id":"acct-B","email":"b@example.test","role":"user","document_id":"doc-B","secret":"B_PRIVATE"},"LOW":{"id":"300","account_id":"acct-L","email":"low@example.test","role":"low","document_id":"doc-L","secret":"LOW_PRIVATE"}}

def actor_from_cookie(h):
    c=h.get('Cookie','')
    if 'actor=B' in c: return 'B'
    if 'actor=LOW' in c: return 'LOW'
    if 'actor=A' in c: return 'A'
    return None

class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def out(self, code, obj, headers=None):
        body=json.dumps(obj).encode(); self.send_response(code)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body)))
        if headers:
            for k,v in headers.items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(body)
    def do_OPTIONS(self):
        origin=self.headers.get('Origin','')
        self.out(200, {"ok": True}, {'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true'})
    def do_GET(self):
        actor=actor_from_cookie(self.headers); p=urlparse(self.path); path=p.path
        if path=='/api/me':
            if not actor: return self.out(401,{"error":"login"})
            return self.out(200, USERS[actor])
        if path.startswith('/api/users/'):
            uid=path.rsplit('/',1)[-1]
            # seeded BOLA/no-auth: returns user by URL without owner check
            u=next((v for v in USERS.values() if v['id']==uid), None)
            return self.out(200 if u else 404, u or {"error":"missing"})
        if path.startswith('/api/documents/'):
            did=path.rsplit('/',1)[-1]
            u=next((v for v in USERS.values() if v['document_id']==did), None)
            return self.out(200 if u else 404, {"document_id":did,"owner_id":u['id'],"secret":u['secret']} if u else {"error":"missing"})
        if path=='/api/admin/stats':
            # seeded low-role/no-auth leak
            return self.out(200,{"admin": True,"tenant_id":"tenant-root","secret":"ADMIN_PRIVATE"})
        if path=='/graphql':
            return self.out(200,{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"User"}]}}})
        return self.out(404,{"error":"not_found"})
    def do_POST(self):
        p=urlparse(self.path)
        if p.path == '/graphql':
            return self.out(200,{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"types":[{"name":"User"}]}}})
        return self.out(404,{"error":"not_found"})
    def do_PATCH(self):
        actor=actor_from_cookie(self.headers); p=urlparse(self.path)
        n=int(self.headers.get('Content-Length','0') or 0); body=self.rfile.read(n).decode() if n else '{}'
        try: data=json.loads(body)
        except Exception: data={}
        if p.path.startswith('/api/users/'):
            uid=p.path.rsplit('/',1)[-1]
            u=next((v.copy() for v in USERS.values() if v['id']==uid), None) or {}
            u.update(data)  # seeded mass assignment
            return self.out(200,u)
        if p.path.startswith('/api/orders/'):
            obj={"order_id":p.path.rsplit('/',1)[-1],"owner_id":USERS.get(actor or 'A', USERS['A'])['id'],"amount": data.get('amount', 10),"state": data.get('state','draft')}
            return self.out(200,obj)
        return self.out(404,{"error":"not_found"})
    def log_message(self, *args): pass

def write_jsonl(path, rows):
    with open(path,'w',encoding='utf-8') as f:
        for r in rows: f.write(json.dumps(r)+"\n")

def make_req(actor, method, url, status, body, post=None):
    return {"actor":actor,"request_id":actor+method+url,"url":url,"method":method,"headers":{"Cookie":f"actor={actor}","Content-Type":"application/json"},"postData":post,"resourceType":"XHR","source_page_url":url,"captured_at_epoch":time.time(),"response":{"status":status,"url":url,"headers":{"content-type":"application/json"},"mimeType":"application/json","body_sample":json.dumps(body),"body_sha256":"seed"}}

def main():
    srv=HTTPServer(('127.0.0.1',0), Handler); port=srv.server_address[1]
    th=threading.Thread(target=srv.serve_forever,daemon=True); th.start()
    with tempfile.TemporaryDirectory() as td:
        root=Path(td); s1=root/'out'/'stage1'; s2=root/'out'/'stage2'; s1.mkdir(parents=True); s2.mkdir(parents=True)
        base=f'http://127.0.0.1:{port}'
        # Empty Stage1 context: no prebuilt endpoints. Only workflow traffic is input.
        (s1/'target_context_schema.json').write_text(json.dumps({"target_url":base,"target_origin":base,"nodes":[],"edges":[]}), encoding='utf-8')
        for a in ['A','B','LOW']:
            (s1/f'session_{a}.secrets.json').write_text(json.dumps({"actor":a,"cookies":[{"name":"actor","value":a,"domain":"127.0.0.1","path":"/"}]}), encoding='utf-8')
        write_jsonl(s1/'captured_requests_A.jsonl', [
            make_req('A','GET',base+'/api/me',200,USERS['A']),
            make_req('A','GET',base+'/api/users/100',200,USERS['A']),
            make_req('A','GET',base+'/api/documents/doc-A',200,{"document_id":"doc-A","owner_id":"100","secret":"A_PRIVATE"}),
            make_req('A','PATCH',base+'/api/users/100',200,{"id":"100","nickname":"ok"}, json.dumps({"nickname":"ok"})),
            make_req('A','PATCH',base+'/api/orders/order-A',200,{"order_id":"order-A","amount":10,"state":"draft"}, json.dumps({"amount":10,"state":"draft"})),
            make_req('A','GET',base+'/graphql',200,{"data":{"viewer":{"id":"100"}}}),
            make_req('A','GET',base+'/api/admin/stats',200,{"admin":True,"secret":"ADMIN_PRIVATE"}),
        ])
        write_jsonl(s1/'captured_requests_B.jsonl', [
            make_req('B','GET',base+'/api/me',200,USERS['B']),
            make_req('B','GET',base+'/api/users/200',200,USERS['B']),
            make_req('B','GET',base+'/api/documents/doc-B',200,{"document_id":"doc-B","owner_id":"200","secret":"B_PRIVATE"}),
        ])
        write_jsonl(s1/'captured_requests_LOW.jsonl', [make_req('LOW','GET',base+'/api/me',200,USERS['LOW'])])
        env={
            'ALISX_TARGET_URL':base,
            'ALISX_ALLOWED_HOSTS':'127.0.0.1',
            'ALISX_STAGE1_OUTPUT_DIR':str(s1),
            'ALISX_STAGE2_CONTEXT_PATH':str(s1/'target_context_schema.json'),
            'ALISX_STAGE2_OUTPUT_DIR':str(s2),
            'ALISX_STAGE2_SESSION_STATE_PATH':str(s1/'session_A.secrets.json'),
            'ALISX_PRO_SESSION_A_PATH':str(s1/'session_A.secrets.json'),
            'ALISX_PRO_SESSION_B_PATH':str(s1/'session_B.secrets.json'),
            'ALISX_PRO_SESSION_LOW_PATH':str(s1/'session_LOW.secrets.json'),
            'ALISX_STAGE2_CONFIRM_AUTHORIZED_TARGET':'true',
            'ALISX_STAGE2_MODE':'run','ALISX_STAGE2_ENABLE_NETWORK':'true','ALISX_STAGE2_ALLOWED_METHODS':'GET,POST,PUT,PATCH,DELETE,OPTIONS',
            'ALISX_STAGE2_EXECUTION_PROFILE':'aggressive','ALISX_STAGE2_ENABLE_EXECUTION_PROFILE_GATES':'false','ALISX_STAGE2_EXECUTE_UNCONFIRMED':'true',
            'ALISX_STAGE2_MAX_ENDPOINTS':'500','ALISX_STAGE2_MAX_TOTAL_REQUESTS':'2000','ALISX_STAGE2_RATE_LIMIT_RPS':'1000','ALISX_STAGE2_TIMEOUT_SECONDS':'5',
            'ALISX_PRO_WORKFLOW_INGEST_ENABLED':'true','ALISX_PROFESSIONAL_V6_ENABLED':'true','ALISX_PROFESSIONAL_V6_REPLACE_LEGACY_STAGE2':'true',
            'ALISX_V6_VERIFY_FINDINGS':'true','ALISX_V6_VERIFY_REPLAY_COUNT':'1','ALISX_V6_MAX_TARGETS':'100','ALISX_V6_SELECTOR_MIN_SCORE':'1'
        }
        old=os.environ.copy(); os.environ.update(env)
        cfg=Stage2Config.from_env(dotenv_path=root/'NO_DOTENV_FOR_BENCH.env'); summary=run_stage2(cfg)
        required={'no_auth_private_access','cross_actor_private_resource_access','low_role_private_resource_access','broken_object_level_authorization','mass_assignment_trusted_field','business_logic_price_amount_tamper','business_logic_state_jump','graphql_schema_exposure'}
        found=set(summary['professional_v6'].get('finding_counts',{}))
        missing=sorted(required-found)
        result={'passed':not missing,'missing':missing,'summary':summary['professional_v6']}
        print(json.dumps(result,indent=2))
        os.environ.clear(); os.environ.update(old)
        srv.shutdown()
        if missing: raise SystemExit(2)
if __name__=='__main__': main()

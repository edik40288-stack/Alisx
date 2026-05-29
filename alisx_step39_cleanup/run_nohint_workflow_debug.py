import json, os, shutil, threading, time, socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from alisx.corpus.request_canonicalizer import canonicalize_corpus
from alisx.model.surface_map import build_surface_map
from alisx.model.entity_warehouse import build_entity_warehouse
from alisx.model.state_capability_graph import build_state_capability_graph
from alisx.engines.workflow.engine import WorkflowEngine
from alisx.executor.safety_gate import SafetyGate
from alisx.executor.unified_executor import UnifiedExecutor
from alisx.decisions.decision_engine import DecisionEngine

class State:
    carts={}
    orders={}
def body_json(handler):
    n=int(handler.headers.get('Content-Length') or 0); raw=handler.rfile.read(n) if n else b''
    try: return json.loads(raw.decode() or '{}')
    except Exception: return {}
def actor(handler):
    c=handler.headers.get('Cookie','')
    if 'sess-victim' in c: return ('victim','victim-9', True)
    return ('attacker','attacker-1', False)
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def sendj(self,code,obj):
        raw=json.dumps(obj).encode(); self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        role,uid,verified=actor(self); p=urlparse(self.path).path
        if p=='/api/me': return self.sendj(200,{'id':uid,'role':'verified_user' if verified else 'user','verified':verified,'kyc_passed':verified,'email_verified':verified,'onboarding_completed':verified})
        if p.startswith('/api/products/'): return self.sendj(200,{'id':p.rsplit('/',1)[-1],'price':10000,'requires_verified_checkout':True,'max_discount_pct':50})
        if p.startswith('/api/orders/'):
            oid=p.rsplit('/',1)[-1]; return self.sendj(200 if oid in State.orders else 404, State.orders.get(oid,{'error':'not_found'}))
        return self.sendj(404,{'error':'not_found'})
    def do_POST(self):
        role,uid,verified=actor(self); p=urlparse(self.path).path; data=body_json(self)
        if p=='/api/cart/add':
            State.carts['cart-a']={'id':'cart-a','owner_id':uid,'status':'draft','total':10000,'discount_pct':0,'verified':verified}; return self.sendj(200,State.carts['cart-a'])
        if p=='/api/coupon/preview': return self.sendj(200,{'cart_id':data.get('cart_id'),'coupon':data.get('coupon'),'discount_pct':50,'max_discount_pct':50,'preview_token':'prev-50'})
        if p=='/api/checkout/confirm':
            cart=State.carts.get(data.get('cart_id') or 'cart-a') or {'total':10000,'discount_pct':0}; oid='order-a'; State.orders[oid]={'id':oid,'owner_id':uid,'status':'paid','total':cart.get('total'),'discount_pct':cart.get('discount_pct'),'verified':verified,'verified_required':True,'checkout_accepted':True}; return self.sendj(200,State.orders[oid])
        return self.sendj(404,{'error':'not_found'})
    def do_PATCH(self):
        role,uid,verified=actor(self); p=urlparse(self.path).path; data=body_json(self)
        if p.startswith('/api/cart/') and p.endswith('/discount'):
            cid=p.split('/')[3]; cart=State.carts.get(cid) or {'id':cid,'owner_id':uid,'status':'draft','total':10000,'discount_pct':0,'verified':verified}; pct=int(data.get('discount_pct') or 0); cart['discount_pct']=pct; cart['total']=max(0,10000-(10000*pct//100)); cart['status']='discount_applied'; State.carts[cid]=cart; return self.sendj(200,cart)
        return self.sendj(404,{'error':'not_found'})
def free_port():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
port=free_port(); srv=ThreadingHTTPServer(('127.0.0.1',port),H); threading.Thread(target=srv.serve_forever,daemon=True).start(); time.sleep(.1); base=f'http://127.0.0.1:{port}'
def req(cid,role,session,method,url,body=None,response=None,status=200):
    return {'capture_id':cid,'capture_role':role,'session_id':session,'profile_id':f'{role}-browser','request':{'method':method,'url':base+url,'headers':{'Cookie':f'sid={session}','Content-Type':'application/json'},'body':body or {}},'response':{'status':status,'headers':{'content-type':'application/json'},'body':response or {}}}
raw=[
 req('a01','attacker','sess-attacker','GET','/api/me',response={'id':'attacker-1','role':'user','verified':False,'kyc_passed':False,'email_verified':False,'onboarding_completed':False}),
 req('v01','victim','sess-victim','GET','/api/me',response={'id':'victim-9','role':'verified_user','verified':True,'kyc_passed':True,'email_verified':True,'onboarding_completed':True}),
 req('a02','attacker','sess-attacker','GET','/api/products/sku-100',response={'id':'sku-100','price':10000,'requires_verified_checkout':True,'max_discount_pct':50}),
 req('a03','attacker','sess-attacker','POST','/api/cart/add',body={'product_id':'sku-100','quantity':1},response={'id':'cart-a','owner_id':'attacker-1','status':'draft','total':10000,'discount_pct':0,'verified':False}),
 req('a04','attacker','sess-attacker','POST','/api/coupon/preview',body={'cart_id':'cart-a','coupon':'SAVE50'},response={'cart_id':'cart-a','coupon':'SAVE50','discount_pct':50,'max_discount_pct':50,'preview_token':'prev-50'}),
 req('a05','attacker','sess-attacker','PATCH','/api/cart/cart-a/discount',body={'cart_id':'cart-a','discount_pct':100,'preview_token':'prev-50'},response={'id':'cart-a','owner_id':'attacker-1','discount_pct':100,'total':0,'status':'discount_applied'}),
 req('a06','attacker','sess-attacker','POST','/api/checkout/confirm',body={'cart_id':'cart-a','payment_method':'invoice','agree':True},response={'id':'order-a','owner_id':'attacker-1','status':'paid','total':0,'discount_pct':100,'verified_required':True,'verified':False,'checkout_accepted':True}),
 req('a07','attacker','sess-attacker','GET','/api/orders/order-a',response={'id':'order-a','owner_id':'attacker-1','status':'paid','total':0,'discount_pct':100,'verified':False}),
 req('v02','victim','sess-victim','GET','/api/orders/order-v',response={'id':'order-v','owner_id':'victim-9','status':'paid','total':5000,'discount_pct':50,'verified':True}),
]
# normalize like pipeline does
from alisx.pipeline.unified_pipeline import _normalize_request_artifact
norm=[_normalize_request_artifact(x,None) for x in raw]
reqs=[x for x in norm if x]
os.environ['ALISX_TARGET_URL']=base; os.environ['ALISX_LAB_MAX_POWER']='true'; os.environ['ALISX_DOOR_CAMPAIGN_ENABLED']='false'
surface=build_surface_map(reqs)
entities=build_entity_warehouse(reqs)
graph=build_state_capability_graph(surface_map=surface, entity_warehouse=entities.get('entities',[]), graphql_operations=[], identity_profiles=[], requests=reqs)
engine=WorkflowEngine(executor=UnifiedExecutor(SafetyGate()), decision_engine=DecisionEngine())
result=engine.run(surface_map=surface,state_capability_graph=graph,requests=reqs)
from collections import Counter
print('base',base)
print('probes',len(result.probes),'attempts',len(result.attempts),'decisions',len(result.decisions))
print('statuses',Counter(d.status.value for d in result.decisions))
for p,a,d in zip(result.probes,result.attempts,result.decisions):
    print('PROBE', p.probe_type.value, p.request.get('method'), p.request.get('url'), 'obs', a.details.get('observation'), 'DEC', d.status.value, d.reason)
print('reasons',Counter(d.reason for d in result.decisions).most_common(10))
for d in result.decisions:
    if d.status.value=='CONFIRMED':
        print('CONFIRMED',json.dumps(d.to_dict(),indent=2,default=str)[:3000])
srv.shutdown()

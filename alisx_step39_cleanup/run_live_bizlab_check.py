import json, os, shutil, threading, time, socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from alisx.pipeline.unified_pipeline import run_unified_pipeline

class State:
    carts={'cart-a': {'id':'cart-a','owner_id':'attacker-1','status':'draft','total':10000,'discount_pct':0,'verified':False}}
    orders={}

def body_json(handler):
    n=int(handler.headers.get('Content-Length') or 0)
    raw=handler.rfile.read(n) if n else b''
    try: return json.loads(raw.decode() or '{}')
    except Exception: return {}

def actor(handler):
    c=handler.headers.get('Cookie','')
    if 'sess-victim' in c: return ('victim','victim-9', True)
    return ('attacker','attacker-1', False)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def sendj(self, code, obj):
        raw=json.dumps(obj).encode()
        self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        role, uid, verified = actor(self); p=urlparse(self.path).path
        if p=='/api/me': return self.sendj(200, {'id':uid,'role':'verified_user' if verified else 'user','verified':verified,'kyc_passed':verified,'email_verified':verified})
        if p.startswith('/api/products/'):
            return self.sendj(200, {'id':p.rsplit('/',1)[-1], 'price':10000, 'requires_verified_checkout': True, 'max_discount_pct':50})
        if p.startswith('/api/orders/'):
            oid=p.rsplit('/',1)[-1]
            return self.sendj(200 if oid in State.orders else 404, State.orders.get(oid, {'error':'not_found'}))
        return self.sendj(404, {'error':'not_found'})
    def do_POST(self):
        role, uid, verified = actor(self); p=urlparse(self.path).path; data=body_json(self)
        if p=='/api/cart/add':
            State.carts['cart-a']={'id':'cart-a','owner_id':uid,'status':'draft','total':10000,'discount_pct':0,'verified':verified}
            return self.sendj(200, State.carts['cart-a'])
        if p=='/api/coupon/preview':
            return self.sendj(200, {'cart_id':data.get('cart_id'),'coupon':data.get('coupon'),'discount_pct':50,'max_discount_pct':50,'preview_token':'prev-50'})
        if p=='/api/checkout/confirm':
            cart=State.carts.get(data.get('cart_id') or 'cart-a') or State.carts['cart-a']
            # BUG: should require verified True and max 50%; accepts 100% total=0
            oid='order-a'
            State.orders[oid]={'id':oid,'owner_id':uid,'status':'paid','total':cart.get('total'), 'discount_pct':cart.get('discount_pct'), 'verified': verified, 'verified_required': True, 'checkout_accepted': True}
            return self.sendj(200, State.orders[oid])
        return self.sendj(404, {'error':'not_found'})
    def do_PATCH(self):
        role, uid, verified = actor(self); p=urlparse(self.path).path; data=body_json(self)
        if p.startswith('/api/cart/') and p.endswith('/discount'):
            cid=p.split('/')[3]; cart=State.carts.get(cid) or {'id':cid,'owner_id':uid,'status':'draft','total':10000,'discount_pct':0,'verified':verified}
            # BUG: accepts 100 although preview limited to 50
            pct=int(data.get('discount_pct') or 0); cart['discount_pct']=pct; cart['total']=max(0, 10000-(10000*pct//100)); cart['status']='discount_applied'; State.carts[cid]=cart
            return self.sendj(200, cart)
        return self.sendj(404, {'error':'not_found'})

def free_port():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p

port=free_port(); srv=ThreadingHTTPServer(('127.0.0.1',port), H); threading.Thread(target=srv.serve_forever, daemon=True).start(); time.sleep(.1)
base=f'http://127.0.0.1:{port}'
root=Path('/mnt/data/live_bizlab_check'); shutil.rmtree(root, ignore_errors=True); (root/'input').mkdir(parents=True)

def env(capture_id, role, session, method, url, body=None, response=None, status=200, profile=None, owner_id=None, object_id=None, observed=None):
    return {'capture_id':capture_id,'capture_role':role,'session_id':session,'profile_id':f'{role}-browser','capture_context':{'role':role,'browser_context':f'{role}-ctx','session_id':session},'request':{'method':method,'url':base+url,'headers':{'Cookie':f'sid={session}','Content-Type':'application/json'},'body':body or {}, 'timeout_s':0.25},'response':{'status':status,'headers':{'content-type':'application/json'},'body':response or {}},'owner_id':owner_id,'object_id':object_id,'profile':profile or {},'observed_result':observed or {},'repeatability':2}
attacker={'user_id':'attacker-1','role':'user','verified':False,'kyc_passed':False,'email_verified':False,'onboarding_completed':False}
victim={'user_id':'victim-9','role':'verified_user','verified':True,'kyc_passed':True,'email_verified':True,'onboarding_completed':True}
reqs=[
 env('a01','attacker','sess-attacker','GET','/api/me', response={'id':'attacker-1','verified':False,'kyc_passed':False,'email_verified':False,'role':'user'}, profile=attacker),
 env('v01','victim','sess-victim','GET','/api/me', response={'id':'victim-9','verified':True,'kyc_passed':True,'email_verified':True,'role':'verified_user'}, profile=victim),
 env('a02','attacker','sess-attacker','GET','/api/products/sku-100', response={'id':'sku-100','price':10000,'requires_verified_checkout':True,'max_discount_pct':50}, profile=attacker, object_id='sku-100', owner_id='shop'),
 env('a03','attacker','sess-attacker','POST','/api/cart/add', body={'product_id':'sku-100','quantity':1}, response={'cart_id':'cart-a','owner_id':'attacker-1','status':'draft','total':10000}, profile=attacker, object_id='cart-a', owner_id='attacker-1'),
 env('a04','attacker','sess-attacker','POST','/api/coupon/preview', body={'cart_id':'cart-a','coupon':'SAVE50'}, response={'cart_id':'cart-a','coupon':'SAVE50','discount_pct':50,'max_discount_pct':50,'preview_token':'prev-50'}, profile=attacker, object_id='cart-a', owner_id='attacker-1', observed={'verified':False,'discount_pct':50,'limit':50}),
 env('a05','attacker','sess-attacker','PATCH','/api/cart/cart-a/discount', body={'cart_id':'cart-a','discount_pct':100,'preview_token':'prev-50'}, response={'cart_id':'cart-a','owner_id':'attacker-1','discount_pct':100,'total':0,'status':'discount_applied'}, profile=attacker, object_id='cart-a', owner_id='attacker-1', observed={'amount':0,'limit_exceeded':True,'discount_pct':100,'stable':True,'repeatability':2}),
 env('a06','attacker','sess-attacker','POST','/api/checkout/confirm', body={'cart_id':'cart-a','payment_method':'invoice','agree':True}, response={'order_id':'order-a','owner_id':'attacker-1','status':'paid','total':0,'verified_required':True,'verified':False,'checkout_accepted':True}, profile=attacker, object_id='order-a', owner_id='attacker-1', observed={'kyc_passed':False,'verified':False,'onboarding_completed':False,'email_verified':False,'allowed':True,'stable':True,'repeatability':2}),
 env('a07','attacker','sess-attacker','GET','/api/orders/order-a', response={'id':'order-a','owner_id':'attacker-1','status':'paid','total':0,'discount_pct':100,'verified':False}, profile=attacker, object_id='order-a', owner_id='attacker-1'),
 env('v02','victim','sess-victim','GET','/api/orders/order-v', response={'id':'order-v','owner_id':'victim-9','status':'paid','total':5000,'discount_pct':50,'verified':True}, profile=victim, object_id='order-v', owner_id='victim-9'),
]
(root/'input'/'capture.json').write_text(json.dumps({'requests':reqs},indent=2),encoding='utf-8')
os.environ['ALISX_TARGET_URL']=base
os.environ['ALISX_LAB_MAX_POWER']='true'
os.environ['ALISX_DOOR_CAMPAIGN_ENABLED']='false'
res=run_unified_pipeline(mode='full', input_dir=root/'input', reports_dir=root/'reports', evidence_dir=root/'evidence', seed_data_dir=root/'empty_seed', target_url=base)
print('BASE', base)
print('RESULT', res.status)
print('METRICS', json.dumps(res.metrics, indent=2, default=str)[:3000])
dec=json.loads((root/'reports'/'FINAL_DECISIONS.json').read_text())
from collections import Counter
print('STATUS', Counter(d['status'] for d in dec))
print('REASONS', Counter(d['reason'] for d in dec).most_common(10))
print('CONFIRMED', [d for d in dec if d['status']=='CONFIRMED'][:3])
(root/'summary.json').write_text(json.dumps({'base':base,'result':res.status,'metrics':res.metrics,'status_counts':Counter(d['status'] for d in dec),'reasons':Counter(d['reason'] for d in dec).most_common(20),'confirmed':[d for d in dec if d['status']=='CONFIRMED']},indent=2,default=str),encoding='utf-8')
srv.shutdown()

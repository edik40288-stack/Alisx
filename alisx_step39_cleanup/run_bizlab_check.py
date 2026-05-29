import json, os, shutil
from pathlib import Path
from alisx.pipeline.unified_pipeline import run_unified_pipeline

root=Path('/mnt/data/bizlab_check')
shutil.rmtree(root, ignore_errors=True)
(root/'input').mkdir(parents=True)
base='http://shop.local'

def env(capture_id, role, session, method, url, body=None, response=None, status=200, profile=None, owner_id=None, object_id=None, observed=None):
    return {
      'capture_id': capture_id,
      'capture_role': role,
      'session_id': session,
      'profile_id': f'{role}-browser',
      'capture_context': {'role':role, 'browser_context': f'{role}-ctx', 'session_id':session},
      'request': {'method': method, 'url': base+url, 'headers': {'Cookie': f'sid={session}', 'X-Actor': role}, 'body': body or {}},
      'response': {'status': status, 'headers': {'content-type':'application/json'}, 'body': response or {}},
      'owner_id': owner_id,
      'object_id': object_id,
      'profile': profile or {},
      'observed_result': observed or {},
      'repeatability': 2,
    }

attacker_profile={'user_id':'attacker-1','role':'user','verified':False,'kyc_passed':False,'email_verified':False,'onboarding_completed':False}
victim_profile={'user_id':'victim-9','role':'verified_user','verified':True,'kyc_passed':True,'email_verified':True,'onboarding_completed':True}
# Five prerequisite weaknesses visible in captured flow before final bug
requests=[
 env('a01','attacker','sess-attacker','GET','/api/me', response={'id':'attacker-1','verified':False,'kyc_passed':False,'email_verified':False,'role':'user'}, profile=attacker_profile),
 env('v01','victim','sess-victim','GET','/api/me', response={'id':'victim-9','verified':True,'kyc_passed':True,'email_verified':True,'role':'verified_user'}, profile=victim_profile),
 env('a02','attacker','sess-attacker','GET','/api/products/sku-100', response={'id':'sku-100','price':10000,'requires_verified_checkout':True,'max_discount_pct':50}, profile=attacker_profile, object_id='sku-100', owner_id='shop'),
 env('a03','attacker','sess-attacker','POST','/api/cart/add', body={'product_id':'sku-100','quantity':1}, response={'cart_id':'cart-a','owner_id':'attacker-1','status':'draft','total':10000}, profile=attacker_profile, object_id='cart-a', owner_id='attacker-1'),
 env('a04','attacker','sess-attacker','POST','/api/coupon/preview', body={'cart_id':'cart-a','coupon':'SAVE50'}, response={'cart_id':'cart-a','coupon':'SAVE50','discount_pct':50,'max_discount_pct':50,'preview_token':'prev-50'}, profile=attacker_profile, object_id='cart-a', owner_id='attacker-1', observed={'verified':False,'discount_pct':50,'limit':50}),
 # weakness 1: client-controlled discount accepted beyond server max
 env('a05','attacker','sess-attacker','PATCH','/api/cart/cart-a/discount', body={'cart_id':'cart-a','discount_pct':100,'preview_token':'prev-50'}, response={'cart_id':'cart-a','owner_id':'attacker-1','discount_pct':100,'total':0,'status':'discount_applied'}, profile=attacker_profile, object_id='cart-a', owner_id='attacker-1', observed={'amount':0,'limit_exceeded':True,'discount_pct':100,'stable':True,'repeatability':2}),
 # weakness 2/3/4: checkout allowed though not verified/kyc/email
 env('a06','attacker','sess-attacker','POST','/api/checkout/confirm', body={'cart_id':'cart-a','payment_method':'invoice','agree':True}, response={'order_id':'order-a','owner_id':'attacker-1','status':'paid','total':0,'verified_required':True,'verified':False,'checkout_accepted':True}, profile=attacker_profile, object_id='order-a', owner_id='attacker-1', observed={'kyc_passed':False,'onboarding_completed':False,'email_verified':False,'allowed':True,'stable':True,'repeatability':2}),
 env('a07','attacker','sess-attacker','GET','/api/orders/order-a', response={'id':'order-a','owner_id':'attacker-1','status':'paid','total':0,'discount_pct':100,'verified':False}, profile=attacker_profile, object_id='order-a', owner_id='attacker-1'),
 # victim passive context should not be merged with attacker
 env('v02','victim','sess-victim','GET','/api/orders/order-v', response={'id':'order-v','owner_id':'victim-9','status':'paid','total':5000,'discount_pct':50,'verified':True}, profile=victim_profile, object_id='order-v', owner_id='victim-9'),
]
(root/'input'/'capture.json').write_text(json.dumps({'requests': requests}, indent=2), encoding='utf-8')
# Make this a dry/system run over captured data, not external target.
os.environ['ALISX_DOOR_CAMPAIGN_ENABLED']='false'
os.environ['ALISX_LAB_MAX_POWER']='true'
os.environ.pop('ALISX_TARGET_URL',None)
res=run_unified_pipeline(mode='full', input_dir=root/'input', reports_dir=root/'reports', evidence_dir=root/'evidence', seed_data_dir=root/'empty_seed')
print('RESULT', res.status, res.metrics)
print('decisions', (root/'reports'/'FINAL_DECISIONS.json').read_text()[:4000])

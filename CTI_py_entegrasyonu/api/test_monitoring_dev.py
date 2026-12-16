import unittest,copy
from api.monitoring_contract_dev import validate_audit,health
T='2026-12-15T20:00:00.123456Z'
def fixture():return {'organization_id':1,'counts':{'total':1,'success':1,'failure':0,'denied':0,'unknown':0},'recent':[{'occurred_at':T,'actor_kind':'service','event_status':'success','action':'other'}]}
class Contract(unittest.TestCase):
 def test_valid(self):self.assertEqual(validate_audit(fixture(),1),fixture())
 def test_denied(self):self.assertIsNone(validate_audit(None,1))
 def test_wrong_org(self):self.assertRaises(ValueError,validate_audit,fixture(),2)
 def test_secret_fields(self):
  for k in ['metadata','actor_ref','target_id','request_id','email']:
   d=fixture();d['recent'][0][k]='hidden';self.assertRaises(ValueError,validate_audit,d,1)
 def test_unlisted_action(self):
  d=fixture();d['recent'][0]['action']='secret';self.assertRaises(ValueError,validate_audit,d,1)
 def test_inconsistent(self):
  d=fixture();d['counts']['total']=2;self.assertRaises(ValueError,validate_audit,d,1)
 def test_invalid_time(self):
  d=fixture();d['recent'][0]['occurred_at']='yesterday';self.assertRaises(ValueError,validate_audit,d,1)
 def test_empty(self):
  d=fixture();d['counts']['total']=d['counts']['success']=0;d['recent']=[];self.assertEqual(validate_audit(d,1),d)
 def test_health(self):
  d=health(1,T);self.assertEqual(d['database'],'actor_roundtrip_ok');self.assertTrue(all(d[k]=='not_checked' for k in ['collector','validator','importer','taxii']))

from contextlib import contextmanager
from fastapi.testclient import TestClient
from api.monitoring_dev import create_app,AUDIT,HEALTH,SQL,HEALTH_SQL
from api.auth_verify_dev import Principal
from api.auth_sessions_dev import SessionStore
class HTTP(unittest.TestCase):
 def setUp(self):
  self.p=Principal(1,1,'demo@example.invalid','cti_api_demo_login',101);self.store=SessionStore();self.allowed=True;self.data=fixture();self.fail=False
  self.client=TestClient(create_app(verify=lambda e,p:self.p,validate=lambda p:None,store=self.store,connection=self.connect))
  r=self.client.post('/api/v1/auth/login',json={'email':self.p.email,'password':'correct'});self.assertEqual(r.status_code,200);self.headers={'Authorization':'Bearer '+r.json()['access_token']}
 def tearDown(self):self.client.close()
 @contextmanager
 def connect(self,p):
  if self.fail:raise RuntimeError('private DB details')
  outer=self
  class Conn:
   def execute(self,q):
    if q==SQL:self.row=(outer.data,)
    elif q==HEALTH_SQL:self.row=(p.user_id,p.organization_id,T)
    elif "'audit.read'=ANY" in q:self.row=(outer.allowed,)
    else:raise AssertionError('unexpected SQL')
    return self
   def fetchone(self):return self.row
  yield Conn()
 def test_routes(self):
  paths=self.client.get('/openapi.json').json()['paths'];self.assertEqual(len(paths),18);self.assertEqual(set(paths[AUDIT]),{'get'});self.assertEqual(set(paths[HEALTH]),{'get'})
 def test_same_token_revocation(self):
  r=self.client.get(AUDIT,headers=self.headers);self.assertEqual(r.status_code,200);self.assertEqual(r.json(),fixture());self.assertEqual(r.headers['Cache-Control'],'no-store');self.allowed=False
  self.assertEqual(self.client.get(AUDIT,headers=self.headers).status_code,403);self.assertEqual(self.client.get(HEALTH,headers=self.headers).status_code,200)
 def test_denied_and_logout(self):
  self.data=None;self.assertEqual(self.client.get(AUDIT,headers=self.headers).status_code,403);self.client.post('/api/v1/auth/logout',headers=self.headers)
  for path in (AUDIT,HEALTH):self.assertEqual(self.client.get(path,headers=self.headers).status_code,401)
 def test_outage(self):
  self.fail=True
  for path in (AUDIT,HEALTH):
   r=self.client.get(path,headers=self.headers);self.assertEqual(r.status_code,503);self.assertNotIn('private',r.text)
 def test_cross_org_rejected(self):
  self.data['organization_id']=2;self.assertEqual(self.client.get(AUDIT+'?organization_id=2',headers=self.headers).status_code,503)
 def test_health_no_override(self):
  r=self.client.get(HEALTH+'?organization_id=2',headers=self.headers);self.assertEqual(r.json(),health(1,T))

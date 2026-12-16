from contextlib import contextmanager
from datetime import datetime, timezone
import unittest
from fastapi.testclient import TestClient
from api.stix_detail_actor_dev import create_app, DETAIL_PATH, DETAIL_SQL, MAX_ID
from api.stix_list_actor_dev import LIST_PATH, LIST_SQL
from api.actor_http_dev import PROBE_PATH
from api.auth_verify_dev import Principal, InvalidCredentials, AuthenticationUnavailable
from api.auth_sessions_dev import SessionStore, InvalidSession

class Tests(unittest.TestCase):
    def setUp(self):
        self.a = Principal(1,1,'demo@example.invalid','cti_api_demo_login',101)
        self.b = Principal(2,1,'analyst@example.invalid','cti_api_analyst_dev',102)
        self.c = Principal(3,2,'foreign@example.invalid','cti_api_foreign_dev',103)
        self.now = 0
        self.store = SessionStore(clock=lambda: self.now)
        self.calls = []
        self.exit_action = None
        self.error = None
        self.override = None
        self.dt = datetime(2026,1,1,tzinfo=timezone.utc)
        self.sid = 'identity--12345678-1234-4234-8234-123456789abc'
        self.row = (7,self.sid,'identity',self.dt,{'id':self.sid,'type':'identity','name':'sample','object_marking_refs':['marking-definition--test']})
        self.client = TestClient(create_app(verify=self.verify, validate=lambda p:None,
                                           store=self.store,connection=self.connect))
    def tearDown(self): self.client.close()
    def verify(self,email,password):
        for p in (self.a,self.b,self.c):
            if p.email == email and password == 'correct': return p
        raise InvalidCredentials('Invalid credentials')
    @contextmanager
    def connect(self,p):
        if self.error: raise self.error
        class Conn:
            def execute(inner,sql,args):
                self.calls.append((p,sql,args))
                if sql == LIST_SQL:
                    inner.rows = [(7,self.sid,self.dt)] if p!=self.c else []
                else:
                    self.assertEqual(sql,DETAIL_SQL)
                    self.assertEqual(len(args),1)
                    inner.row = self.override if self.override is not None else (self.row if p!=self.c and args==(7,) else None)
                return inner
            def fetchone(inner): return inner.row
            def fetchall(inner): return inner.rows
        yield Conn()
        if self.exit_action: self.exit_action()
    def login(self,p):
        r=self.client.post('/api/v1/auth/login',json={'email':p.email,'password':'correct'})
        self.assertEqual(r.status_code,200)
        return r.json()['access_token']
    def get(self,t=None,vid=7,suffix=''):
        return self.client.get(LIST_PATH+'/'+str(vid)+suffix,headers={'Authorization':'Bearer '+t} if t else {})
    def test_contract(self):
        r=self.get(self.login(self.a))
        self.assertEqual(r.status_code,200)
        d=r.json(); self.assertEqual(set(d),{'version_id','stix_id','object_type','ingested_at','payload'})
        self.assertEqual(d['payload'],self.row[4]); self.assertEqual(d['version_id'],7)
        self.assertEqual(d['stix_id'],self.sid); self.assertEqual(d['object_type'],'identity')
        self.assertEqual(r.headers['Cache-Control'],'no-store')
        self.assertEqual(self.calls[-1],(self.a,DETAIL_SQL,(7,)))
    def test_hidden_and_missing_same_404(self):
        a,c=self.login(self.a),self.login(self.c)
        responses=[self.get(c,7),self.get(c,MAX_ID),self.get(a,MAX_ID),self.get(a,4)]
        for r in responses:
            self.assertEqual((r.status_code,r.json(),r.headers['Cache-Control']),(404,{'detail':'STIX version not found'},'no-store'))
    def test_same_org_and_alternating(self):
        a,b,c=[self.login(p) for p in (self.a,self.b,self.c)]
        expected=self.get(a).json()
        for t,code in ((c,404),(b,200),(a,200),(c,404)):
            r=self.get(t); self.assertEqual(r.status_code,code)
            if code==200: self.assertEqual(r.json(),expected)
    def test_override_ignored(self):
        r=self.get(self.login(self.c),suffix='?user_id=1&organization_id=1&db_role=cti_api_demo_login')
        self.assertEqual(r.status_code,404); self.assertEqual(self.calls[-1][0],self.c)
    def test_invalid_path(self):
        t=self.login(self.a)
        for v in (0,-1,MAX_ID+1,'abc','7%3BSELECT','1.5'):
            r=self.get(t,v); self.assertEqual(r.status_code,422); self.assertEqual(r.json(),{'detail':'Invalid request'})
        self.assertFalse(self.calls)
    def test_missing_invalid_token(self):
        for t in (None,'invalid','x'*43): self.assertEqual(self.get(t).status_code,401)
        self.assertFalse(self.calls)
    def test_logout_during_query(self):
        t=self.login(self.a); self.exit_action=lambda:self.store.logout(t)
        r=self.get(t); self.assertEqual(r.status_code,401); self.assertNotIn('payload',r.json())
    def test_logout_during_missing_query(self):
        t=self.login(self.c); self.exit_action=lambda:self.store.logout(t)
        self.assertEqual(self.get(t).status_code,401)
    def test_expiry_during_query(self):
        t=self.login(self.a); self.exit_action=lambda:setattr(self,'now',1800)
        self.assertEqual(self.get(t).status_code,401)
    def test_identity_failure(self):
        t=self.login(self.a)
        def fail(): raise InvalidSession('secret')
        self.exit_action=fail
        r=self.get(t); self.assertEqual(r.status_code,401); self.assertNotIn('secret',r.text)
    def test_database_failure(self):
        t=self.login(self.a); self.error=AuthenticationUnavailable('secret password')
        r=self.get(t); self.assertEqual(r.status_code,503); self.assertNotIn('secret',r.text)
    def test_bad_rows(self):
        t=self.login(self.a)
        for row in ((8,*self.row[1:]),(7,self.sid,'identity',self.dt,[]),
                    (7,self.sid,'identity',self.dt,{'id':'other','type':'identity'}),
                    (7,self.sid,'identity',self.dt,{'id':self.sid,'type':'malware'}),
                    (7,self.sid,'identity',self.dt.replace(tzinfo=None),self.row[4])):
            self.override=row; r=self.get(t); self.assertEqual(r.status_code,503); self.assertNotIn('payload',r.json())
    def test_logout_isolation(self):
        a,b,c=[self.login(p) for p in (self.a,self.b,self.c)]
        self.assertEqual(self.client.post('/api/v1/auth/logout',headers={'Authorization':'Bearer '+a}).status_code,200)
        self.assertEqual(self.get(a).status_code,401); self.assertEqual(self.get(b).status_code,200); self.assertEqual(self.get(c).status_code,404)
    def test_list_preserved_search_closed(self):
        t=self.login(self.a)
        spec=self.client.get('/openapi.json').json()
        self.assertEqual(set(spec['paths']),{LIST_PATH,DETAIL_PATH,PROBE_PATH,'/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout'})
        r=self.client.get(LIST_PATH,headers={'Authorization':'Bearer '+t})
        self.assertEqual(r.json()['items'][0]['version_id'],7)
        self.assertEqual(self.client.get('/api/v1/stix/search',headers={'Authorization':'Bearer '+t}).status_code,404)

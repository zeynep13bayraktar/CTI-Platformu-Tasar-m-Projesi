from contextlib import contextmanager
import unittest
from fastapi.testclient import TestClient
from api.auth_access_actor_dev import create_app, TITLE, ACCESS_PATH, ACCESS_SQL
from api.auth_verify_dev import Principal, InvalidCredentials, AuthenticationUnavailable
from api.auth_sessions_dev import SessionStore, InvalidSession

class Tests(unittest.TestCase):
    def setUp(self):
        self.a=Principal(1,1,'demo@example.invalid','cti_api_demo_login',101)
        self.b=Principal(900000000442,900000000441,'foreign@example.invalid','cti_api_foreign_dev',102)
        self.now=0
        self.store=SessionStore(clock=lambda:self.now)
        self.calls=[]
        self.rows={p:[(p.user_id,p.organization_id,p.email,name,['CTI v2 Viewer'],['stix.object.read'])]
                   for p,name in ((self.a,'els'),(self.b,'isolated'))}
        self.error=None
        self.exit_action=None
        self.client=TestClient(create_app(verify=self.verify,validate=lambda p:None,store=self.store,connection=self.connect))
    def tearDown(self): self.client.close()
    def verify(self,email,password):
        for p in (self.a,self.b):
            if p.email==email and password=='correct': return p
        raise InvalidCredentials('Invalid credentials')
    @contextmanager
    def connect(self,p):
        self.calls.append(p)
        if self.error: raise self.error
        class Conn:
            def execute(inner,sql):
                if sql!=ACCESS_SQL: raise AssertionError('unexpected query')
                return inner
            def fetchall(inner): return self.rows[p]
        yield Conn()
        if self.exit_action: self.exit_action()
    def login(self,p):
        r=self.client.post('/api/v1/auth/login',json={'email':p.email,'password':'correct'})
        self.assertEqual(r.status_code,200)
        return r.json()['access_token']
    def get(self,t=None,path=ACCESS_PATH):
        return self.client.get(path,headers={'Authorization':'Bearer '+t} if t is not None else {})
    def test_contract(self):
        t=self.login(self.a); r=self.get(t)
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json(),dict(user_id=1,organization_id=1,email=self.a.email,organization_name='els',assigned_roles=['CTI v2 Viewer'],effective_permissions=['stix.object.read']))
        self.assertEqual(r.headers['Cache-Control'],'no-store')
        self.assertEqual(self.get(t,'/api/v1/auth/me').json(),dict(user_id=1,organization_id=1,email=self.a.email,authenticated=True))
    def test_distinct_actors_override(self):
        a,b=self.login(self.a),self.login(self.b)
        for t,p in ((b,self.b),(a,self.a),(b,self.b)):
            r=self.get(t,ACCESS_PATH+'?user_id=1&organization_id=1&db_role=cti_api_demo_login')
            self.assertEqual(r.status_code,200); self.assertEqual(r.json()['user_id'],p.user_id)
            self.assertEqual(r.json()['organization_id'],p.organization_id)
        self.assertEqual(self.calls,[self.b,self.a,self.b])
    def test_live_permissions_no_cache(self):
        t=self.login(self.a); self.assertEqual(self.get(t).json()['effective_permissions'],['stix.object.read'])
        self.rows[self.a]=[(1,1,self.a.email,'els',[],[])]
        r=self.get(t); self.assertEqual(r.status_code,200); self.assertEqual(r.json()['effective_permissions'],[])
        self.assertEqual(r.json()['assigned_roles'],[])
    def test_invalid_tokens_no_database(self):
        for t in (None,'invalid','x'*43): self.assertEqual(self.get(t).status_code,401)
        self.assertEqual(self.calls,[])
    def test_mismatched_identity_revoked(self):
        t=self.login(self.a); self.rows[self.a]=self.rows[self.b]
        self.assertEqual(self.get(t).status_code,401)
        self.assertEqual(self.get(t,'/api/v1/auth/me').status_code,401)
    def test_missing_profile(self):
        t=self.login(self.a); self.rows[self.a]=[]
        self.assertEqual(self.get(t).status_code,401)
    def test_malformed_profile(self):
        t=self.login(self.a)
        for name,roles,perms in (('',[],[]),('els',None,[]),('els',['r','r'],[]),('els',[],[None]),('els',[],[''])):
            self.rows[self.a]=[(1,1,self.a.email,name,roles,perms)]
            self.assertEqual(self.get(t).status_code,503)
    def test_multiple_rows(self):
        t=self.login(self.a); self.rows[self.a]*=2
        self.assertEqual(self.get(t).status_code,503)
    def test_db_failure_redacted(self):
        t=self.login(self.a); self.error=AuthenticationUnavailable('secret')
        r=self.get(t); self.assertEqual(r.status_code,503); self.assertNotIn('secret',r.text)
    def test_logout_during_operation(self):
        t=self.login(self.a); self.exit_action=lambda:self.store.logout(t)
        self.assertEqual(self.get(t).status_code,401)
    def test_expiry_during_operation(self):
        t=self.login(self.a); self.exit_action=lambda:setattr(self,'now',1800)
        self.assertEqual(self.get(t).status_code,401)
    def test_final_identity_check(self):
        t=self.login(self.a)
        def deny(): raise InvalidSession('secret')
        self.exit_action=deny
        r=self.get(t); self.assertEqual(r.status_code,401); self.assertNotIn('secret',r.text)
    def test_logout_isolation(self):
        a,b=self.login(self.a),self.login(self.b)
        self.assertEqual(self.client.post('/api/v1/auth/logout',headers={'Authorization':'Bearer '+a}).status_code,200)
        self.assertEqual(self.get(a).status_code,401); self.assertEqual(self.get(b).status_code,200)
    def test_routes_preserved(self):
        spec=self.client.get('/openapi.json').json()
        self.assertEqual(spec['info']['title'],TITLE)
        self.assertEqual(set(spec['paths']),{ACCESS_PATH,'/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout','/api/v1/dev/actor-check','/api/v1/stix/versions','/api/v1/stix/versions/{version_id}','/api/v1/stix/search'})

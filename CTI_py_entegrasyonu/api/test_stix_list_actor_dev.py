from contextlib import contextmanager
from datetime import datetime, timezone
import unittest
from fastapi.testclient import TestClient
from api.stix_list_actor_dev import create_app, LIST_PATH, LIST_SQL
from api.actor_http_dev import PROBE_PATH
from api.auth_verify_dev import Principal, InvalidCredentials, AuthenticationUnavailable
from api.auth_sessions_dev import SessionStore, InvalidSession


class Tests(unittest.TestCase):
    def setUp(self):
        self.a = Principal(1,1,'demo@example.invalid','cti_api_demo_login',101)
        self.b = Principal(900000000442,2,'foreign@example.invalid','cti_api_foreign_dev',102)
        self.now = 0
        self.store = SessionStore(clock=lambda: self.now)
        self.calls = []
        self.exit_action = None
        self.error = None
        self.override = None
        self.rows = [(i, 'identity--'+str(i), datetime(2026,1,1,tzinfo=timezone.utc)) for i in range(7,127)]
        self.client = TestClient(create_app(verify=self.verify, validate=lambda p:None,
                                          store=self.store, connection=self.connect))

    def tearDown(self): self.client.close()

    def verify(self,email,password):
        for p in (self.a,self.b):
            if p.email == email and password == 'correct': return p
        raise InvalidCredentials('Invalid credentials')

    @contextmanager
    def connect(self,p):
        if self.error: raise self.error
        class Conn:
            def execute(inner,sql,args):
                self.assertEqual(sql,LIST_SQL)
                self.assertEqual(args,(args[0],args[1],args[0],args[0],args[0],args[0]))
                self.calls.append((p,args[0],args[1]))
                inner.rows = self.override if self.override is not None else (sorted(self.rows,reverse=not args[0])[:args[1]] if p==self.a else [])
                return inner
            def fetchall(inner): return inner.rows
        yield Conn()
        if self.exit_action: self.exit_action()

    def login(self,p):
        r=self.client.post('/api/v1/auth/login',json={'email':p.email,'password':'correct'})
        self.assertEqual(r.status_code,200)
        return r.json()['access_token']

    def get(self,token=None,suffix=''):
        return self.client.get(LIST_PATH+suffix,headers={'Authorization':'Bearer '+token} if token else {})

    def test_contract_default(self):
        r=self.get(self.login(self.a)); self.assertEqual(r.status_code,200)
        d=r.json(); self.assertEqual(set(d),{'count','limit','oldest_first','items'})
        self.assertEqual((d['count'],d['limit'],d['oldest_first']),(50,50,False))
        self.assertEqual(set(d['items'][0]),{'version_id','stix_id','ingested_at'})
        self.assertEqual(r.headers['Cache-Control'],'no-store')

    def test_limits_and_order(self):
        t=self.login(self.a)
        for n in (1,100):
            for oldest in (True,False):
                d=self.get(t,f'?limit={n}&oldest_first={str(oldest).lower()}').json()
                self.assertEqual(d['count'],n)
                self.assertEqual([r['version_id'] for r in d['items']],sorted(range(7,127),reverse=not oldest)[:n])
                self.assertEqual(self.calls[-1],(self.a,oldest,n))

    def test_foreign_empty(self):
        d=self.get(self.login(self.b),'?limit=100').json()
        self.assertEqual(d,{'count':0,'limit':100,'oldest_first':False,'items':[]})

    def test_actor_override_ignored(self):
        t=self.login(self.b)
        self.assertEqual(self.get(t,'?user_id=1&organization_id=1&db_role=cti_api_demo_login').json()['count'],0)
        self.assertEqual(self.calls[-1][0],self.b)

    def test_alternating_users(self):
        a,b=self.login(self.a),self.login(self.b)
        for t,n in ((b,0),(a,50),(b,0)):
            self.assertEqual(self.get(t).json()['count'],n)

    def test_invalid_parameters(self):
        t=self.login(self.a)
        for q in ('?limit=0','?limit=101','?limit=-1','?limit=abc','?oldest_first=unknown','?limit=1%3BSELECT'):
            r=self.get(t,q); self.assertEqual(r.status_code,422); self.assertEqual(r.json(),{'detail':'Invalid request'})
        self.assertFalse(self.calls)

    def test_missing_invalid_token(self):
        for t in (None,'invalid','x'*43): self.assertEqual(self.get(t).status_code,401)
        self.assertFalse(self.calls)

    def test_logout_after_query(self):
        t=self.login(self.a); self.exit_action=lambda:self.store.logout(t)
        r=self.get(t); self.assertEqual(r.status_code,401); self.assertNotIn('items',r.json())

    def test_expiry_after_query(self):
        t=self.login(self.a); self.exit_action=lambda:setattr(self,'now',1800)
        self.assertEqual(self.get(t).status_code,401)

    def test_identity_failure_after_query(self):
        t=self.login(self.a)
        def fail(): raise InvalidSession('secret')
        self.exit_action=fail
        r=self.get(t); self.assertEqual(r.status_code,401); self.assertNotIn('secret',r.text)

    def test_database_failure(self):
        t=self.login(self.a); self.error=AuthenticationUnavailable('secret password')
        r=self.get(t); self.assertEqual(r.status_code,503); self.assertNotIn('secret',r.text)

    def test_invalid_result(self):
        t=self.login(self.a)
        for rows in (self.rows, [self.rows[0]]*2,[(0,'id',self.rows[0][2])],[(1,'id',datetime(2026,1,1))]):
            self.override=rows; r=self.get(t); self.assertEqual(r.status_code,503); self.assertNotIn('items',r.json())

    def test_only_list_new_route(self):
        t=self.login(self.a)
        spec=self.client.get('/openapi.json').json()
        self.assertEqual(set(spec['paths']),{LIST_PATH,PROBE_PATH,'/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout'})
        self.assertEqual(self.get(t,'/7').status_code,404)
        self.assertEqual(self.client.get('/api/v1/stix/search').status_code,404)

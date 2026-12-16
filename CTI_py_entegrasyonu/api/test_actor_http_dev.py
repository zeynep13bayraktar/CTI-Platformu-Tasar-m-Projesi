from contextlib import contextmanager
import unittest
from fastapi.testclient import TestClient
from api.actor_http_dev import create_app, TITLE, PROBE_PATH
from api.auth_verify_dev import Principal, InvalidCredentials, AuthenticationUnavailable
from api.auth_sessions_dev import SessionStore, InvalidSession


class Tests(unittest.TestCase):
    def setUp(self):
        self.a = Principal(1,1,'demo@example.invalid','cti_api_demo_login',101)
        self.b = Principal(900000000442,2,'foreign@example.invalid','cti_api_foreign_dev',102)
        self.store = SessionStore(clock=lambda: self.now)
        self.now = 0
        self.calls = []
        self.exit_action = None
        self.error = None
        self.bad_row = None
        self.app = create_app(verify=self.verify, validate=lambda p: None,
                              store=self.store, connection=self.connect)
        self.client = TestClient(self.app)

    def tearDown(self):
        self.client.close()

    def verify(self,email,password):
        if password == 'correct':
            for p in (self.a,self.b):
                if p.email == email: return p
        raise InvalidCredentials('Invalid credentials')

    @contextmanager
    def connect(self,p):
        self.calls.append(p)
        if self.error is not None: raise self.error
        class Conn:
            def execute(inner,sql):
                if 'cti.v2_actor_id()' not in sql: raise AssertionError('unexpected query')
                return inner
            def fetchone(inner):
                return self.bad_row if self.bad_row is not None else (p.user_id,True,31796 if p==self.a else 0)
        yield Conn()
        if self.exit_action: self.exit_action()

    def login(self,p):
        response = self.client.post('/api/v1/auth/login',json={'email':p.email,'password':'correct'})
        self.assertEqual(response.status_code,200)
        return response.json()['access_token']

    def probe(self,token=None,path=PROBE_PATH):
        return self.client.get(path,headers={'Authorization':'Bearer '+token} if token is not None else {})

    def test_same_store_http_login_and_probe(self):
        token=self.login(self.a)
        r=self.probe(token)
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json(),{'user_id':1,'organization_id':1,'rls_active':True,'visible_versions':31796})
        self.assertEqual(r.headers['Cache-Control'],'no-store')
        self.assertEqual(self.calls,[self.a])

    def test_distinct_actors_no_fallback(self):
        a,b=self.login(self.a),self.login(self.b)
        for t,p,n in ((b,self.b,0),(a,self.a,31796),(b,self.b,0)):
            r=self.probe(t)
            self.assertEqual(r.json()['visible_versions'],n)
            self.assertEqual(r.json()['user_id'],p.user_id)
        self.assertEqual(self.calls,[self.b,self.a,self.b])

    def test_request_query_cannot_override_actor(self):
        b=self.login(self.b)
        r=self.probe(b,PROBE_PATH+'?user_id=1&db_role=cti_api_demo_login&organization_id=1')
        self.assertEqual(r.json()['user_id'],self.b.user_id)
        self.assertEqual(self.calls,[self.b])

    def test_missing_invalid_tokens_no_database(self):
        for t in (None,'bad','x'*43): self.assertEqual(self.probe(t).status_code,401)
        self.assertEqual(self.calls,[])

    def test_logout_isolation(self):
        a,b=self.login(self.a),self.login(self.b)
        self.assertEqual(self.client.post('/api/v1/auth/logout',headers={'Authorization':'Bearer '+a}).status_code,200)
        self.assertEqual(self.probe(a).status_code,401)
        self.assertEqual(self.probe(b).status_code,200)
        self.assertEqual(self.calls,[self.b])

    def test_expired_token_no_database(self):
        a=self.login(self.a)
        self.now=1800
        self.assertEqual(self.probe(a).status_code,401)
        self.assertEqual(self.calls,[])

    def test_logout_during_operation(self):
        a=self.login(self.a)
        self.exit_action=lambda: self.store.logout(a)
        self.assertEqual(self.probe(a).status_code,401)

    def test_expiry_during_operation(self):
        a=self.login(self.a)
        self.exit_action=lambda: setattr(self,'now',1800)
        self.assertEqual(self.probe(a).status_code,401)

    def test_post_query_identity_failure_discards_result(self):
        a=self.login(self.a)
        def denied(): raise InvalidSession('private identity details')
        self.exit_action=denied
        r=self.probe(a)
        self.assertEqual(r.status_code,401)
        self.assertNotIn('private',r.text)
        self.assertNotIn('visible_versions',r.json())
        self.exit_action=None
        self.assertEqual(self.probe(a).status_code,401)

    def test_db_unavailable_redacted(self):
        a=self.login(self.a)
        self.error=AuthenticationUnavailable('private password')
        r=self.probe(a)
        self.assertEqual(r.status_code,503)
        self.assertNotIn('password',r.text)
        self.assertNotIn('visible_versions',r.json())
        self.error=None
        self.assertEqual(self.probe(a).status_code,200)

    def test_wrong_actor_or_rls_rejected(self):
        for row in ((2,True,0),(1,False,31796),(1,True,-1)):
            a=self.login(self.a)
            self.bad_row=row
            r=self.probe(a)
            self.assertEqual(r.status_code,401)
            self.assertNotIn('visible_versions',r.json())

    def test_new_app_isolated_and_no_stix(self):
        a=self.login(self.a)
        spec=self.client.get('/openapi.json').json()
        self.assertEqual(spec['info']['title'],TITLE)
        self.assertEqual(set(spec['paths']),{PROBE_PATH,'/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout'})
        self.assertEqual(self.probe(a,'/api/v1/stix/versions').status_code,404)
        with TestClient(create_app(verify=self.verify,validate=lambda p:None,connection=self.connect)) as other:
            self.assertEqual(other.get(PROBE_PATH,headers={'Authorization':'Bearer '+a}).status_code,401)

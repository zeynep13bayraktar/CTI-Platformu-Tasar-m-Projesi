from contextlib import contextmanager
from datetime import datetime, timezone
import unittest
from fastapi.testclient import TestClient
from api.stix_search_actor_dev import create_app, SEARCH_PATH, SEARCH_SQL
from api.stix_list_actor_dev import LIST_PATH, LIST_SQL
from api.stix_detail_actor_dev import DETAIL_PATH, DETAIL_SQL
from api.actor_http_dev import PROBE_PATH
from api.auth_verify_dev import Principal, InvalidCredentials, AuthenticationUnavailable
from api.auth_sessions_dev import SessionStore, InvalidSession

class Tests(unittest.TestCase):
    def setUp(self):
        self.a=Principal(1,1,'demo@example.invalid','cti_api_demo_login',101)
        self.b=Principal(2,1,'analyst@example.invalid','cti_api_analyst_dev',102)
        self.c=Principal(3,2,'foreign@example.invalid','cti_api_foreign_dev',103)
        self.now=0; self.store=SessionStore(clock=lambda:self.now)
        self.calls=[]; self.exit_action=None; self.error=None; self.override=None
        self.dt=datetime(2026,1,1,tzinfo=timezone.utc)
        self.sid='identity--12345678-1234-4234-8234-123456789abc'
        self.rows=[(7,self.sid,'identity','Sample % Name',self.dt),(6,'marking-definition--test','marking-definition',None,self.dt)]
        self.client=TestClient(create_app(verify=self.verify,validate=lambda p:None,store=self.store,connection=self.connect))
    def tearDown(self): self.client.close()
    def verify(self,email,password):
        for p in (self.a,self.b,self.c):
            if p.email==email and password=='correct': return p
        raise InvalidCredentials('Invalid credentials')
    @contextmanager
    def connect(self,p):
        if self.error: raise self.error
        class Conn:
            def execute(inner,sql,args):
                self.calls.append((p,sql,args))
                if sql==SEARCH_SQL:
                    typ,typ2,q,q2,q3,limit=args
                    self.assertEqual((typ,q,q),(typ2,q2,q3))
                    inner.rows=self.override if self.override is not None else ([] if p==self.c else [r for r in self.rows if (not typ or typ==r[2]) and (not q or q.lower() in r[1].lower() or q.lower() in (r[3] or '').lower())][:limit])
                elif sql==LIST_SQL: inner.rows=[] if p==self.c else [(7,self.sid,self.dt)]
                elif sql==DETAIL_SQL: inner.row=None if p==self.c else (7,self.sid,'identity',self.dt,{'id':self.sid,'type':'identity','name':'Sample % Name'})
                else: raise AssertionError('Unexpected SQL')
                return inner
            def fetchall(inner): return inner.rows
            def fetchone(inner): return inner.row
        yield Conn()
        if self.exit_action: self.exit_action()
    def login(self,p):
        r=self.client.post('/api/v1/auth/login',json={'email':p.email,'password':'correct'})
        self.assertEqual(r.status_code,200); return r.json()['access_token']
    def get(self,t=None,**params):
        return self.client.get(SEARCH_PATH,params=params,headers={'Authorization':'Bearer '+t} if t else {})
    def test_contract(self):
        r=self.get(self.login(self.a)); self.assertEqual(r.status_code,200)
        self.assertEqual(r.headers['Cache-Control'],'no-store'); d=r.json()
        self.assertEqual(set(d),{'count','items'}); self.assertEqual(d['count'],2)
        self.assertEqual(set(d['items'][0]),{'version_id','stix_id','object_type','name','ingested_at'})
        self.assertIsNone(d['items'][1]['name'])
        self.assertEqual(self.calls[-1],(self.a,SEARCH_SQL,('','','','','',50)))
    def test_case_and_id(self):
        t=self.login(self.a)
        for q in ('sAmPlE',self.sid.upper()): self.assertEqual(self.get(t,q=q).json()['count'],1)
    def test_type_and_limit(self):
        t=self.login(self.a)
        self.assertEqual(self.get(t,limit=1).json()['count'],1)
        self.assertEqual(self.get(t,object_type='identity',q='Sample').json()['count'],1)
        self.assertEqual(self.get(t,object_type='marking-definition',q='Sample').json()['count'],0)
    def test_literal_parameters(self):
        t=self.login(self.a)
        for q,n in (('%',1),('_',0),("' OR 1=1 --",0)):
            self.assertEqual(self.get(t,q=q).json()['count'],n)
            self.assertEqual(self.calls[-1][2],('','',q,q,q,50))
    def test_isolation(self):
        a,b,c=[self.login(p) for p in (self.a,self.b,self.c)]
        for t,n in ((a,1),(c,0),(b,1),(c,0)):
            self.assertEqual(self.get(t,q=self.sid).json()['count'],n)
        self.assertEqual(self.get(c,user_id=1,organization_id=1,db_role=self.a.db_role).json()['count'],0)
        self.assertEqual(self.calls[-1][0],self.c)
    def test_invalid_parameters(self):
        t=self.login(self.a)
        for params in ({'limit':0},{'limit':101},{'limit':'x'},{'q':'x'*201},{'object_type':'x'*101}):
            r=self.get(t,**params); self.assertEqual(r.status_code,422); self.assertEqual(r.json(),{'detail':'Invalid request'})
        self.assertFalse(self.calls)
    def test_invalid_token(self):
        for t in (None,'invalid','x'*43): self.assertEqual(self.get(t).status_code,401)
        self.assertFalse(self.calls)
    def test_logout_during_query(self):
        t=self.login(self.a); self.exit_action=lambda:self.store.logout(t)
        self.assertEqual(self.get(t).status_code,401)
    def test_expiry_during_query(self):
        t=self.login(self.a); self.exit_action=lambda:setattr(self,'now',1800)
        self.assertEqual(self.get(t).status_code,401)
    def test_final_identity_failure(self):
        t=self.login(self.a)
        def fail(): raise InvalidSession('secret')
        self.exit_action=fail; r=self.get(t); self.assertEqual(r.status_code,401); self.assertNotIn('secret',r.text)
    def test_database_failure(self):
        t=self.login(self.a); self.error=AuthenticationUnavailable('secret')
        r=self.get(t); self.assertEqual(r.status_code,503); self.assertNotIn('secret',r.text)
    def test_bad_results(self):
        t=self.login(self.a); row=self.rows[0]
        for rows in ([row,row],[(0,*row[1:])],[(7,self.sid,'identity',{},self.dt)],[(7,self.sid,'identity',None,self.dt.replace(tzinfo=None))],list(reversed(self.rows))):
            self.override=rows; self.assertEqual(self.get(t).status_code,503)
        self.override=self.rows; self.assertEqual(self.get(t,limit=1).status_code,503)
    def test_logout_isolation(self):
        a,b,c=[self.login(p) for p in (self.a,self.b,self.c)]
        self.assertEqual(self.client.post('/api/v1/auth/logout',headers={'Authorization':'Bearer '+a}).status_code,200)
        self.assertEqual(self.get(a).status_code,401); self.assertEqual(self.get(b).json()['count'],2); self.assertEqual(self.get(c).json()['count'],0)
    def test_previous_routes_preserved(self):
        t=self.login(self.a); h={'Authorization':'Bearer '+t}
        self.assertEqual(set(self.client.get('/openapi.json').json()['paths']),{LIST_PATH,DETAIL_PATH,SEARCH_PATH,PROBE_PATH,'/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout'})
        self.assertEqual(self.client.get(LIST_PATH,headers=h).json()['count'],1)
        self.assertEqual(self.client.get(LIST_PATH+'/7',headers=h).json()['payload']['id'],self.sid)

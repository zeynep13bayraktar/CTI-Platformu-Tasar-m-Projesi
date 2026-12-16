import unittest
from contextlib import contextmanager
from fastapi.testclient import TestClient
from api import stix_graph_mitre_fast_dev as m
from api.auth_verify_dev import Principal
from api.auth_sessions_dev import SessionStore
from api.test_stix_graph_mitre_dev import center,edge,fixtures
class Cursor:
    def __init__(self,row=None,rows=None):self.row=row;self.rows=rows
    def fetchone(self):return self.row
    def fetchall(self):return self.rows
class Conn:
    def __init__(self,row=(None,[]),rls=(True,True)):
        self.row=row;self.rls=rls;self.calls=[]
    def execute(self,sql,params=()):
        self.calls.append((sql,params))
        if sql==m.RLS_SQL:return Cursor(row=self.rls)
        if sql==m.GRAPH_SQL:return Cursor(row=self.row)
        if sql==m.matrix.__globals__['MATRIX_SQL']:return Cursor(rows=fixtures())
        raise AssertionError('unexpected SQL')
class Tests(unittest.TestCase):
    def test_sql_structure(self):
        q=m.GRAPH_SQL
        self.assertEqual(q.count('%s'),2)
        for token in ('candidate_ids AS MATERIALIZED','eligible_links AS MATERIALIZED','neighbor_keys AS MATERIALIZED','resolved_neighbors AS MATERIALIZED','v.stix_id=k.neighbor_key','r.payload @> jsonb_build_object','r.payload->\'revoked\' IS DISTINCT FROM','r.payload->\'x_mitre_deprecated\' IS DISTINCT FROM','ORDER BY r.version_id DESC LIMIT %s'):
            self.assertIn(token,q)
        self.assertNotIn('v.stix_id=CASE',q)
    def test_contract_and_limit(self):
        a=edge();b={**a,'version_id':4,'stix_id':'relationship--d'}
        c=Conn((center(),[b,a]));g=m.graph(c,1,1)
        self.assertEqual(g['edges'][0]['version_id'],4);self.assertTrue(g['truncated'])
        self.assertEqual(c.calls,[(m.RLS_SQL,()),(m.GRAPH_SQL,(1,2))])
    def test_rls_required(self):
        for rls in ((False,True),(True,False),None):
            c=Conn(rls=rls)
            with self.assertRaises(RuntimeError):m.graph(c,1,20)
            self.assertEqual(len(c.calls),1)
    def test_bad_edge(self):
        with self.assertRaises(ValueError):m.graph(Conn((center(),[{**edge(),'target_ref':'hidden'}])),1,20)
    def test_hidden(self):self.assertIsNone(m.graph(Conn(),1,20))
    def test_routes(self):
        a=Principal(1,1,'a@x.invalid','a',101);b=Principal(2,2,'b@x.invalid','b',102);s=SessionStore();ta=s.issue(a).access_token;tb=s.issue(b).access_token
        calls=[]
        @contextmanager
        def connection(p):
            calls.append(p);yield Conn((center(),[edge()]) if p==a else (None,[]))
        with TestClient(m.create_app(store=s,connection=connection)) as c:
            g='/api/v1/stix/graph/1';h=lambda t:{'Authorization':'Bearer '+t}
            self.assertEqual(c.get(g).status_code,401);self.assertEqual(calls,[])
            self.assertEqual(c.get(g,headers=h(ta)).status_code,200)
            self.assertEqual(c.get(g+'?user_id=1',headers=h(tb)).status_code,404)
            self.assertEqual(c.get(m.MATRIX_PATH,headers=h(ta)).status_code,200)
            self.assertEqual(len(c.get('/openapi.json').json()['paths']),10)
            s.logout(ta);self.assertEqual(c.get(g,headers=h(ta)).status_code,401)
    def test_logout_during_graph(self):
        p=Principal(1,1,'a@x.invalid','a',101);s=SessionStore();t=s.issue(p).access_token
        @contextmanager
        def connection(principal):
            yield Conn((center(),[edge()]));s.logout(t)
        with TestClient(m.create_app(store=s,connection=connection)) as c:
            self.assertEqual(c.get('/api/v1/stix/graph/1',headers={'Authorization':'Bearer '+t}).status_code,401)

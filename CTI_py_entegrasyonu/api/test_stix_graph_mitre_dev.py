import unittest
from contextlib import contextmanager
from fastapi.testclient import TestClient
from api.stix_graph_mitre_dev import create_app,graph,matrix,GRAPH_SQL,MATRIX_SQL,GRAPH_PATH,MATRIX_PATH
from api.auth_sessions_dev import SessionStore
from api.auth_verify_dev import Principal

class Conn:
    def __init__(self,rows=None,row=None): self.rows=rows or [];self.row=row;self.calls=[]
    def execute(self,sql,params=()): self.calls.append((sql,params));return self
    def fetchall(self): return self.rows
    def fetchone(self): return self.row

def center(): return dict(version_id=1,stix_id='intrusion-set--a',object_type='intrusion-set',name='A')
def edge(): return dict(version_id=3,stix_id='relationship--c',kind='uses',source_ref='intrusion-set--a',target_ref='attack-pattern--b',neighbor_version_id=2,neighbor_id='attack-pattern--b',neighbor_type='attack-pattern',neighbor_name='B')
def row(i,t,s,**extra): return (i,s,t,dict(id=s,type=t,name=s,**extra))
def fixtures(): return [row(1,'x-mitre-matrix','m',x_mitre_domains=['enterprise-attack'],tactic_refs=['t','hidden']),row(2,'x-mitre-tactic','t',x_mitre_shortname='execution'),row(3,'attack-pattern','a',kill_chain_phases=[{'kill_chain_name':'mitre-attack','phase_name':'execution'}],external_references=[{'source_name':'mitre-attack','external_id':'T1000'}]),row(4,'attack-pattern','mobile',kill_chain_phases=[{'kill_chain_name':'mitre-mobile-attack','phase_name':'execution'}]),row(5,'attack-pattern','revoked',revoked=True,kill_chain_phases=[{'kill_chain_name':'mitre-attack','phase_name':'execution'}])]
class Tests(unittest.TestCase):
    def test_graph_contract(self):
        c=Conn(row=(center(),[edge()]));d=graph(c,1,1);self.assertEqual(d['edges'][0]['neighbor']['version_id'],2);self.assertEqual(c.calls,[(GRAPH_SQL,(1,2))]);self.assertFalse(d['truncated'])
    def test_graph_limit(self):
        e=edge();f={**e,'version_id':4,'stix_id':'relationship--d'};self.assertTrue(graph(Conn(row=(center(),[e,f])),1,1)['truncated'])
    def test_graph_hidden(self): self.assertIsNone(graph(Conn(row=(None,[])),1,20))
    def test_bad_edge(self):
        e={**edge(),'target_ref':'hidden'}
        with self.assertRaises(ValueError):graph(Conn(row=(center(),[e])),1,20)
    def test_matrix_domain_and_hidden_tactic(self):
        m=matrix(Conn(rows=fixtures()))['matrices'][0];self.assertEqual(len(m['tactics']),1);self.assertEqual([a['external_id'] for a in m['tactics'][0]['techniques']],['T1000'])
    def test_matrix_empty(self):self.assertEqual(matrix(Conn()),dict(matrices=[],limit_exceeded=False))
    def test_matrix_cap(self):self.assertEqual(matrix(Conn(rows=[None]*2501)),dict(matrices=[],limit_exceeded=True))
    def test_matrix_duplicate(self):
        with self.assertRaises(ValueError):matrix(Conn(rows=fixtures()*2))
    def test_routes_token_and_actor(self):
        a=Principal(1,1,'a@x.invalid','a',101);b=Principal(2,2,'b@x.invalid','b',102);s=SessionStore();ta=s.issue(a).access_token;tb=s.issue(b).access_token;calls=[]
        @contextmanager
        def connect(p):
            calls.append(p);yield Conn(rows=fixtures() if p==a else [],row=(center(),[edge()]) if p==a else (None,[]))
        with TestClient(create_app(store=s,connection=connect)) as c:
            g='/api/v1/stix/graph/1';h=lambda t:{'Authorization':'Bearer '+t}
            self.assertEqual(c.get(g).status_code,401);self.assertEqual(calls,[])
            self.assertEqual(c.get(g,headers=h(ta)).status_code,200)
            self.assertEqual(c.get(g+'?user_id=1',headers=h(tb)).status_code,404)
            self.assertEqual(c.get(MATRIX_PATH,headers=h(tb)).json()['matrices'],[])
            self.assertEqual(c.get(MATRIX_PATH,headers=h(ta)).headers['Cache-Control'],'no-store')
            s.logout(ta);self.assertEqual(c.get(g,headers=h(ta)).status_code,401)
            self.assertEqual(calls,[a,b,b,a]);self.assertEqual(len(c.get('/openapi.json').json()['paths']),10)
    def test_logout_during_graph(self):
        p=Principal(1,1,'a@x.invalid','a',101);s=SessionStore();t=s.issue(p).access_token
        @contextmanager
        def connect(principal):
            yield Conn(row=(center(),[edge()]));s.logout(t)
        with TestClient(create_app(store=s,connection=connect)) as c:self.assertEqual(c.get('/api/v1/stix/graph/1',headers={'Authorization':'Bearer '+t}).status_code,401)

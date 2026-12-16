import unittest
from contextlib import contextmanager
from copy import deepcopy
from datetime import date,timedelta
from fastapi.testclient import TestClient
from api import dashboard_dev as m
from api.auth_verify_dev import Principal
from api.auth_sessions_dev import SessionStore

def fixture(n=1,days=7):
    end=date(2026,12,15);start=end-timedelta(days=days-1)
    return dict(days=days,start=str(start),end=str(end),as_of='2026-12-15T12:00:00+00:00',total_visible=n,period_versions=n,period_objects=n,period_relationships=0,activity=[dict(date=str(start+timedelta(days=i)),count=n if i==days-1 else 0) for i in range(days)],distribution=[dict(object_type='malware',count=n)] if n else [],recent=[dict(version_id=1,stix_id='malware--a',object_type='malware',name='sample',ingested_at='2026-12-15T11:00:00+00:00')] if n else [])
class Cursor:
    def __init__(self,row):self.row=row
    def fetchone(self):return self.row
class Conn:
    def __init__(self,n=1,rls=True):self.n=n;self.rls=rls;self.calls=[]
    def execute(self,q,args=()):
        self.calls.append((q,args))
        return Cursor((self.rls,) if q==m.RLS_SQL else (fixture(self.n,args[0]),))
class Tests(unittest.TestCase):
    def test_sql(self):
        self.assertEqual(m.SQL.count('%s'),1)
        for text in ('visible AS MATERIALIZED','FROM cti.stix_object_versions','count(DISTINCT stix_id)','generate_series','LIMIT 10','statement_timestamp()'):
            self.assertIn(text,m.SQL)
    def test_valid_periods(self):
        for days in m.PERIODS:
            c=Conn();self.assertEqual(m.dashboard(c,days),fixture(days=days));self.assertEqual(c.calls,[(m.RLS_SQL,()),(m.SQL,(days,))])
    def test_empty(self):self.assertEqual(m.dashboard(Conn(0),7),fixture(0))
    def test_rls(self):
        c=Conn(rls=False)
        with self.assertRaises(RuntimeError):m.dashboard(c,7)
        self.assertEqual(len(c.calls),1)
    def test_reject_bad_totals(self):
        for k,v in [('total_visible',0),('period_objects',2),('period_relationships',1),('period_versions',True),('start','2026-01-01')]:
            d=fixture();d[k]=v
            with self.assertRaises(ValueError):m.validate_dashboard(d,7)
    def test_reject_bad_recent(self):
        for k,v in [('ingested_at','2026-12-16T00:00:00+00:00'),('stix_id','identity--a'),('version_id',0)]:
            d=fixture();d['recent'][0][k]=v
            with self.assertRaises(ValueError):m.validate_dashboard(d,7)
    def test_reject_bad_daily(self):
        d=fixture();d['activity'][0]['count']=1
        with self.assertRaises(ValueError):m.validate_dashboard(d,7)
    def test_route_isolation(self):
        a=Principal(1,1,'a@x.invalid','a',101);b=Principal(2,2,'b@x.invalid','b',102);s=SessionStore();ta=s.issue(a).access_token;tb=s.issue(b).access_token;calls=[]
        @contextmanager
        def conn(p):calls.append(p);yield Conn(int(p==a))
        with TestClient(m.create_app(store=s,connection=conn)) as c:
            h=lambda t:{'Authorization':'Bearer '+t}
            self.assertEqual(len(c.get('/openapi.json').json()['paths']),11)
            self.assertEqual(c.get(m.PATH).status_code,401);self.assertEqual(calls,[])
            self.assertEqual(c.get(m.PATH+'?days=8',headers=h(ta)).status_code,422);self.assertEqual(calls,[])
            self.assertEqual(c.get(m.PATH,headers=h(ta)).json(),fixture())
            r=c.get(m.PATH+'?user_id=1&days=14',headers=h(tb));self.assertEqual(r.json(),fixture(0,14));self.assertEqual(r.headers['cache-control'],'no-store')
            s.logout(ta);self.assertEqual(c.get(m.PATH,headers=h(ta)).status_code,401)
    def test_logout_during_query(self):
        a=Principal(1,1,'a@x.invalid','a',101);s=SessionStore();t=s.issue(a).access_token
        @contextmanager
        def conn(p):yield Conn();s.logout(t)
        with TestClient(m.create_app(store=s,connection=conn)) as c:self.assertEqual(c.get(m.PATH,headers={'Authorization':'Bearer '+t}).status_code,401)

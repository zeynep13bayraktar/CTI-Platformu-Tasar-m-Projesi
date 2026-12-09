import sqlite3,unittest,tempfile,json
from pathlib import Path
import cti_32_6_incremental as p

def obj(): return {'type':'malware','id':'malware--a','modified':'2026-11-05T00:00:00Z'}
def raw(more=False,token=None,objects=None):
    return p.t.canon({'objects':[obj()] if objects is None else objects,'more':more,**({'next':token} if token else {})})
def meta(token=None,first='2026-11-05T00:00:00Z',last='2026-11-05T00:00:00Z'):
    return {'url':p.request_url(token),'received_at':'2026-12-03T00:00:00Z','first':first,'last':last}
class Tests(unittest.TestCase):
    def setUp(self): self.c=sqlite3.connect(':memory:'); p.init(self.c); self.val=lambda o:(True,[])
    def tearDown(self): self.c.close()
    def test_resume_tied_timestamp(self):
        p.store(self.c,raw(True,'A'),meta(),None,self.val); p.verify(self.c)
        p.store(self.c,raw(),meta('A'),'A',self.val); p.verify(self.c)
        self.assertEqual(self.c.execute('SELECT count(*) FROM checks').fetchone(),(1,)); self.assertEqual(self.c.execute('SELECT complete FROM window').fetchone(),(1,))
    def test_old_header(self):
        with self.assertRaises(ValueError): p.store(self.c,raw(),meta(first=p.START),None,self.val)
        p.verify(self.c)
    def test_repeat_token(self):
        p.store(self.c,raw(True,'A'),meta(),None,self.val)
        with self.assertRaises(ValueError): p.store(self.c,raw(True,'A'),meta('A'),'A',self.val)
        p.verify(self.c)
    def test_interrupted_validation(self):
        def fail(o): raise RuntimeError('simulated failure')
        with self.assertRaises(RuntimeError): p.store(self.c,raw(),meta(),None,fail)
        p.verify(self.c); self.assertEqual(self.c.execute('SELECT count(*) FROM pages').fetchone(),(0,))
    def test_empty(self):
        p.store(self.c,raw(objects=[]),meta(first=None,last=None),None,self.val); p.verify(self.c)
        self.assertEqual(self.c.execute('SELECT last,complete FROM window').fetchone(),(None,1))
    def test_tamper(self):
        p.store(self.c,raw(),meta(),None,self.val)
        with self.c: self.c.execute("UPDATE pages SET sha='bad'")
        with self.assertRaises(ValueError): p.verify(self.c)
    def test_classify(self):
        o=obj(); row=(1,o,1,'private',False,True)
        for rows,ok,issues,want in [([],True,[],'new_id'),([row],True,[],'exact_existing_private'),([(1,o,2,'private',False,True)],True,[],'ownership_review'),([(1,o,1,'private',False,False)],True,[],'same_version_conflict'),([(1,dict(o,modified='2025-01-01T00:00:00Z'),1,'private',False,False)],True,[],'other_version_same_id'),([],False,[],'validation_review')]:
            self.assertEqual(p.classification(o,rows,ok,issues),want)
    def test_filter_same(self):
        self.assertIn('added_after=2026-11-04T00%3A00%3A00Z',p.request_url('a+/=')); self.assertIn('next=a%2B%2F%3D',p.request_url('a+/='))
if __name__=='__main__': unittest.main()

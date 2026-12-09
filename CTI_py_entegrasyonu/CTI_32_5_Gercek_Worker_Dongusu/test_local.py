import unittest,json,hashlib
from unittest.mock import patch
import cti_32_5_pilot as p
import cti_worker_live as w
from pathlib import Path
class Fake:
    def __init__(self,r): self.r=iter(r); self.calls=[]
    def execute(self,q,args): self.calls.append((q,args)); return self
    def fetchone(self): return (next(self.r),)
class Test(unittest.TestCase):
    def test_page(self):
        self.assertEqual(len(p.check_page(b'{"objects":[{"id":"a"}],"more":false}')[1]),1)
        for raw in (b'{"objects":[]}',b'{"objects":[{"id":"a"},{"id":"a"}]}',b'{"objects":[{}]}',b'{"objects":[{"id":"a"}],"more":true}',b'{"objects":[{"id":"a","id":"b"}]}'):
            with self.assertRaises((RuntimeError,ValueError)): p.check_page(raw)
    def test_collect(self):
        raw='{"objects":[{}]}'; sha=hashlib.sha256(raw.encode()).hexdigest(); c=Fake([{'status':'queued','sha256':sha,'count':1,'document_id':2,'run_id':3}]); self.assertEqual(w.run(c,'collect',1,raw,sha)['count'],1)
        with self.assertRaises(RuntimeError): w.run(c,'collect',1,raw,'wrong')
    def test_validation(self):
        c=Fake([[{'item_id':1,'token':'t','payload':{}}],{'status':'validated'},[]]);
        with patch.object(w,'validate',return_value=(True,[])): self.assertEqual(w.run(c,'validate',10)['counts'],{'validated':1})
    def test_import(self):
        c=Fake([[{'item_id':1,'token':'t'}],{'status':'duplicate'},[]]); self.assertEqual(w.run(c,'import',10)['counts'],{'duplicate':1})
    def test_live_identity(self):
        self.assertEqual(w.DB,'cti_platformu_vt'); self.assertEqual(w.PORT,5432); self.assertEqual(w.USERS,{'collect':'cti_collector_login','validate':'cti_validator_login','import':'cti_importer_login'})
    def test_worker_input(self):
        from types import SimpleNamespace
        with patch.object(p.subprocess,'run',return_value=SimpleNamespace(stdout='{"status":"queued"}',returncode=0)) as m:
            self.assertEqual(p.run_worker('collect','fake',raw='x',sha256='y')[0],0)
            a,kw=m.call_args; self.assertNotIn('fake',str(a)); self.assertEqual(json.loads(kw['input'])['password'],'fake'); self.assertFalse(any(k.upper().startswith('PG') for k in kw['env']))
if __name__=='__main__': unittest.main()

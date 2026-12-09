"""Dependency-free mock tests. Does not verify actual database behavior."""
import json, hashlib, unittest
from unittest.mock import patch
import cti_worker as w
class Fake:
    def __init__(self, responses): self.responses=iter(responses); self.calls=[]
    def execute(self,q,args): self.calls.append((q,args)); return self
    def fetchone(self): return (next(self.responses),)
class Tests(unittest.TestCase):
    def test_collect(self):
        raw=json.dumps({'objects':[{}]}); digest=hashlib.sha256(raw.encode()).hexdigest()
        c=Fake([{'status':'queued','sha256':digest,'count':1,'document_id':2,'run_id':3}]); self.assertEqual(w.run(c,'collect',1,raw,digest)['count'],1)
        with self.assertRaises(RuntimeError): w.run(c,'collect',1,raw,'wrong')
        self.assertEqual(len(c.calls),1)
    def test_validation(self):
        c=Fake([[{'item_id':1,'token':'a','payload':{}}],{'status':'rejected'},[]])
        with patch.object(w,'validate',return_value=(False,[{'severity':'error'}])): r=w.run(c,'validate',10)
        self.assertEqual(r,{'status':'no_claimable_work','processed':1,'counts':{'rejected':1}})
        self.assertEqual(c.calls[1][1][3],False)
    def test_import_budget(self):
        c=Fake([[{'item_id':1,'token':'a'}],{'status':'imported'}]); self.assertEqual(w.run(c,'import',1)['status'],'item_budget'); self.assertEqual(len(c.calls),2)
    def test_unexpected_response(self):
        c=Fake([[{'item_id':1,'token':'a'}],{'status':'unknown'}]);
        with self.assertRaises(RuntimeError): w.run(c,'import',1)
if __name__=='__main__': unittest.main()

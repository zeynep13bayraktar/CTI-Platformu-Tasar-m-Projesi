import sqlite3, tempfile, unittest
from pathlib import Path
from contextlib import closing
import cti_33_0_bridge as b
from test_incremental import raw,meta
class Tests(unittest.TestCase):
    def setUp(self): self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name)
    def tearDown(self): self.tmp.cleanup()
    def scan(self,name,body,validator=lambda o:(True,[])):
        f=self.path/('scan_'+name+'.sqlite3')
        with closing(sqlite3.connect(f)) as c:
            b.inc.init(c); b.inc.store(c,body,meta(),None,validator)
        return f
    def test_empty(self):
        self.scan('1',raw(objects=[])); r,p=b.inspect(self.path,{}); self.assertEqual(r['received_occurrences'],0); self.assertFalse(p)
    def test_prior_nonempty_preserved(self):
        self.scan('1',raw()); self.scan('2',raw(objects=[])); r,p=b.inspect(self.path,{}); self.assertEqual(len(p),1)
    def test_dedup_and_receipt(self):
        self.scan('1',raw()); self.scan('2',raw()); r,p=b.inspect(self.path,{}); self.assertEqual(len(p),1)
        sha=next(iter(p)); r,p=b.inspect(self.path,{sha:{'sha256':sha,'count':1,'status':'page_verified_private'}}); self.assertFalse(p)
    def test_partial(self):
        self.scan('1',raw(True,'A')); r,p=b.inspect(self.path,{}); self.assertEqual(r['partial_windows'],1); self.assertFalse(p)
    def test_invalid(self):
        self.scan('1',raw(),lambda o:(True,[{'severity':'warning'}])); r,p=b.inspect(self.path,{}); self.assertEqual(r['review_pages'],1); self.assertFalse(p)
    def test_tamper(self):
        f=self.scan('1',raw());
        with closing(sqlite3.connect(f)) as c:
            with c: c.execute("UPDATE pages SET sha='bad'")
        with self.assertRaises(ValueError): b.inspect(self.path,{})
if __name__=='__main__': unittest.main()

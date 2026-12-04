import tempfile, unittest, sqlite3
from pathlib import Path
from contextlib import closing
import cti_32_7_monitor as m
from test_incremental import raw,meta

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name); self.v=lambda o:(True,[])
    def tearDown(self): self.tmp.cleanup()
    def test_empty_then_fresh(self):
        a=m.select_window(self.path)
        r=m.scan(a,lambda t:(raw(objects=[]),meta(t,None,None)),1,self.v)
        self.assertEqual(r['status'],'staging_no_objects_returned'); self.assertIsNone(r['applied_watermark']); self.assertTrue(r['scan_complete'])
        b=m.select_window(self.path); self.assertNotEqual(a,b); self.assertTrue(a.exists())
        r=m.scan(b,lambda t:(raw(),meta(t)),1,self.v); self.assertEqual(r['status'],'staging_review_required'); self.assertEqual(r['unique'],1)
    def test_resume_partial(self):
        a=m.select_window(self.path)
        r=m.scan(a,lambda t:(raw(True,'A'),meta(t)),1,self.v); self.assertFalse(r['scan_complete'])
        self.assertEqual(m.select_window(self.path),a)
        def send(t):
            self.assertEqual(t,'A'); return raw(),meta(t)
        r=m.scan(a,send,1,self.v); self.assertTrue(r['scan_complete']); self.assertEqual(r['received'],2); self.assertEqual(r['unique'],1)
    def test_restart_preserves_partial(self):
        a=m.select_window(self.path); m.scan(a,lambda t:(raw(True,'A'),meta(t)),1,self.v)
        b=m.select_window(self.path,True); self.assertNotEqual(a,b); self.assertTrue(a.exists())
    def test_failure_preserves_checkpoint(self):
        a=m.select_window(self.path); m.scan(a,lambda t:(raw(True,'A'),meta(t)),1,self.v)
        with self.assertRaises(ValueError): m.scan(a,lambda t:(raw(True,'A'),meta(t)),1,self.v)
        with closing(m.open_ro(a)) as c:
            m.p.verify(c); self.assertEqual(c.execute('SELECT next,complete FROM window').fetchone(),('A',0))
    def test_review_warning(self):
        a=m.select_window(self.path); r=m.scan(a,lambda t:(raw(),meta(t)),1,lambda o:(True,[{'severity':'warning'}])); self.assertEqual(r['validation_review'],1)
    def test_tampered_window_stops(self):
        a=m.select_window(self.path); m.scan(a,lambda t:(raw(),meta(t)),1,self.v)
        with closing(sqlite3.connect(a)) as c:
            with c: c.execute("UPDATE pages SET sha='bad'")
        with self.assertRaises(ValueError): m.select_window(self.path)
if __name__=='__main__': unittest.main()

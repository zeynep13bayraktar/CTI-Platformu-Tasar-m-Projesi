import unittest,tempfile
from pathlib import Path
from cti_32_9_vault import valid_password,entropy,write_store,USERS,plain_path
class Test(unittest.TestCase):
    def test_password(self):
        self.assertTrue(valid_password('a'*20)); self.assertFalse(valid_password('a'*19)); self.assertFalse(valid_password('a'*20+' ')); self.assertFalse(valid_password('a'*20+'ş'))
    def test_entropy(self):
        self.assertEqual(len(set(entropy(s) for s in USERS)),3)
        with self.assertRaises(RuntimeError): entropy('other')
    def test_store_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'store'; pw={s:s*20 for s in USERS}
            write_store(p,pw,lambda b,s,e:b'encrypted-'+s.encode())
            self.assertEqual(len(list(p.iterdir())),3)
            with self.assertRaises(RuntimeError): write_store(p,pw,lambda *a:b'x')
    def test_failed_store(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'store'; pw={s:s*20 for s in USERS}
            with self.assertRaises(RuntimeError): write_store(p,pw,lambda b,s,e:b)
            self.assertFalse(p.exists()); self.assertEqual(list(Path(d).iterdir()),[])
    def test_path(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RuntimeError): plain_path(Path(d))
if __name__=='__main__': unittest.main()

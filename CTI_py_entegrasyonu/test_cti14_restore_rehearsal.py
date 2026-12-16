import copy
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock
from cti14_restore_rehearsal import compare, connect_args, digest, prepare_role_restore, check_bootstrap

class RehearsalContract(unittest.TestCase):
    def setUp(self):
        self.a={'catalog':{'functions':'a'},'data':{'users':[0,'b']},'sequences':{'seq':[1,False]},'roles':'c','memberships':'d'}
    def test_equal(self):
        compare(self.a,copy.deepcopy(self.a),'test')
    def test_data_difference(self):
        b=copy.deepcopy(self.a); b['data']['users'][0]=1
        with self.assertRaisesRegex(RuntimeError,'data:users'): compare(self.a,b,'test')
    def test_missing_schema(self):
        b=copy.deepcopy(self.a); b['catalog'].clear()
        with self.assertRaisesRegex(RuntimeError,'catalog:functions'): compare(self.a,b,'test')
    def test_sequence_difference(self):
        b=copy.deepcopy(self.a); b['sequences']['seq'][1]=True
        with self.assertRaisesRegex(RuntimeError,'sequences:seq'): compare(self.a,b,'test')
    def test_roles_difference(self):
        b=copy.deepcopy(self.a); b['roles']='x'
        with self.assertRaisesRegex(RuntimeError,'roles'): compare(self.a,b,'test')
    def test_port_rejected(self):
        with self.assertRaises(RuntimeError): connect_args(55432,'postgres','cti_api_dev')
    def test_digest(self):
        self.assertEqual(digest([('a',1)]),digest([('a',1)]))
        self.assertNotEqual(digest([('a',1)]),digest([('a',2)]))
    def test_preserve_roles_and_grantor_bytes(self):
        with TemporaryDirectory() as d:
            original=Path(d)/'source.sql'; target=Path(d)/'target.sql'
            raw=(b'CREATE ROLE postgres;\r\nALTER ROLE postgres WITH SUPERUSER LOGIN;\r\n'
                 b'CREATE ROLE cti_ingest_service;\r\n'
                 b'GRANT cti_ingest_service TO example WITH INHERIT TRUE GRANTED BY postgres;\r\n')
            original.write_bytes(raw)
            prepare_role_restore(original,target)
            self.assertEqual(original.read_bytes(),raw)
            self.assertEqual(target.read_bytes(),raw.split(b'\r\n',1)[1])
    def test_quoted_bootstrap(self):
        with TemporaryDirectory() as d:
            original=Path(d)/'source.sql'; target=Path(d)/'target.sql'
            original.write_bytes(b'CREATE ROLE "postgres";\nALTER ROLE "postgres" WITH LOGIN;\n')
            prepare_role_restore(original,target)
            self.assertEqual(target.read_bytes(),b'ALTER ROLE "postgres" WITH LOGIN;\n')
    def test_missing_duplicate_or_nonstandalone_bootstrap(self):
        for raw in (b'CREATE ROLE other;\n',b'CREATE ROLE postgres;\nCREATE ROLE "postgres";\n',b'CREATE ROLE postgres; GRANT role_a TO role_b;\n'):
            with self.subTest(raw=raw), TemporaryDirectory() as d:
                original=Path(d)/'source.sql'; target=Path(d)/'target.sql'
                original.write_bytes(raw)
                with self.assertRaisesRegex(RuntimeError,'exactly one'):
                    prepare_role_restore(original,target)
                self.assertFalse(target.exists())
    def test_no_overwrite_role_file(self):
        with TemporaryDirectory() as d:
            original=Path(d)/'source.sql'; target=Path(d)/'target.sql'
            original.write_bytes(b'CREATE ROLE postgres;\n'); target.write_bytes(b'keep')
            with self.assertRaises(RuntimeError): prepare_role_restore(original,target)
            self.assertEqual(target.read_bytes(),b'keep')
    def test_bootstrap_identity(self):
        conn=Mock(); conn.execute.return_value.fetchone.return_value=(10,True,True)
        check_bootstrap(conn)
        for row in ((12345,True,True),(10,False,True),(10,True,False),None):
            conn.execute.return_value.fetchone.return_value=row
            with self.assertRaisesRegex(RuntimeError,'bootstrap superuser'): check_bootstrap(conn)
    def test_grantor_difference(self):
        a=copy.deepcopy(self.a); b=copy.deepcopy(self.a)
        a['memberships']=digest([('service','member','postgres',False,True,True)])
        b['memberships']=digest([('service','member','other',False,True,True)])
        with self.assertRaisesRegex(RuntimeError,'memberships'): compare(a,b,'test')
if __name__=='__main__': unittest.main()

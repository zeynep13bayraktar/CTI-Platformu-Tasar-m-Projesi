import os
import unittest
from unittest.mock import patch
from dataclasses import replace
from api.actor_db_dev import actor_connection, IDENTITY_SQL, OPTIONS
from api.auth_users_dev import Credential, DB, PORT, HOST
from api.auth_verify_dev import Principal, AuthenticationUnavailable
from api.auth_sessions_dev import InvalidSession


def record(uid=1,role='cti_api_demo_login',oid=100):
    return Credential(uid,1,f'u{uid}@example.invalid',role,oid,'a'*64,'b'*64,'P'*24)


def principal(r):
    return Principal(r.user_id,r.organization_id,r.email,r.db_role,r.db_role_oid)


def row(r):
    return (DB,str(PORT),r.db_role,r.db_role,r.user_id,'on','read committed',r.db_role_oid,
            True,False,False,False,False,False,True,r.user_id,r.organization_id,r.email,True,HOST+'/32')


class Fake:
    def __init__(self, rows):
        self.rows = iter(rows)
        self.closed = False
        self.calls = 0
    def __enter__(self): return self
    def __exit__(self,*args): self.closed = True
    def execute(self,sql):
        assert sql == IDENTITY_SQL
        self.calls += 1
        return self
    def fetchone(self): return next(self.rows)


class Tests(unittest.TestCase):
    def setUp(self):
        self.r = record()
        self.p = principal(self.r)
        self.fake = Fake([row(self.r),row(self.r)])
        self.kw = None
        self.env = patch.dict(os.environ,{},clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)
    def connect(self,**kw):
        self.kw = kw
        return self.fake
    def run_connection(self,p=None,records=None):
        with actor_connection(self.p if p is None else p,loader=lambda:[self.r] if records is None else records,connector=self.connect) as conn:
            self.assertIs(conn,self.fake)
    def test_valid(self):
        self.run_connection()
        self.assertEqual(self.fake.calls,2)
        self.assertTrue(self.fake.closed)
        self.assertEqual(self.kw['user'],self.r.db_role)
        self.assertEqual(self.kw['password'],self.r.db_password)
        self.assertEqual((self.kw['host'],self.kw['hostaddr'],self.kw['port'],self.kw['dbname']),(HOST,HOST,PORT,DB))
        self.assertEqual(self.kw['options'],OPTIONS)
    def test_non_principal(self):
        with self.assertRaises(InvalidSession): self.run_connection(p='demo')
        self.assertIsNone(self.kw)
    def test_missing(self):
        with self.assertRaises(InvalidSession): self.run_connection(records=[])
        self.assertIsNone(self.kw)
    def test_changed_principal(self):
        for p in (replace(self.p,email='other@example.invalid'),replace(self.p,organization_id=5),replace(self.p,db_role_oid=8),replace(self.p,db_role='cti_api_other')):
            with self.subTest(p=p),self.assertRaises(InvalidSession): self.run_connection(p=p)
        self.assertIsNone(self.kw)
    def test_duplicate_store(self):
        with self.assertRaises(AuthenticationUnavailable): self.run_connection(records=[self.r,self.r])
        self.assertIsNone(self.kw)
    def test_pg_environment(self):
        with patch.dict(os.environ,{'PGHOST':'other'}),self.assertRaises(AuthenticationUnavailable): self.run_connection()
        self.assertIsNone(self.kw)
    def test_identity_mismatch(self):
        for i,value in [(0,'wrong'),(1,'5432'),(2,'postgres'),(3,'postgres'),(4,2),(5,'off'),(6,'repeatable read'),(7,999),(8,False),(9,True),(10,True),(11,True),(12,True),(13,True),(14,False),(15,None),(16,2),(17,'wrong'),(18,False),(19,'192.0.2.1')]:
            bad=list(row(self.r));bad[i]=value
            self.fake=Fake([tuple(bad)])
            with self.subTest(field=i),self.assertRaises(InvalidSession): self.run_connection()
            self.assertTrue(self.fake.closed)
    def test_missing_profile(self):
        self.fake=Fake([None])
        with self.assertRaises(InvalidSession): self.run_connection()
    def test_recheck_after_operation(self):
        bad=list(row(self.r));bad[15]=None
        self.fake=Fake([row(self.r),tuple(bad)])
        with self.assertRaises(InvalidSession): self.run_connection()
        self.assertTrue(self.fake.closed)
    def test_connection_error_redacted(self):
        def fail(**kw): raise RuntimeError('secret value')
        with self.assertRaisesRegex(AuthenticationUnavailable,'^Database service unavailable$'):
            with actor_connection(self.p,loader=lambda:[self.r],connector=fail): self.fail()
    def test_distinct_role_no_fallback(self):
        r=record(2,'cti_api_other',200)
        self.fake=Fake([row(r),row(r)])
        self.run_connection(principal(r),[self.r,r])
        self.assertEqual(self.kw['user'],r.db_role)
    def test_body_error_closes(self):
        with self.assertRaises(AuthenticationUnavailable):
            with actor_connection(self.p,loader=lambda:[self.r],connector=self.connect): raise RuntimeError('query error')
        self.assertTrue(self.fake.closed)

if __name__=='__main__': unittest.main()

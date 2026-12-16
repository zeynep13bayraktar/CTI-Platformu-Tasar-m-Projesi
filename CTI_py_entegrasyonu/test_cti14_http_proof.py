import base64, unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
from api.auth_users_dev import Credential
from api.auth_verify_dev import Principal, derive, InvalidCredentials
from api.auth_sessions_dev import InvalidSession
from cti_app_rehearsal.runtime import Runtime, valid_target, principal_of, PORT
from cti_app_rehearsal.monitoring_dev import create_app
DB='cti14http_0123456789abcdef'
def protector(b,enc):
    # Fake reversible protection solely for local unit tests, never real crypto.
    return base64.b64encode(b) if enc else base64.b64decode(b)
def record():
    salt=bytes(32)
    return Credential(900000001403,1,'actor900000001403@example.invalid','cti_api_r14_0123456789abcdef_a',1234,salt.hex(),derive('synthetic-password',salt),'synthetic-db-password-123456')
class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.r=record()
    def rt(self,connector=None): return Runtime(DB,[self.r],protector,connector)
    def test_target(self):
        for db in ('cti_platformu_vt','cti_api_dev','postgres','cti14http_x','cti14http_0123456789ABCDEF',DB+'x'):
            self.assertFalse(valid_target(db))
            with self.assertRaises(RuntimeError): Runtime(db,[],protector)
        self.assertTrue(valid_target(DB))
    def test_pg_environment(self):
        with patch.dict('os.environ',{'PGPORT':'5432'}):
            with self.assertRaises(RuntimeError): self.rt()
    def test_envelope(self):
        rt=self.rt(); self.assertEqual(rt.records(),[self.r]); self.assertNotIn(self.r.db_password.encode(),rt.blobs[0])
        rt.db='cti14http_ffffffffffffffff'
        with self.assertRaises(RuntimeError): rt.records()
    def test_wrong_namespace(self):
        with self.assertRaises(RuntimeError): Runtime('cti14http_ffffffffffffffff',[self.r],protector)
    def test_plaintext_rejected(self):
        with self.assertRaises(RuntimeError): Runtime(DB,[self.r],lambda b,e:b)
    def test_no_default_factory(self):
        with self.assertRaises(TypeError): create_app()
    def test_route_contract(self):
        a=self.rt().app(); paths=a.openapi()['paths']; self.assertEqual(len(paths),18)
        self.assertEqual({p for p,v in paths.items() if 'post' in v},{'/api/v1/auth/login','/api/v1/auth/logout'})
        from api.monitoring_dev import create_app as old
        self.assertEqual(set(paths),set(old().openapi()['paths']))
    def test_unauthenticated_routes(self):
        from fastapi.testclient import TestClient
        with TestClient(self.rt().app()) as c:
            for path,methods in c.get('/openapi.json').json()['paths'].items():
                if 'get' in methods:
                    r=c.get(path.replace('{version_id}','26705')); self.assertEqual(r.status_code,401,path); self.assertEqual(r.headers['cache-control'],'no-store')
    def test_identity_guard(self):
        rt=self.rt(); c=MagicMock(); p=principal_of(self.r)
        good=(DB,str(PORT),p.db_role,p.db_role,p.user_id,'on','read committed',p.db_role_oid,True,False,False,False,False,False,True,p.user_id,p.organization_id,p.email,True,'127.0.0.1/32')
        c.execute.return_value.fetchone.return_value=good; rt.assert_identity(c,p)
        for index,val in ((0,'cti_platformu_vt'),(1,'5432'),(7,5678),(9,True),(18,False),(19,'192.168.1.2')):
            row=list(good); row[index]=val; c.execute.return_value.fetchone.return_value=tuple(row)
            with self.assertRaises(InvalidSession): rt.assert_identity(c,p)
    def test_explicit_connection_and_postcheck(self):
        connector=MagicMock(); rt=self.rt(connector); p=principal_of(self.r); conn=connector.return_value.__enter__.return_value
        good=(DB,str(PORT),p.db_role,p.db_role,p.user_id,'on','read committed',p.db_role_oid,True,False,False,False,False,False,True,p.user_id,p.organization_id,p.email,True,'127.0.0.1')
        conn.execute.return_value.fetchone.return_value=good
        with rt.connection(p): pass
        self.assertEqual(conn.execute.call_count,2); kw=connector.call_args.kwargs
        self.assertEqual((kw['host'],kw['port'],kw['dbname'],kw['user']),('127.0.0.1',55433,DB,self.r.db_role)); self.assertIn('default_transaction_read_only=on',kw['options'])
        conn.execute.return_value.fetchone.side_effect=[good,None]
        with self.assertRaises(InvalidSession):
            with rt.connection(p): pass
    def test_wrong_password_no_database(self):
        connector=MagicMock(); rt=self.rt(connector)
        with self.assertRaises(InvalidCredentials): rt.verify(self.r.email,'wrong')
        connector.assert_not_called()
    def test_six_app_sql_names(self):
        root=Path(__file__).parent/'cti_app_rehearsal'; text='\n'.join(p.read_text(encoding='utf-8') for p in root.glob('*_dev.py'))
        for name in ('v2_auth_self_profile','v2_auth_self_access','pipeline_summary','sharing_governance_summary','iam_summary','audit_summary'):
            self.assertIn('cti.'+name+'_app()',text); self.assertNotIn('cti.'+name+'_dev()',text)
        self.assertNotIn('verify=authenticate',text); self.assertNotIn('connection=actor_connection',text)
class SnapshotTests(unittest.TestCase):
    def states(self):
        from cti14_http_proof import TABLES, SQL_HASHES, RUN_ID
        old={x:[0,'hash'] for x in ['users','v2_db_actor_bindings']+[f't{i}' for i in range(54)]}
        new={**old,**{x:[1,'new'] for x in TABLES}}
        a=({'data':old},); b=({'data':new}, {}, {})
        record={'run_id':RUN_ID,'source_snapshot':a[0],'rehearsal_snapshot':b[0],'candidate_sha256':SQL_HASHES.copy()}
        import copy
        return a,b,copy.deepcopy(record)
    def test_accepted_59_tables(self):
        from cti14_http_proof import verify_rehearsal_snapshot
        a,b,r=self.states(); verify_rehearsal_snapshot(b,a,r)
    def test_reject_old_or_unexpected_tables(self):
        from cti14_http_proof import verify_rehearsal_snapshot, TABLES
        a,b,r=self.states()
        with self.assertRaisesRegex(RuntimeError,'table inventory'): verify_rehearsal_snapshot(a,a,r)
        b[0]['data'].pop(next(iter(TABLES))); b[0]['data']['unexpected']=[1,'new']
        with self.assertRaisesRegex(RuntimeError,'table inventory'): verify_rehearsal_snapshot(b,a,r)
    def test_reject_modified_snapshot(self):
        from cti14_http_proof import verify_rehearsal_snapshot
        a,b,r=self.states(); b[0]['data']['t1']=[1,'different']
        with self.assertRaisesRegex(RuntimeError,'State changed'): verify_rehearsal_snapshot(b,a,r)
    def test_reject_new_user_and_candidate_hash(self):
        from cti14_http_proof import verify_rehearsal_snapshot
        a,b,r=self.states(); b[0]['data']['users']=[1,'new']
        with self.assertRaisesRegex(RuntimeError,'user/binding'): verify_rehearsal_snapshot(b,a,r)
        a,b,r=self.states(); r['candidate_sha256']={}
        with self.assertRaisesRegex(RuntimeError,'candidate hashes'): verify_rehearsal_snapshot(b,a,r)
    def test_readonly_capture(self):
        from cti14_http_proof import collect_rehearsal, DB, REHEARSAL_PORT
        cluster=Path('/tmp/cti14-test-cluster')
        with patch('cti14_http_proof.connect') as conn, patch('cti14_http_proof.check_bootstrap') as boot, patch('cti14_http_proof.setup') as setup, patch('cti14_http_proof.check_inactive') as inactive, patch('cti14_http_proof.capture') as capture:
            c=conn.return_value.__enter__.return_value
            c.execute.return_value.fetchone.side_effect=[(DB,str(REHEARSAL_PORT),'postgres','postgres','127.0.0.1',str(cluster),'on','read committed',180007),(False,)]
            self.assertIs(collect_rehearsal('pw',cluster),capture.return_value)
            conn.assert_called_once_with('pw',DB); self.assertEqual(c.execute.call_args_list[0].args,('SET TRANSACTION READ ONLY',))
            for f in (boot,setup,inactive,capture): f.assert_called_once_with(c)
    def test_wrong_target_rejected_before_capture(self):
        from cti14_http_proof import collect_rehearsal, DB
        cluster=Path('/tmp/cti14-test-cluster')
        with patch('cti14_http_proof.connect') as conn, patch('cti14_http_proof.capture') as capture:
            c=conn.return_value.__enter__.return_value
            c.execute.return_value.fetchone.return_value=(DB,'5432','postgres','postgres','127.0.0.1',str(cluster),'on','read committed',180007)
            with self.assertRaisesRegex(RuntimeError,'Wrong T157'): collect_rehearsal('pw',cluster)
            capture.assert_not_called()

if __name__=='__main__': unittest.main()

import unittest
from unittest.mock import Mock,patch
from contextlib import contextmanager
from api.auth_users_dev import Credential
from api.auth_verify_dev import Principal,AuthenticationUnavailable
from api.auth_sessions_dev import InvalidSession
from cti_main_runtime_candidate import MainRuntimeCandidate,valid_role,PATHS,PROBE,DB,PORT
from cti14_runtime_prepare import selector,check_state
from cti14_restore_rehearsal import digest
from cti14_relation_diagnostic import RUN_ID
ROLE='cti_api_app_'+'a'*16
R=Credential(1,1,'unit@example.invalid',ROLE,123,'a'*64,'b'*64,'x'*32)
P=Principal(1,1,R.email,ROLE,123)
class RuntimeTests(unittest.TestCase):
    def test_routes(self):
        app=MainRuntimeCandidate(42,lambda:[]).app()
        self.assertEqual(set(app.openapi()['paths']),PATHS);self.assertEqual(len(PATHS),17)
        self.assertNotIn(PROBE,[getattr(r,'path',None) for r in app.routes])
    def test_requires_oid(self):
        for oid in (0,True,-1,None):
            with self.assertRaises(RuntimeError):MainRuntimeCandidate(oid,lambda:[])
    def test_role_namespace(self):
        self.assertTrue(valid_role(ROLE));self.assertFalse(valid_role('cti_api_demo_login'));self.assertFalse(valid_role('cti_api_r14_'+'a'*16+'_a'))
    def test_dev_records_rejected(self):
        from dataclasses import replace
        with self.assertRaises(RuntimeError):MainRuntimeCandidate(42,lambda:[replace(R,db_role='cti_api_demo_login')]).records()
    def test_empty_loader(self):
        with self.assertRaises(InvalidSession):MainRuntimeCandidate(42,lambda:[]).record(P)
    def test_connect_target_and_checks(self):
        conn=Mock();calls=[]
        @contextmanager
        def connect(**kw):
            calls.append(kw);yield conn
        runtime=MainRuntimeCandidate(42,lambda:[R],connect);runtime.identity=Mock()
        with patch.dict('os.environ',{},clear=True):
            with runtime.connection(P) as got:self.assertIs(got,conn)
        self.assertEqual((calls[0]['host'],calls[0]['port'],calls[0]['dbname'],calls[0]['require_auth']),('127.0.0.1',5432,'cti_platformu_vt','scram-sha-256'))
        self.assertEqual(runtime.identity.call_count,2)
    def test_pg_environment_denied(self):
        connector=Mock();runtime=MainRuntimeCandidate(42,lambda:[R],connector)
        with patch.dict('os.environ',{'PGHOST':'other'},clear=True):
            with self.assertRaises(AuthenticationUnavailable):
                with runtime.connection(P):pass
        connector.assert_not_called()
    def test_oid_mismatch(self):
        c=Mock();c.execute.return_value.fetchone.side_effect=[(DB,str(PORT),ROLE,ROLE,1,'on','read committed',123,True,False,False,False,False,False,True,1,1,R.email,True,'127.0.0.1'),(43,)]
        with self.assertRaises(InvalidSession):MainRuntimeCandidate(42,lambda:[R]).identity(c,P)
    def test_selector(self):
        self.assertEqual(selector(['all'],ROLE,set(),'db'),'all'); self.assertEqual(selector([DB],ROLE,set(),'db'),'exact')
        self.assertEqual(selector(['+cti_tenant_reader'],ROLE,{'cti_tenant_reader'},'user'),'membership')
        self.assertEqual(selector(['/cti_api_.*'],ROLE,set(),'user'),'review');self.assertEqual(selector(['postgres'],ROLE,set(),'user'),'other')
    def test_snapshot(self):
        snap={'data':{**{str(i):[0,'x'] for i in range(57)},'users':[0,'x'],'v2_db_actor_bindings':[0,'x']}}
        extra={'x':[]};record={'run_id':RUN_ID,'scope':'main SQL migration only; no real account or MITRE approval','main_snapshot':snap,'extra_acl_digest':digest(extra)}
        check_state((snap,{},extra),record)
        with self.assertRaises(RuntimeError):check_state((snap,{},{'x':[1]}),record)
        with self.assertRaises(RuntimeError):check_state(({'data':{}},{},extra),record)
if __name__=='__main__':unittest.main()

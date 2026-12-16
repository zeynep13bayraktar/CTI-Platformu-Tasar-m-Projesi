import unittest
from unittest.mock import Mock,patch
from copy import deepcopy
from cti14_main_runtime import *
from api.auth_users_dev import Credential
from cti_main_runtime_candidate import PROBE
ROLE_NAME='cti_api_app_'+'a'*16
R=Credential(1,1,'unit@example.invalid',ROLE_NAME,123,'a'*64,'b'*64,'x'*32)

def records():
    ident={'database_oid':42}; common={'main_identity':ident,'run_id':RUN_ID};snap={'data':{**{str(i):[0,'x'] for i in range(55)},**{n:[1,'x'] for n in ('users','v2_db_actor_bindings','v2_org_memberships','v2_org_user_roles')}}}
    fields={'role':ROLE_NAME,'user_id':1,'role_oid':123,'vault_sha256':'a'*64,'extra_acl_digest':'b'*64}
    return deepcopy([common,{**common,'planned_role':ROLE_NAME},{**common,'role':ROLE_NAME},{**common,**fields,'scope':SCOPE,'main_snapshot':snap},{**common,**fields,'snapshot':snap}])

class RuntimeAcceptance(unittest.TestCase):
    def test_valid_chain(self):validate_records(*records())
    def test_wrong_identity(self):
        a=records();a[3]['main_identity']={'database_oid':43}
        with self.assertRaises(RuntimeError):validate_records(*a)
    def test_wrong_role(self):
        a=records();a[2]['role']='cti_api_demo_login'
        with self.assertRaises(RuntimeError):validate_records(*a)
    def test_wrong_scope(self):
        a=records();a[3]['scope']='not accepted'
        with self.assertRaises(RuntimeError):validate_records(*a)
    def test_wrong_snapshot(self):
        a=records();a[4]['snapshot']={}
        with self.assertRaises(RuntimeError):validate_records(*a)
    def test_extra_identity(self):
        a=records();a[3]['main_snapshot']['data']['users'][0]=2
        with self.assertRaises(RuntimeError):validate_records(*a)
    def test_wrong_vault(self):
        a=records();a[4]['vault_sha256']='b'*64
        with self.assertRaises(RuntimeError):validate_records(*a)
    def test_routes(self):
        app=app_for(MainRuntimeCandidate(42,lambda:[]));self.assertEqual(set(app.openapi()['paths']),PATHS);self.assertEqual(app.openapi()['info']['version'],VERSION);self.assertNotIn(PROBE,PATHS)
    def test_trusted_host(self):
        from fastapi.testclient import TestClient
        app=app_for(MainRuntimeCandidate(42,lambda:[]))
        with TestClient(app,base_url='http://127.0.0.1') as c:
            self.assertEqual(c.get('/api/v1/auth/me').status_code,401)
            self.assertEqual(c.get('/api/v1/auth/me',headers={'Host':'evil.invalid'}).status_code,400)
    def test_identity(self):
        me={'user_id':1,'organization_id':1,'email':R.email,'authenticated':True};access={**me,'effective_permissions':list(PERMISSIONS)}
        proof_identity(me,access,R)
        with self.assertRaises(RuntimeError):proof_identity(me,{**access,'effective_permissions':['audit.read']},R)
        with self.assertRaises(RuntimeError):proof_identity({**me,'user_id':2},access,R)
    def test_fixed_port(self):
        with patch('http.client.HTTPConnection') as c:
            with self.assertRaises(RuntimeError):request(8001,'GET','/api/v1/auth/me',401)
            c.assert_not_called()
    def test_request_challenge(self):
        with patch('http.client.HTTPConnection') as c:
            r=c.return_value.getresponse.return_value;r.status=401;r.read.return_value=b'{"detail":"Invalid credentials or session"}'
            r.getheader.side_effect=lambda k: {'Content-Type':'application/json','Cache-Control':'no-store','WWW-Authenticate':'Bearer'}.get(k)
            self.assertEqual(request(UI_PORT,'GET','/api/v1/auth/me',401)['detail'],'Invalid credentials or session');c.assert_called_once_with('127.0.0.1',5173,timeout=45)
            r.getheader.side_effect=lambda k: {'Content-Type':'application/json','Cache-Control':'no-store'}.get(k)
            with self.assertRaises(RuntimeError):request(UI_PORT,'GET','/api/v1/auth/me',401)
if __name__=='__main__':unittest.main()

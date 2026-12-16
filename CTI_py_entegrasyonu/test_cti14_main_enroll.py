import copy,json,tempfile,unittest
from pathlib import Path
from cti14_main_enroll import CHANGED,validate_delta,validate_password,ROLE
from cti_main_vault import encode,decode,write_vault,load_vault
from api.auth_users_dev import Credential
ROLE_DB='cti_api_app_'+'a'*16
R=Credential(1,1,'unit@example.invalid',ROLE_DB,123,'a'*64,'b'*64,'x'*32)
IDENTITY={'database_oid':42,'system_identifier':'123','data_directory':'C:/unit','server_version_num':180007}
# A test-only reversible transform, not encryption or DPAPI.
def fake(data,protect): return bytes(x^165 for x in data)
def path_check(p,d):
    assert p.is_dir() if d else p.is_file(); return p

def fixture():
    a={'catalog':{'relations':'same'},'data':{**{k:[0,'old'] for k in CHANGED},'stix_object_versions':[31799,'old']},'sequences':{'users_id_seq':[1,False],'other':[1,True]}}
    b=copy.deepcopy(a)
    for k in CHANGED:b['data'][k]=[1,'new']
    b['sequences']['users_id_seq']=[1,True]
    return [(a,{},{}),(b,{},{}),ROLE_DB,[('postgres',)],[('postgres',),(ROLE_DB,False,True,False,False,True,False,-1,None,False,None)],[],[('cti_tenant_reader',ROLE_DB,'postgres',False,True,True)],1]
class Tests(unittest.TestCase):
    def test_password(self):validate_password('abcdefghijkl','abcdefghijkl','admin')
    def test_password_rejection(self):
        for p,q,a in [('short','short','admin'),('abcdefghijkl','abcdefghijkm','admin'),('abcdefghijkl','abcdefghijkl','abcdefghijkl'),(' '*12,' '*12,'admin')]:
            with self.assertRaises(RuntimeError):validate_password(p,q,a)
    def test_context_roundtrip(self):self.assertEqual(decode(encode(R,IDENTITY),IDENTITY),R)
    def test_wrong_identity(self):
        with self.assertRaises(RuntimeError):decode(encode(R,IDENTITY),{**IDENTITY,'database_oid':43})
    def test_wrong_format(self):
        d=json.loads(encode(R,IDENTITY));d['port']=55432
        with self.assertRaises(RuntimeError):decode(json.dumps(d).encode(),IDENTITY)
    def test_vault(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)/'main'; h=write_vault(root,R,IDENTITY,fake)
            self.assertEqual(load_vault(root,IDENTITY,h,fake,path_check),R)
            with self.assertRaises(FileExistsError):write_vault(root,R,IDENTITY,fake)
            with self.assertRaises(RuntimeError):load_vault(root,IDENTITY,'bad',fake,path_check)
    def test_delta(self):validate_delta(*fixture())
    def test_stix_change(self):
        f=fixture();f[1][0]['data']['stix_object_versions'][1]='changed'
        with self.assertRaises(RuntimeError):validate_delta(*f)
    def test_extra_role(self):
        f=fixture();f[4].append(('new',))
        with self.assertRaises(RuntimeError):validate_delta(*f)
    def test_admin_option(self):
        f=fixture();f[6][0]=('cti_tenant_reader',ROLE_DB,'postgres',True,True,True)
        with self.assertRaises(RuntimeError):validate_delta(*f)
    def test_extra_record(self):
        f=fixture();f[1][0]['data']['users'][0]=2
        with self.assertRaises(RuntimeError):validate_delta(*f)
    def test_sequence(self):
        f=fixture();f[1][0]['sequences']['other']=[2,True]
        with self.assertRaises(RuntimeError):validate_delta(*f)
    def test_catalog_acl(self):
        for x in ('catalog','acl'):
            f=fixture()
            if x=='catalog':f[1][0]['catalog']['relations']='bad'
            else:f[1][2]['unexpected']=[]
            with self.assertRaises(RuntimeError):validate_delta(*f)
if __name__=='__main__':unittest.main()

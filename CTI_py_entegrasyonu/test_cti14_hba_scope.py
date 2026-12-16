import unittest
from cti14_hba_scope import rule_lines,prefix,normalized,check_prefix,remaining_hash,BOM
ROLE='cti_api_app_'+'a'*16
FILE='pg_hba.conf'
OLD=[(1,FILE,10,'host',['all'],['all'],'127.0.0.1','255.255.255.255','scram-sha-256',None,None)]
def rows(local=False):
    x=[(1,FILE,1,'host',['cti_platformu_vt'],[ROLE],'127.0.0.1','255.255.255.255','scram-sha-256',None,None),(2,FILE,2,'host',['replication'],[ROLE],'all',None,'reject',None,None),(3,FILE,3,'host',['all'],[ROLE],'all',None,'reject',None,None)]
    if local:x += [(4,FILE,4,'local',['replication'],[ROLE],None,None,'reject',None,None),(5,FILE,5,'local',['all'],[ROLE],None,None,'reject',None,None)]
    return x+[(len(x)+1,FILE,10+len(x),*OLD[0][3:])]
class Tests(unittest.TestCase):
    def test_role(self):
        for r in ('all','postgres','cti_api_demo_login',ROLE+'\nreject'):
            with self.assertRaises(RuntimeError):rule_lines(r)
    def test_only_exact_role(self):
        self.assertEqual(len(rule_lines(ROLE)),3);self.assertTrue(all(ROLE in x for x in rule_lines(ROLE)))
    def test_prefix(self):self.assertTrue(prefix(b'# old\r\n',ROLE).endswith(b'# old\n'))
    def test_bom(self):self.assertTrue(prefix(BOM+b'# old',ROLE).startswith(BOM+b'host '))
    def test_encoding(self):
        with self.assertRaises(RuntimeError):normalized(b'\x00')
    def test_valid(self):check_prefix(rows(),ROLE,False,FILE,remaining_hash(OLD))
    def test_local(self):check_prefix(rows(True),ROLE,True,FILE,remaining_hash(OLD))
    def test_changed_old(self):
        r=rows();r[-1]=(*r[-1][:8],'trust',None,None)
        with self.assertRaises(RuntimeError):check_prefix(r,ROLE,False,FILE,remaining_hash(OLD))
    def test_bad_order(self):
        r=rows();r[0],r[1]=r[1],r[0]
        with self.assertRaises(RuntimeError):check_prefix(r,ROLE,False,FILE,remaining_hash(OLD))
    def test_wrong_role(self):
        r=rows();r[0]=(*r[0][:5],['all'],*r[0][6:])
        with self.assertRaises(RuntimeError):check_prefix(r,ROLE,False,FILE,remaining_hash(OLD))
    def test_broad_address(self):
        r=rows();r[0]=(*r[0][:6],'all',None,*r[0][8:])
        with self.assertRaises(RuntimeError):check_prefix(r,ROLE,False,FILE,remaining_hash(OLD))
    def test_options(self):
        r=rows();r[0]=(*r[0][:9],['map=bad'],None)
        with self.assertRaises(RuntimeError):check_prefix(r,ROLE,False,FILE,remaining_hash(OLD))
if __name__=='__main__':unittest.main()

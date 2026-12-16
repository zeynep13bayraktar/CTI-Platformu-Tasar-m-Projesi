import unittest
from cti14_relation_diagnostic import relation_differences, mismatch_keys, safe_acl, safe_option

class RelationDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.a=('a','r','postgres',True,True,['cti_tenant_reader=r/postgres'],['fillfactor=90'])
        self.b=('b','i','postgres',False,False,[],None)
    def test_same(self): self.assertEqual(relation_differences([self.a,self.b],[self.a,self.b]),[])
    def test_order(self): self.assertEqual(relation_differences([self.a,self.b],[self.b,self.a])[0]['field'],'row_order_only')
    def test_missing(self): self.assertEqual(relation_differences([self.a,self.b],[self.a])[0]['field'],'presence')
    def test_acl(self):
        changed=list(self.a); changed[5]=[]
        self.assertEqual(relation_differences([self.a],[tuple(changed)])[0]['field'],'acl')
    def test_options(self):
        changed=list(self.a); changed[6]=['fillfactor=80']
        self.assertEqual(relation_differences([self.a],[tuple(changed)])[0]['field'],'reloptions')
    def test_rls(self):
        changed=list(self.a); changed[4]=False
        self.assertEqual(relation_differences([self.a],[tuple(changed)])[0]['field'],'force_rls')
    def test_duplicate(self):
        with self.assertRaises(RuntimeError): relation_differences([self.a,self.a],[self.a])
    def test_redaction(self):
        self.assertNotIn('privateperson',safe_acl('privateperson=r/postgres'))
        self.assertNotIn('secret',safe_option('someoption=secret'))
    def test_mismatch_keys(self):
        a={'catalog':{'relations':'x'},'data':{'users':[0,'a']},'sequences':{},'roles':'x','memberships':'x'}
        b={**a,'catalog':{'relations':'y'}}
        self.assertEqual(mismatch_keys(a,b),['catalog:relations'])
if __name__=='__main__': unittest.main()

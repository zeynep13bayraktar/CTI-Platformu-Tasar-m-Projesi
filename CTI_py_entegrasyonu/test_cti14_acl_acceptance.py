import unittest
from copy import deepcopy
from cti14_acl_acceptance import TABLES, SEQUENCES, EXPECTED, verify_acl, check_pair, digest


def fixture():
    raw_a=[]; raw_b=[]; acl_a=[]; acl_b=[]
    for name in sorted(EXPECTED):
        kind='S' if name in SEQUENCES else 'r'
        owner=['postgres=rwU/postgres' if kind=='S' else 'postgres=arwdDxtm/postgres']
        raw_a.append((name,kind,'postgres',True,True,owner,None))
        raw_b.append((name,kind,'postgres',True,True,[],None))
        acl_a.append((name,kind,'postgres',False,owner,owner))
        acl_b.append((name,kind,'postgres',True,[],owner))
    for i in range(225-len(EXPECTED)):
        name=f'other_{i:03d}'
        raw_a.append((name,'r','postgres',True,True,[],None))
        raw_b.append(raw_a[-1])
        acl_a.append((name,'r','postgres',True,[],['postgres=arwdDxtm/postgres']))
        acl_b.append(acl_a[-1])
    return deepcopy((raw_a,raw_b,acl_a,acl_b))


def replace(row,idx,value):
    x=list(row); x[idx]=value; return tuple(x)

class VerifyACL(unittest.TestCase):
    def test_known_owner_default_equivalence(self):
        self.assertEqual(verify_acl(*fixture()),sorted(EXPECTED))
    def test_expected_table_sequence_count(self):
        self.assertEqual((len(TABLES),len(SEQUENCES),len(EXPECTED)),(8,8,16))
    def test_empty_not_null(self):
        a,b,x,y=fixture(); y[0]=replace(y[0],3,False); y[0]=replace(y[0],5,[])
        with self.assertRaises(RuntimeError): verify_acl(a,b,x,y)
    def test_false_null_flag_rejected_even_if_resolved_claim_matches(self):
        a,b,x,y=fixture(); y[0]=replace(y[0],3,False)
        with self.assertRaises(RuntimeError): verify_acl(a,b,x,y)
    def test_new_public_grant_rejected(self):
        a,b,x,y=fixture(); y[0]=replace(y[0],5,y[0][5]+['=r/postgres'])
        with self.assertRaises(RuntimeError): verify_acl(a,b,x,y)
    def test_grantor_change_rejected(self):
        a,b,x,y=fixture(); y[0]=replace(y[0],5,[y[0][5][0].replace('/postgres','/other')])
        with self.assertRaises(RuntimeError): verify_acl(a,b,x,y)
    def test_grant_option_change_rejected(self):
        a,b,x,y=fixture(); y[0]=replace(y[0],5,[y[0][5][0].replace('/','*/')])
        with self.assertRaises(RuntimeError): verify_acl(a,b,x,y)
    def test_non_acl_difference_rejected(self):
        a,b,x,y=fixture(); b[0]=replace(b[0],4,False)
        with self.assertRaises(RuntimeError): verify_acl(a,b,x,y)
    def test_missing_relation_rejected(self):
        a,b,x,y=fixture(); b.pop()
        with self.assertRaises(RuntimeError): verify_acl(a,b,x,y)
    def test_unexpected_difference_rejected(self):
        a,b,x,y=fixture(); y[-1]=replace(y[-1],3,False)
        with self.assertRaises(RuntimeError): verify_acl(a,b,x,y)
    def test_changed_expected_set_rejected(self):
        a,b,x,y=fixture(); b[0]=a[0]; y[0]=x[0]
        with self.assertRaises(RuntimeError): verify_acl(a,b,x,y)
    def test_pair_preserves_other_checks(self):
        a,b,x,y=fixture(); s={'catalog':{'relations':digest(a),'functions':'same'},'data':{'t':[1,'a']},'sequences':{},'roles':'same','memberships':'same'}
        c=deepcopy(s); c['catalog']['relations']=digest(b)
        self.assertEqual(check_pair((s,a,x,{}),(c,b,y,{})),sorted(EXPECTED))
        c['data']['t']=[1,'b']
        with self.assertRaises(RuntimeError): check_pair((s,a,x,{}),(c,b,y,{}))
    def test_extra_acl_check_rejected(self):
        a,b,x,y=fixture(); s={'catalog':{'relations':digest(a)},'data':{},'sequences':{},'roles':'same','memberships':'same'}
        c=deepcopy(s); c['catalog']['relations']=digest(b)
        with self.assertRaises(RuntimeError): check_pair((s,a,x,{'default_acl':'x'}),(c,b,y,{'default_acl':'y'}))

if __name__=='__main__': unittest.main()

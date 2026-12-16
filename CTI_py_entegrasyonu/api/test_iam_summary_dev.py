import unittest,copy
from api.iam_summary_contract_dev import SECTIONS,validate_summary

def fixture():
    return {'organization_id':1,**{k:({x:0 for x in v} if k=='membership' else None) for k,v in SECTIONS.items()}}
class Contract(unittest.TestCase):
    def test_null(self): self.assertIsNone(validate_summary(None,1))
    def test_all_sections(self):
        for k,v in SECTIONS.items():
            d={'organization_id':1,**{x:None for x in SECTIONS}}; d[k]={x:0 for x in v};self.assertEqual(validate_summary(d,1),d)
    def test_wrong_org(self):
        with self.assertRaises(ValueError): validate_summary(fixture(),2)
    def test_unknown_field(self):
        d=fixture();d['email']='test';self.assertRaises(ValueError,validate_summary,d,1)
    def test_secret_field(self):
        d=fixture();d['membership']['auth_subject']='test';self.assertRaises(ValueError,validate_summary,d,1)
    def test_counts(self):
        for n in [-1,True,1.5,2**53,'0',None]:
            d=fixture();d['membership']['primary_accounts']=n;self.assertRaises(ValueError,validate_summary,d,1)
    def test_all_denied(self): self.assertRaises(ValueError,validate_summary,{'organization_id':1,**{k:None for k in SECTIONS}},1)
    def test_inconsistent(self):
        d=fixture();d['membership']['active_primary_accounts']=1;self.assertRaises(ValueError,validate_summary,d,1)

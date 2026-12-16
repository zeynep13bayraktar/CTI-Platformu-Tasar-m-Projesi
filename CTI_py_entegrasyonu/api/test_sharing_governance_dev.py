import unittest
from copy import deepcopy
from api.sharing_governance_contract_dev import validate_summary,SHARING,APPROVALS
S=dict.fromkeys(SHARING,0); S.update(policies=31797,private=31796,shared=1,object_grants=1,read_grants_in_window=1,collection_permissions=1)
A=dict.fromkeys(APPROVALS,0); A.update(decisions=1,approved=1,approved_in_window=1)
D={'organization_id':1,'sharing':S,'approvals':A}
class GovernanceTests(unittest.TestCase):
    def test_denied(self): self.assertIsNone(validate_summary(None,1))
    def test_positive(self): self.assertEqual(validate_summary(D,1),D)
    def test_independent_permissions(self):
        for k in ('sharing','approvals'):
            d=deepcopy(D);d[k]=None;self.assertEqual(validate_summary(d,1),d)
    def bad(self,change):
        d=deepcopy(D);change(d)
        with self.assertRaises(ValueError):validate_summary(d,1)
    def test_wrong_org(self):self.bad(lambda d:d.update(organization_id=2))
    def test_sensitive(self):self.bad(lambda d:d['approvals'].update(decision_note='secret'))
    def test_approval_window(self):self.bad(lambda d:d['approvals'].update(approved_in_window=2))
    def test_invalid_totals(self):self.bad(lambda d:d['sharing'].update(private=0))
    def test_bool(self):self.bad(lambda d:d['sharing'].update(embargoed=True))
    def test_grants(self):self.bad(lambda d:d['sharing'].update(redistribution_grants_in_window=2))
    def test_no_sections(self):self.bad(lambda d:d.update(sharing=None,approvals=None))

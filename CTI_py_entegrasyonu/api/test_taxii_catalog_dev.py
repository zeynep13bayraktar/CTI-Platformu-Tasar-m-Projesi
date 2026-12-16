import unittest
from copy import deepcopy
from api.taxii_catalog_contract_dev import validate_catalog,EMPTY
CID='6ce4fc49-3f12-4d70-98c4-d2c1f44a7401'
D={'totals':{'collections':1,'memberships':1},'collections':[{'id':CID,'title':'Fixture','owner_organization_id':1,'created_at':'2026-12-15T00:00:00+00:00','visible_memberships':1}],'memberships':[{'id':1,'collection_id':CID,'collection_title':'Fixture','version_id':2,'stix_id':'identity--6ce4fc49-3f12-4d70-98c4-d2c1f44a7402','object_type':'identity','date_added':'2026-12-15T00:00:00+00:00'}]}
class CatalogTests(unittest.TestCase):
    def test_empty(self): self.assertEqual(validate_catalog(EMPTY),EMPTY)
    def test_positive(self): self.assertEqual(validate_catalog(D),D)
    def bad(self,change):
        x=deepcopy(D);change(x)
        with self.assertRaises(ValueError):validate_catalog(x)
    def test_sensitive(self): self.bad(lambda x:x['collections'][0].update(remote_api_root='secret'))
    def test_member_sensitive(self): self.bad(lambda x:x['memberships'][0].update(payload={}))
    def test_counts(self): self.bad(lambda x:x['totals'].update(memberships=2))
    def test_hidden_collection(self): self.bad(lambda x:x['memberships'][0].update(collection_id='6ce4fc49-3f12-4d70-98c4-d2c1f44a7403'))
    def test_type(self): self.bad(lambda x:x['memberships'][0].update(object_type='malware'))
    def test_boolean(self): self.bad(lambda x:x['collections'][0].update(visible_memberships=True))

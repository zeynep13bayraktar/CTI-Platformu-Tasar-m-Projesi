import unittest
from cti_33_2_plan import classify
class Test(unittest.TestCase):
    def test_categories(self):
        ids=[f'CVE-2026-{n:04d}' for n in range(1,7)]; r={k:{'cveID':k} for k in ids}
        def hit(i,v,oid='vulnerability--a',typ='vulnerability',owner=1,vis='private',red=False,method='external_id',ns='cve'):
            return (ids[i],v,oid,typ,owner,vis,red,method,ns)
        rows=[hit(0,1),hit(0,2),hit(0,1,method='vulnerability_name',ns=''),hit(1,3,owner=None,vis=None,red=None),hit(2,4),hit(2,5,oid='vulnerability--b'),hit(3,6,oid='attack-pattern--a',typ='attack-pattern'),hit(5,7),hit(5,8,owner=2)]
        out=classify(r,rows)
        self.assertEqual([x['status'] for x in out],['existing_private_vulnerability_candidate','ownership_review','multiple_vulnerability_ids_review','context_only_no_vulnerability','no_existing_cve_match','ownership_review'])
        self.assertEqual(len(out[0]['matches']),2); self.assertEqual(len(out[0]['matches'][0]['evidence']),2)
        self.assertEqual(out[0]['record'],r[ids[0]])
    def test_no_rows(self): self.assertEqual(classify({},[]),[])
    def test_unknown_id(self): self.assertEqual(classify({},[('CVE-2026-0001',1,'vulnerability--a','vulnerability',1,'private',False,'external_id','cve')]),[])
if __name__=='__main__': unittest.main()

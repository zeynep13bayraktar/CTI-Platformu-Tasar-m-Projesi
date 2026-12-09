import unittest, sqlite3, copy
from cti_33_5_nvd import *
A='CVE-2026-1234'; B='CVE-2026-1235'
def sample():
    return {'format':'NVD_CVE','version':'2.0','timestamp':'2026-12-03T00:00:00.000','startIndex':0,'totalResults':1,'resultsPerPage':1,'vulnerabilities':[{'cve':{'id':A,'published':'2026-11-30T00:00:00.000','lastModified':'2026-12-01T00:00:00.000','sourceIdentifier':'test','metrics':{'cvssMetricV31':[{}]}}}]}
class Tests(unittest.TestCase):
    def test_batches(self): self.assertEqual([len(b) for b in batches([str(i) for i in range(1810)])],[100]*18+[10])
    def test_ok(self): self.assertEqual(set(validate(canonical(sample()),[A])),{A})
    def test_unexpected(self):
        with self.assertRaises(ValueError): validate(canonical(sample()),[B])
    def test_duplicate(self):
        x=sample(); x['vulnerabilities']*=2; x['totalResults']=x['resultsPerPage']=2
        with self.assertRaises(ValueError): validate(canonical(x),[A,B])
    def test_truncated(self):
        x=sample(); x['totalResults']=2
        with self.assertRaises(ValueError): validate(canonical(x),[A,B])
    def test_resume(self):
        db=sqlite3.connect(':memory:'); init(db); self.assertIsNone(read_page(db,1,[A])); store(db,1,[A],canonical(sample()),{}); self.assertEqual(set(read_page(db,1,[A])),{A}); db.close()
    def test_tamper(self):
        db=sqlite3.connect(':memory:'); init(db); store(db,1,[A],canonical(sample()),{}); db.execute("UPDATE pages SET raw=x'00'")
        with self.assertRaises(ValueError): read_page(db,1,[A])
        db.close()
    def test_missing(self):
        s=summarize(validate(canonical(sample()),[A,B]),[A,B],1,1); self.assertEqual(s['missing_review'],[B]); self.assertFalse(s['all_requested_returned'])
    def test_partial(self): self.assertEqual(summarize({},[A],2,1)['status'],'nvd_staging_incomplete')
if __name__=='__main__': unittest.main()

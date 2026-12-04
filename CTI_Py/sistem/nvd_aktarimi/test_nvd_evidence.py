import tempfile, sqlite3, unittest
from pathlib import Path
import cti_33_5_nvd as n
from nvd_evidence import load

class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.state=Path(self.tmp.name)
        self.index={f'CVE-2026-{i:04d}':'unused' for i in range(1,1811)}
        self.manifest={'commit':n.COMMIT,'sha256':{'known_exploited_vulnerabilities.json':'a'*64}}
        ids=sorted(self.index); self.db=sqlite3.connect(self.state/'nvd_kev.sqlite3'); n.init(self.db)
        key=n.digest(n.canonical({'commit':n.COMMIT,'cisa_hash':'a'*64,'ids':ids}))
        self.db.execute('INSERT INTO settings VALUES (?,?)',('input_sha256',key)); self.db.commit()
        records={}
        for i,group in enumerate(n.batches(ids),1):
            wrappers=[{'cve':{'id':k,'sourceIdentifier':'fixture','published':'2026-01-01T00:00:00','lastModified':'2026-01-01T00:00:00','vulnStatus':'Analyzed'}} for k in group]
            env={'format':'NVD_CVE','version':'2.0','timestamp':'2026-12-03T00:00:00','startIndex':0,'totalResults':len(group),'resultsPerPage':len(group),'vulnerabilities':wrappers}
            records.update(n.store(self.db,i,group,n.canonical(env),{}))
        (self.state/'report.json').write_bytes(n.canonical(n.summarize(records,ids,19,19)))
    def tearDown(self): self.db.close(); self.tmp.cleanup()
    def test_complete(self):
        pages,summary=load(self.state,self.manifest,self.index)
        self.assertEqual(len(pages),19); self.assertEqual(summary['received'],1810)
        self.assertEqual(sum(len(p[4]) for p in pages),1810)
    def test_missing(self):
        with self.db: self.db.execute('DELETE FROM pages WHERE n=19')
        with self.assertRaises(ValueError): load(self.state,self.manifest,self.index)
    def test_tamper(self):
        with self.db: self.db.execute('UPDATE pages SET sha256=? WHERE n=1',('0'*64,))
        with self.assertRaises(ValueError): load(self.state,self.manifest,self.index)
    def test_report(self):
        (self.state/'report.json').write_text('{}')
        with self.assertRaises(ValueError): load(self.state,self.manifest,self.index)
    def test_wrong_input(self):
        with self.db: self.db.execute('UPDATE settings SET v=?',('bad',))
        with self.assertRaises(ValueError): load(self.state,self.manifest,self.index)
if __name__=='__main__': unittest.main()

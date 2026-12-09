import copy, json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import cti_33_1_kev as k

SCHEMA={'$schema':'http://json-schema.org/draft-07/schema#','type':'object','required':['catalogVersion','dateReleased','count','vulnerabilities'],'properties':{'count':{'type':'integer'},'vulnerabilities':{'type':'array','items':{'$ref':'#/$defs/vulnerability'}}},'$defs':{'vulnerability':{'type':'object','required':['cveID','vendorProject','product','vulnerabilityName','dateAdded','shortDescription','requiredAction','dueDate']}}}
ROW={'cveID':'CVE-2020-1234','vendorProject':'Example','product':'Example','vulnerabilityName':'Example','dateAdded':'2025-01-01','shortDescription':'Example description','requiredAction':'Apply update','dueDate':'2025-01-20'}
CAT={'catalogVersion':'2025.01.01','dateReleased':'2025-01-01T00:00:00Z','count':1,'vulnerabilities':[ROW]}

class Tests(unittest.TestCase):
    def test_valid(self): self.assertEqual(len(k.validate(CAT,SCHEMA)),1)
    def test_duplicate_cve(self):
        with self.assertRaises(ValueError): k.validate(dict(CAT,count=2,vulnerabilities=[ROW,ROW]),SCHEMA)
    def test_count(self):
        with self.assertRaises(ValueError): k.validate(dict(CAT,count=2),SCHEMA)
    def test_bad_date(self):
        with self.assertRaises(ValueError): k.validate(dict(CAT,vulnerabilities=[dict(ROW,dateAdded='2025-02-30')]),SCHEMA)
    def test_duplicate_json(self):
        with self.assertRaises(ValueError): k.parse(b'{"x":1,"x":2}')
    def test_external_ref(self):
        with self.assertRaises(ValueError): k.validate(CAT,dict(SCHEMA,**{'$ref':'https://example.com/schema'}))
    def test_diff(self):
        self.assertEqual(k.difference({'a':'1','b':'2','d':'4'},{'b':'3','c':'5','d':'4'}),{'added':['c'],'changed':['b'],'missing_review':['a'],'unchanged':1})
    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            sha='a'*40
            def fake(url,limit=k.MAX):
                data={k.API:k.canonical({'sha':sha}),k.RAW+sha+'/'+k.FILES[0]:k.canonical(CAT),k.RAW+sha+'/'+k.FILES[1]:k.canonical(SCHEMA),k.RAW+sha+'/LICENSE':b'Creative Commons CC0'}
                return data[url],{}
            with patch.object(k,'STATE',Path(td)),patch.object(k,'get',fake):
                k.main(); k.main()
                folders=sorted((Path(td)/'snapshots').iterdir())
                self.assertEqual(len(folders),2)
                m,_=k.checked_snapshot(folders[-1]); self.assertEqual(m['unchanged'],1); self.assertFalse(m['postgresql_writes'])
                (folders[-1]/k.FILES[0]).write_bytes(b'{}')
                with self.assertRaises(ValueError): k.checked_snapshot(folders[-1])

if __name__=='__main__': unittest.main()

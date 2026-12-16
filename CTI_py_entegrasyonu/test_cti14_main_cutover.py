import copy, json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import cti14_main_cutover as m

class Cutover(unittest.TestCase):
    def setUp(self):
        raw=[]; acl=[]
        for n in sorted(m.EXPECTED):
            kind='S' if n in m.SEQUENCES else 'r'; p=['postgres=rwU/postgres' if kind=='S' else 'postgres=arwdDxtm/postgres']
            raw.append((n,kind,'postgres',False,False,p,None)); acl.append((n,kind,'postgres',False,p,p))
        raw.append(('other','r','postgres',True,True,[],None)); acl.append(('other','r','postgres',True,[],['postgres=arwdDxtm/postgres']))
        self.source=({'catalog':{}},raw,acl,{'default_acl':'x'})
        cat={'relations':copy.deepcopy(raw)}; extra={'relation_acl':copy.deepcopy(acl)}
        snap={'catalog':{'relations':'raw','functions':'f'},'sequences':{'s':[1,True]},'roles':'r','memberships':'m','data':{'users':[0,'a'], 'v2_mitre_review_gate_app':[1,'g'],'v2_mitre_review_events_app':[1,'e']}}
        self.state=(snap,cat,extra); self.expected=copy.deepcopy(snap)
        normalized=[(*r[:5],[],r[6]) if r[0] in m.EXPECTED else r for r in raw]
        self.expected['catalog']['relations']=m.digest(normalized)
    def compare(self,dynamic=False): m.compare_rehearsal(self.state,self.source,self.expected,dynamic)
    def test_exact_rehearsal_with_known_acl(self): self.compare()
    def test_unexpected_acl_change(self):
        self.state[2]['relation_acl'][0]=(*self.state[2]['relation_acl'][0][:3],True,[],[])
        with self.assertRaises(RuntimeError): self.compare()
    def test_actual_empty_acl_not_default(self):
        self.source[2][0]=self.state[2]['relation_acl'][0]=(*self.source[2][0][:3],False,[],[])
        self.source[1][0]=self.state[1]['relations'][0]=(*self.source[1][0][:5],[],None)
        with self.assertRaises(RuntimeError): self.compare()
    def test_unexpected_relation(self):
        self.state[1]['relations'].append(('bad','r','postgres',False,False,[],None))
        with self.assertRaises(RuntimeError): self.compare()
    def test_catalog_drift(self):
        self.state[0]['catalog']['functions']='bad'
        with self.assertRaises(RuntimeError): self.compare()
    def test_data_drift(self):
        self.state[0]['data']['users']=[1,'bad']
        with self.assertRaises(RuntimeError): self.compare(True)
    def test_dynamic_only(self):
        self.state[0]['data']['v2_mitre_review_gate_app']=[1,'new timestamp']; self.compare(True)
        with self.assertRaises(RuntimeError): self.compare()
    def test_dynamic_count_must_match(self):
        self.state[0]['data']['v2_mitre_review_events_app']=[2,'new']
        with self.assertRaises(RuntimeError): self.compare(True)
    def test_sequence_drift(self):
        self.state[0]['sequences']['s']=[2,True]
        with self.assertRaises(RuntimeError): self.compare()
    def test_membership_drift(self):
        self.state[0]['memberships']='changed'
        with self.assertRaises(RuntimeError): self.compare()
    def test_backup_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); rec={'backup_files':{}}
            for n in m.BACKUPS:
                f=p/n; f.write_bytes(b'test'); rec['backup_files'][n]={'bytes':4,'sha256':m.pre.file_sha(f)}
            m.check_backup(p,rec); (p/'main_before_cutover.dump').write_bytes(b'fake')
            with self.assertRaises(RuntimeError): m.check_backup(p,rec)
    def test_readiness_identity(self):
        rec={'run_id':m.RUN_ID,'scope':m.SCOPE,'main_identity':{'x':1},'source_snapshot':self.source[0],'source_extra_acl_hashes':self.source[3],'source_extended_acl_hash':m.digest(self.source[2]),'sql_sha256':m.pre.FILES,'expected_rehearsal_snapshot':self.expected}
        m.verify_ready(rec,self.source,{'x':1},self.expected)
        with self.assertRaises(RuntimeError): m.verify_ready(rec,self.source,{'x':2},self.expected)
    def test_intent_exclusive(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'intent.json'; m.write_new(p,{'scope':'test'}); self.assertEqual(json.loads(p.read_text()),{'scope':'test'})
            with self.assertRaises(FileExistsError): m.write_new(p,{'scope':'other'})
    def test_no_sql_on_hash_failure(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RuntimeError): m.load_sql(Path(d))
    def test_exact_guard_only(self):
        # Synthetic texts with computed hashes; actual package SQL checked separately below in build.
        originals=["current_setting('port') <> '55433' OR replace(current_setting('data_directory'),chr(92),'/') NOT LIKE '%/ELS_CTI_stage14_rehearsal/80c8d1a405b4d64f/cluster'", "current_database() !~ '^cti14pm_[0-9a-f]{16}$' OR current_setting('port')<>'55433'", *["current_database() !~ '^cti14mr_[0-9a-f]{16}$' OR current_setting('port')<>'55433'"]*2]
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); hashes={}
            for i,t in enumerate(originals):
                f=p/f'{i}.sql'; f.write_bytes((t+'; -- untouched body').encode()); hashes[f.name]=m.pre.file_sha(f)
            with patch.object(m.pre,'FILES',hashes): out=m.load_sql(p)
            self.assertEqual(len(out),4)
            self.assertTrue(all('5432' in x and '55433' not in x and x.endswith('; -- untouched body') for x in out))
            self.assertIn('cti.cutover_expected_directory',out[0]); self.assertTrue(all("current_database() <> 'cti_platformu_vt'" in x for x in out[1:]))

if __name__=='__main__': unittest.main()

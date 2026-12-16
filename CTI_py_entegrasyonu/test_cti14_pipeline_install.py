import copy
import unittest
from pathlib import Path
from cti14_pipeline_install import migration, add_acl, check_catalog, OWNER, COLS, FN, ACCESS, PRIV

class PipelineInstallTests(unittest.TestCase):
    def fixture(self):
        a={k:[] for k in ('relations','constraints','indexes','views','triggers','sequence_definitions')}
        a.update(columns=[(t,i,col,'bigint',True,'','',None,[]) for t,cols in sorted(COLS.items()) for i,col in enumerate(sorted(cols),1)],schema_acl=[('postgres',[])],functions=[(ACCESS,'cti_security_function_owner','profile',[]),(PRIV,'cti_v2_privileged_rpc_owner',"SELECT CASE p_name\n WHEN 'CTI v2 Audit Reader' THEN ARRAY['audit.read'] END",[]),('v2_can_read_version(bigint)','cti_security_function_owner','unchanged marking',[])],policies=[])
        b=copy.deepcopy(a)
        b['columns']=[(*r[:-1],[OWNER+'=r/postgres']) for r in a['columns']]
        b['schema_acl']=[('postgres',[OWNER+'=U/postgres'])]
        b['functions']=[(ACCESS,'cti_security_function_owner','profile',[OWNER+'=X/cti_security_function_owner']),(PRIV,'cti_v2_privileged_rpc_owner',a['functions'][1][2].replace(' END',"\n WHEN 'CTI v2 Pipeline Reader' THEN ARRAY['pipeline.metadata.read'] END"),[]),a['functions'][2],(FN,OWNER,'new',[])]
        b['policies']=[(t,'pipeline_metadata_select_app','PERMISSIVE',[OWNER],'SELECT','true',None) for t in COLS]
        return a,b
    def test_proven_sql(self):
        s=Path(__file__).with_name('01_pipeline_candidate_clone.sql').read_text(encoding='utf-8')
        m=migration(s)
        self.assertIn("current_database() <> 'cti_platformu_vt'",m)
        self.assertIn("current_setting('port')<>'55433'",m)
        self.assertEqual(m.replace("current_database() <> 'cti_platformu_vt'","current_database() !~ '^cti14pm_[0-9a-f]{16}$'",1),s)
    def test_modified_candidate(self):
        with self.assertRaises(RuntimeError): migration('SELECT 1;')
    def test_exact_delta(self): check_catalog(*self.fixture())
    def test_acl_existing_removed(self):
        with self.assertRaises(RuntimeError): add_acl(['old=r/postgres'],[OWNER+'=r/postgres'],OWNER+'=r/postgres')
    def test_extra_acl(self):
        a,b=self.fixture(); b['columns'][0][-1].append('PUBLIC=r/postgres')
        with self.assertRaises(RuntimeError): check_catalog(a,b)
    def test_wrong_policy(self):
        a,b=self.fixture(); b['policies'][0]=(*b['policies'][0][:4],'ALL','true',None)
        with self.assertRaises(RuntimeError): check_catalog(a,b)
    def test_missing_policy(self):
        a,b=self.fixture(); b['policies'].pop()
        with self.assertRaises(RuntimeError): check_catalog(a,b)
    def test_marking_change(self):
        a,b=self.fixture(); b['functions'][2]=(*b['functions'][2][:2],'weakened',[])
        with self.assertRaises(RuntimeError): check_catalog(a,b)
    def test_privileged_extra_change(self):
        a,b=self.fixture(); r=b['functions'][1]; b['functions'][1]=(*r[:2],r[2].replace('audit.read','other'),r[3])
        with self.assertRaises(RuntimeError): check_catalog(a,b)
    def test_trigger_change(self):
        a,b=self.fixture(); b['triggers'].append(('unexpected',))
        with self.assertRaises(RuntimeError): check_catalog(a,b)
    def test_extra_function(self):
        a,b=self.fixture(); b['functions'].append(('unexpected()','postgres','new',[]))
        with self.assertRaises(RuntimeError): check_catalog(a,b)
if __name__=='__main__': unittest.main()

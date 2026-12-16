import copy
import unittest
from pathlib import Path
from cti14_mitre_install import (migration, check_catalog, check_extra, SQL_HASHES, OLD_GUARD, NEW_GUARD, TABLES, NEW_RELATIONS, NEW_FUNCTIONS, READ, NEEDLE, POLICIES, OWNER, TRIGGER_TABLES)

class InstallTests(unittest.TestCase):
    def fixture(self):
        a={k:[] for k in ('relations','columns','constraints','indexes','views','triggers','sequence_definitions','schema_acl','policies')}
        a['relations']=[('old','r','postgres',True,True,[],None)]
        a['functions']=[(READ,OWNER,'BEGIN '+NEEDLE+' RETURN TRUE; END IF; END',[]),('other()','postgres','unchanged',[])]
        script='$branch$NEW '+NEEDLE+'$branch$'
        b=copy.deepcopy(a)
        b['relations'] += [(t,'r' if t in TABLES else 'i','postgres',True,True,[],None) for t in sorted(NEW_RELATIONS)]
        b['indexes']=[(t,t+'_pkey','index') for t in TABLES]
        b['functions'][0]=(READ,OWNER,a['functions'][0][2].replace(NEEDLE,'NEW '+NEEDLE),[])
        b['functions'] += [(f,OWNER,'trigger',[]) for f in NEW_FUNCTIONS]
        b['policies']=[(t,n,'PERMISSIVE',[OWNER],'UPDATE' if n=='mitre_gate_invalidate_pilot' else 'INSERT' if n=='mitre_events_insert_app' else 'SELECT',None,None) for t,n in POLICIES]
        b['triggers']=[(t,'v2_mitre_invalidate_app','A','trigger') for t in TRIGGER_TABLES]+[('v2_mitre_review_gate_app','v2_mitre_review_event_app','A','trigger')]
        return a,b,script
    def test_hash_and_exact_guard(self):
        for n in SQL_HASHES:
            s=Path(__file__).with_name(n).read_text(encoding='utf-8')
            out=migration(n,s)
            self.assertIn("current_setting('port')<>'55433'",out)
            self.assertEqual(out.replace(NEW_GUARD,OLD_GUARD,1),s)
    def test_modified_sql_rejected(self):
        for n in SQL_HASHES:
            with self.assertRaises(RuntimeError): migration(n,'SELECT 1;')
    def test_exact_delta(self): check_catalog(*self.fixture())
    def test_old_rls_changed(self):
        a,b,s=self.fixture(); b['relations'][0]=('old','r','postgres',False,True,[],None)
        with self.assertRaises(RuntimeError): check_catalog(a,b,s)
    def test_extra_relation(self):
        a,b,s=self.fixture(); b['relations'].append(('rogue',))
        with self.assertRaises(RuntimeError): check_catalog(a,b,s)
    def test_other_function_change(self):
        a,b,s=self.fixture(); b['functions'][1]=('other()','postgres','changed',[])
        with self.assertRaises(RuntimeError): check_catalog(a,b,s)
    def test_read_function_extra_change(self):
        a,b,s=self.fixture(); r=b['functions'][0]; b['functions'][0]=(*r[:2],r[2]+' changed',r[3])
        with self.assertRaises(RuntimeError): check_catalog(a,b,s)
    def test_missing_trigger(self):
        a,b,s=self.fixture(); b['triggers'].pop()
        with self.assertRaises(RuntimeError): check_catalog(a,b,s)
    def test_missing_policy(self):
        a,b,s=self.fixture(); b['policies'].pop()
        with self.assertRaises(RuntimeError): check_catalog(a,b,s)
    def test_null_acl_change(self):
        a={k:[] for k in ('relation_acl','column_acl_nulls','function_acl_nulls','schema_acl_nulls','default_acl')}; a['relation_acl']=[('old',True)]
        b=copy.deepcopy(a); b['relation_acl'][0]=('old',False)
        with self.assertRaises(RuntimeError): check_extra(a,b)
    def test_gate_remains_inactive(self):
        s=Path(__file__).with_name('03_mitre_local_read_candidate_clone.sql').read_text(encoding='utf-8')
        out=migration('03_mitre_local_read_candidate_clone.sql',s)
        self.assertIn('VALUES(true,false,',out)
        self.assertNotIn('SET active=true',out)
if __name__=='__main__': unittest.main()

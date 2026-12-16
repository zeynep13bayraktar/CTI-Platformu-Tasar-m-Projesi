import unittest
from pathlib import Path
from cti14_mitre_policy_proof import clone_name, verified_sql, check_evidence, check_visibility, SQL_HASHES, TRIGGER_TABLES

ROOT=Path(__file__).resolve().parent
SQL=(ROOT/'03_mitre_local_read_candidate_clone.sql').read_text(encoding='utf-8')
class MitrePolicyTests(unittest.TestCase):
    def test_clone_only(self):
        self.assertTrue(clone_name('cti14mr_0123456789abcdef'))
        for name in ('cti_platformu_vt','cti_api_dev','cti14pm_0123456789abcdef','cti14mr_0123456789abcde','cti14mr_0123456789abcdef;'):
            self.assertFalse(clone_name(name))
    def test_exact_sql(self):
        for name in SQL_HASHES:
            text=(ROOT/name).read_text(encoding='utf-8')
            self.assertEqual(verified_sql(name,text),text)
    def test_modified_sql(self):
        for name in SQL_HASHES:
            with self.assertRaises(RuntimeError): verified_sql(name,(ROOT/name).read_text(encoding='utf-8')+'\nSELECT 1;')
    def test_unregistered_sql(self):
        with self.assertRaises(RuntimeError): verified_sql('unknown.sql','SELECT 1;')
    def test_exact_evidence(self): check_evidence((4,5,0,31795,32097,32097,31795))
    def test_evidence_each_difference(self):
        baseline=(4,5,0,31795,32097,32097,31795)
        for i in range(len(baseline)):
            altered=list(baseline);altered[i]+=1
            with self.assertRaises(RuntimeError): check_evidence(altered)
    def test_visibility(self):
        for n in (0,1,31796): check_visibility([(n,)],n)
    def test_visibility_fail(self):
        for rows in ([],[(1,)],[(0,),(0,)],[('0',)]):
            with self.assertRaises(RuntimeError): check_visibility(rows,0)
    def test_inactive_insert(self):
        self.assertIn("VALUES(true,false,statement_timestamp()",SQL)
        self.assertIn("'candidate not approved'",SQL)
        self.assertNotIn('VALUES(true,true,statement_timestamp()',SQL)
    def test_restricted_branch(self):
        for needle in ("v_scope IS TRUE AND v_cross IS FALSE AND v_org=1 AND v_owner=1",'cti.current_tenant_org()=1',"g.valid_until>statement_timestamp()","v_visibility='private' AND v_restricted IS NOT TRUE",'p.redistribution_allowed IS FALSE','a.payload_sha256=encode',"v.payload->'object_marking_refs'"):
            self.assertIn(needle,SQL)
    def test_trigger_coverage(self):
        import re
        self.assertEqual(set(re.findall(r'CREATE TRIGGER v2_mitre_invalidate_app BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON cti\.(\w+)',SQL)),TRIGGER_TABLES)
        self.assertEqual(set(re.findall(r'ALTER TABLE cti\.(\w+) ENABLE ALWAYS TRIGGER v2_mitre_invalidate_app',SQL)),TRIGGER_TABLES)
    def test_general_marking_branch_retained(self):
        self.assertIn('IF v_scope AND cti.v2_marking_allowed(p_version,v_actor,v_org,v_cross) THEN$branch$',SQL)
        self.assertNotIn('CREATE OR REPLACE FUNCTION cti.v2_marking_allowed',SQL)
        self.assertNotIn('INSERT INTO cti.marking_share_rules',SQL)
if __name__=='__main__': unittest.main()

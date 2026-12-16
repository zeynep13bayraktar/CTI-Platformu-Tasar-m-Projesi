import unittest
from unittest.mock import Mock
from cti14_app_actor_proof import clone_name, marker_check, assert_scope, expected_audit, guard, summary, PRIV, RUN_ID
from pathlib import Path

class ProofTests(unittest.TestCase):
    def test_clone_name(self):
        self.assertTrue(clone_name('cti14act_0123456789abcdef'))
        for name in ('cti_platformu_vt','cti_api_dev','cti14act_0123456789abcde','cti14act_0123456789abcdeg','cti14act_0123456789abcdef;DROP'):
            self.assertFalse(clone_name(name))
    def test_marker_accept(self):
        marker_check(dict(run_id=RUN_ID,source_snapshot={'x':[1]},rehearsal_snapshot={'x':[2]}),({'x':[1]},),({'x':[2]},))
    def test_marker_reject_drift(self):
        with self.assertRaises(RuntimeError):
            marker_check(dict(run_id=RUN_ID,source_snapshot={'x':[1]},rehearsal_snapshot={'x':[2]}),({'x':[1]},),({'x':[3]},))
    def test_marker_reject_wrong_run(self):
        with self.assertRaises(RuntimeError):
            marker_check(dict(run_id='wrong',source_snapshot={},rehearsal_snapshot={}),({},),({},))
    def test_scope_accept(self):
        assert_scope({'organization_id':1,'data':{}},1,('organization_id','data'))
    def test_scope_reject_wrong_org(self):
        with self.assertRaises(RuntimeError): assert_scope({'organization_id':2,'data':{}},1,('organization_id','data'))
    def test_scope_reject_extra(self):
        with self.assertRaises(RuntimeError): assert_scope({'organization_id':1,'data':{},'secret':'x'},1,('organization_id','data'))
    def test_audit_projection(self):
        c=Mock(); c.execute.side_effect=[ [('success',2),('unknown',1)], [('2026-12-16T00:00:00.000000Z','system','unknown','SECRET'),('2026-12-16T00:00:00.000000Z','user','success','iam.privileged.request')] ]
        d=expected_audit(c,1); self.assertEqual(d['counts'],dict(success=2,unknown=1,denied=0,failure=0,total=3)); self.assertEqual(d['recent'][0]['action'],'other'); self.assertEqual(d['recent'][1]['action'],'iam.privileged.request'); self.assertNotIn('SECRET',str(d))
    def test_wrong_port_guard(self):
        c=Mock(); c.execute.return_value.fetchone.return_value=('postgres','5432','postgres','postgres','127.0.0.1','/tmp/cluster','off','read committed',180007)
        with self.assertRaises(RuntimeError): guard(c,Path('/tmp/cluster'),'postgres')
    def test_summary_allowlist(self):
        with self.assertRaises(RuntimeError): summary(Mock(),{},1,'arbitrary_function')
    def test_catalog(self):
        self.assertEqual(len(set(PRIV)),7); self.assertIn('CTI v2 Audit Reader',PRIV)

if __name__=='__main__': unittest.main()

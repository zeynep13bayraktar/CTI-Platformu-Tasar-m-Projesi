import unittest
from cti14_pipeline_mitre_proof import clone_name, check_evidence, check_summary, EMPTY, ROOT

class CandidateTests(unittest.TestCase):
    def test_clone_guard(self):
        self.assertTrue(clone_name('cti14pm_0123456789abcdef'))
        for x in ('cti_platformu_vt','cti_api_dev','cti14pm_123','cti14pm_0123456789abcdef;DROP'):
            self.assertFalse(clone_name(x))
    def test_valid_evidence(self): check_evidence((4,5,0,31795,32097,32097,31795))
    def test_invalid_hash(self):
        with self.assertRaises(RuntimeError): check_evidence((4,5,1,31795,32097,32097,31795))
    def test_missing_link(self):
        with self.assertRaises(RuntimeError): check_evidence((4,5,0,31795,32097,32096,31795))
    def test_ineligible(self):
        with self.assertRaises(RuntimeError): check_evidence((4,5,0,31795,32097,32097,31794))
    def test_empty_summary(self): check_summary(EMPTY,EMPTY)
    def test_denial_not_empty(self):
        with self.assertRaises(RuntimeError): check_summary(None,EMPTY)
    def test_unexpected_fields(self):
        with self.assertRaises(RuntimeError): check_summary(dict(EMPTY,payload='secret'),EMPTY)
    def test_evidence_no_gate(self):
        text=(ROOT/'02_mitre_evidence_clone.sql').read_text().lower()
        self.assertNotIn('v2_mitre_review_gate_dev',text)
        self.assertNotIn('insert into cti.',text)
        self.assertNotIn('update cti.',text)
        self.assertNotIn('delete from cti.',text)
    def test_pipeline_no_dev_grants(self):
        text=(ROOT/'01_pipeline_candidate_clone.sql').read_text()
        self.assertNotIn('pipeline_read_grants_dev',text)
        self.assertIn("'pipeline.metadata.read'=ANY(a.effective_permissions)",text)
        self.assertIn("'source.document.read'=ANY(a.effective_permissions)",text)
        self.assertIn('REVOKE ALL ON FUNCTION cti.pipeline_summary_app() FROM PUBLIC',text)
if __name__=='__main__': unittest.main()

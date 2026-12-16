import unittest
import cti14_hba_scope as h
from cti14_hba_comment_check import classify, comment_equivalent, diff_summary
from test_cti14_hba_scope import ROLE, FILE, OLD, rows
ORIG=b'# original\r\nhost all all 127.0.0.1/32 scram-sha-256\r\n'
PREP={'role':ROLE,'local':False,'old_hash':h.remaining_hash(OLD)}
CAND=h.prefix(ORIG,ROLE)
class Tests(unittest.TestCase):
    def test_old_comment(self):
        self.assertEqual(classify(ORIG.replace(b'# original',b'# new'),ORIG,CAND,OLD,PREP,FILE),'OLD_RULES_COMMENT_OR_BLANK_ONLY')
    def test_commented_prefix(self):
        raw=b''.join(b'# '+x+b'\n' for x in [s.encode() for s in h.rule_lines(ROLE)])+ORIG
        self.assertEqual(classify(raw,ORIG,CAND,OLD,PREP,FILE),'OLD_RULES_COMMENT_OR_BLANK_ONLY')
    def test_new_comment(self):
        self.assertEqual(classify(CAND.replace(b'# original',b'# new'),ORIG,CAND,rows(),PREP,FILE),'NEW_RULES_COMMENT_OR_BLANK_ONLY')
    def test_exact(self):self.assertEqual(classify(CAND,ORIG,CAND,rows(),PREP,FILE),'EXACT_ALREADY')
    def test_line_endings(self):self.assertTrue(comment_equivalent(ORIG,ORIG.replace(b'\r\n',b'\n')))
    def test_active_space(self):self.assertFalse(comment_equivalent(ORIG,ORIG.replace(b'host all',b'host  all')))
    def test_quoted_keyword(self):self.assertFalse(comment_equivalent(ORIG,ORIG.replace(b'host all',b'host "all"')))
    def test_comment_continuation(self):self.assertFalse(comment_equivalent(ORIG,ORIG.replace(b'# original',b'# original\\')))
    def test_existing_continuation(self):self.assertFalse(comment_equivalent(ORIG+b'# x\\\n',ORIG+b'# x\\\n'))
    def test_parsed_mismatch(self):self.assertEqual(classify(ORIG,ORIG,CAND,rows(),PREP,FILE),'STOP_NONCOMMENT_OR_CONTINUATION_CHANGE')
    def test_include_change(self):self.assertFalse(comment_equivalent(ORIG+b'include a.conf\n',ORIG+b'include b.conf\n'))
    def test_diff_no_text(self):
        result=diff_summary(ORIG,ORIG.replace(b'# original',b'# confidential'))
        self.assertEqual(result[0]['live_types'],['comment']);self.assertNotIn('confidential',str(result))
    def test_actual_active_change(self):
        self.assertEqual(classify(ORIG.replace(b'host all',b'host "all"'),ORIG,CAND,OLD,PREP,FILE),'STOP_NONCOMMENT_OR_CONTINUATION_CHANGE')
    def test_bad_candidate(self):
        with self.assertRaises(RuntimeError):classify(ORIG,ORIG,CAND+b'bad',OLD,PREP,FILE)
if __name__=='__main__':unittest.main()

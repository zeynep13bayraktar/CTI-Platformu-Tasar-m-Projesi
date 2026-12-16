import unittest
import cti14_hba_scope as h
from cti14_hba_diagnostic import classify, repair_commands, ps_quote
from test_cti14_hba_scope import ROLE, FILE, OLD, rows
ORIG=b'# original\r\nhost all all 127.0.0.1/32 scram-sha-256\r\n'
PREP={'role':ROLE,'local':False,'old_hash':h.remaining_hash(OLD)}
CAND=h.prefix(ORIG,ROLE)
class Tests(unittest.TestCase):
    def run_case(self,raw,rs):return classify(raw,ORIG,CAND,rs,PREP,FILE)[0]
    def test_original(self):self.assertEqual(self.run_case(ORIG,OLD),'ORIGINAL_RULES_ONLY')
    def test_exact(self):self.assertEqual(self.run_case(CAND,rows()),'EXACT_ALREADY')
    def test_crlf(self):self.assertEqual(self.run_case(CAND.replace(b'\n',b'\r\n'),rows()),'EXACT_ALREADY')
    def test_blank(self):self.assertEqual(self.run_case(b'\n'+CAND+b'\n',rows()),'FORMATTING_ONLY')
    def test_bom(self):self.assertEqual(self.run_case(h.BOM+CAND,rows()),'FORMATTING_ONLY')
    def test_changed_comment(self):self.assertEqual(self.run_case(CAND.replace(b'# original',b'# changed'),rows()),'STOP_UNEXPECTED_CHANGE')
    def test_changed_rule(self):
        r=rows();r[-1]=(*r[-1][:8],'trust',None,None)
        self.assertEqual(self.run_case(CAND,r),'STOP_UNEXPECTED_CHANGE')
    def test_bad_candidate(self):
        with self.assertRaises(RuntimeError):classify(ORIG,ORIG,CAND+b'bad',OLD,PREP,FILE)
    def test_missing_rules(self):self.assertEqual(self.run_case(CAND,OLD),'STOP_UNEXPECTED_CHANGE')
    def test_command_order(self):
        cmd=repair_commands('live','candidate','backup','a'*64,'b'*64)
        self.assertLess(cmd.index('Copy-Item -LiteralPath $live'),cmd.index('Copy-Item -LiteralPath $candidate'))
        self.assertIn('Backup verification failed',cmd);self.assertIn('Live copy verification failed',cmd)
    def test_quote(self):self.assertEqual(ps_quote("a'b"),"'a''b'")
if __name__=='__main__':unittest.main()

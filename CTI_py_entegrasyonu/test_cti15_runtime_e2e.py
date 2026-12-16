import unittest
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock,patch
import cti15_runtime_e2e as e

class LifecycleTests(unittest.TestCase):
    def receipts(self):
        accepted={'main_identity':{'database_oid':42},'user_id':1,'vault_sha256':'x','main_snapshot':{'data':{}},'extra_acl_digest':'y'}
        c={k:accepted[k] for k in ('main_identity','user_id','vault_sha256')};c['run_id']='r'
        tcp={**c,'scope':'T164 real TCP API and Vite proxy; browser pending','version':'v'}
        receipt={**c,'scope':'T164 local TCP/proxy proof + operator-reported manual UI + read-only main snapshot','main_snapshot':accepted['main_snapshot'],'extra_acl_digest':'y','manual_ui_operator_confirmed':['six']}
        return receipt,tcp,accepted,'r','v',['six']
    def test_receipts(self):e.check_receipt(*self.receipts())
    def test_wrong_tcp(self):
        a=self.receipts();a[1]['version']='old'
        with self.assertRaises(RuntimeError):e.check_receipt(*a)
    def test_wrong_snapshot(self):
        a=deepcopy(self.receipts());a[0]['main_snapshot']={'different':1}
        with self.assertRaises(RuntimeError):e.check_receipt(*a)
    def test_wrong_manual_confirmation(self):
        a=self.receipts();a[0]['manual_ui_operator_confirmed']=[]
        with self.assertRaises(RuntimeError):e.check_receipt(*a)
    def test_spec(self):e.check_spec({'info':{'title':'main','version':'1'},'paths':{'/a':{}}},'main','1',{'/a'})
    def test_wrong_spec(self):
        with self.assertRaises(RuntimeError):e.check_spec({'info':{'title':'dev','version':'1'},'paths':{'/a':{}}},'main','1',{'/a'})
    def test_token(self):self.assertEqual(e.get_token({'access_token':'a'*43,'expires_in':1800,'token_type':'bearer'}),'a'*43)
    def test_token_invalid(self):
        for value in ('a'*42,'/'*43,123):
            with self.subTest(value=value),self.assertRaises(RuntimeError):e.get_token({'access_token':value,'expires_in':1800,'token_type':'bearer'})
    def test_occupied_refused(self):
        with patch.object(e,'port_open',return_value=True),patch.object(e.subprocess,'Popen') as p:
            with self.assertRaises(RuntimeError):
                with e.owned_server(Mock()):pass
            p.assert_not_called()
    def test_owned_child_only_cleanup(self):
        proc=Mock();proc.poll.return_value=None
        with patch.object(e,'assert_stopped'),patch.object(e,'wait_ready'),patch.object(e,'port_open',return_value=False),patch.object(e.subprocess,'Popen',return_value=proc) as p:
            with e.owned_server(Mock()) as got:self.assertIs(got,proc)
            self.assertEqual(p.call_args.args[0][-1],'--serve');self.assertEqual(p.call_args.kwargs['stdin'],e.subprocess.DEVNULL)
            self.assertNotIn('shell',p.call_args.kwargs);proc.terminate.assert_called_once();proc.wait.assert_called_once_with(timeout=15)
    def test_cleanup_on_startup_failure(self):
        proc=Mock();proc.poll.return_value=None
        with patch.object(e,'assert_stopped'),patch.object(e,'wait_ready',side_effect=RuntimeError('startup')),patch.object(e,'port_open',return_value=False),patch.object(e.subprocess,'Popen',return_value=proc):
            with self.assertRaisesRegex(RuntimeError,'startup'):
                with e.owned_server(Mock()):pass
            proc.terminate.assert_called_once()
    def test_parallel_contract(self):
        responses={'/auth/me':{'me':1},'/auth/access':{'access':1},'/stix/versions':{'count':1,'items':[{'version_id':26705}]}}
        req=Mock(side_effect=lambda method,path,status,token:responses[path]);check=Mock();record=object()
        e.concurrent_reads(req,'a','b',record,check)
        check.assert_called_once_with({'me':1},{'access':1},record)
        self.assertEqual(req.call_count,3)
    def test_parallel_hidden_row_rejected(self):
        responses={'/auth/me':{},'/auth/access':{},'/stix/versions':{'count':1,'items':[{'version_id':4}]}}
        with self.assertRaises(RuntimeError):e.concurrent_reads(lambda m,p,s,t:responses[p],'a','b',None,Mock())
    def test_first_cycle(self):
        calls=[];tokens=iter(['a'*43,'b'*43]);record=SimpleNamespace(email='unit@example.invalid')
        def req(m,p,s,token=None,body=None):
            calls.append((m,p,s,token))
            if p=='/auth/login' and s==200:return {'access_token':next(tokens),'expires_in':1800,'token_type':'bearer'}
            if p=='/auth/logout':return {'status':'logged_out'}
            return {}
        with patch.object(e,'concurrent_reads') as reads,patch('builtins.print'):
            self.assertEqual(e.first_cycle(req,record,'real-password',Mock()),'b'*43)
        self.assertEqual([c[2] for c in calls if c[1]=='/auth/login'],[401,200,200,429]);reads.assert_called_once()
        self.assertIn(('GET','/auth/me',401,'a'*43),calls);self.assertIn(('GET','/auth/me',200,'b'*43),calls)
    def test_restart_cycle(self):
        calls=[];record=SimpleNamespace(email='unit@example.invalid')
        def req(m,p,s,token=None,body=None):
            calls.append((m,p,s,token))
            return {'access_token':'c'*43,'expires_in':1800,'token_type':'bearer','count':1,'matrices':[],'status':'logged_out'}
        with patch('builtins.print'):e.second_cycle(req,record,'pw','b'*43,Mock())
        self.assertEqual([c[2] for c in calls[:4]],[401]*4);self.assertTrue(all(c[3]=='b'*43 for c in calls[:4]));self.assertEqual(calls[-1],('GET','/auth/me',401,'c'*43))

if __name__=='__main__':unittest.main()

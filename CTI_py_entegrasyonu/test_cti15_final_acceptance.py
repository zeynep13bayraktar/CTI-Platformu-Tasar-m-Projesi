import unittest
from copy import deepcopy
from unittest.mock import patch
import cti15_final_acceptance as f

class FinalTests(unittest.TestCase):
    def fixture(self):
        ident={'database_oid':42}; source={'data':{'original': [1,'h']}}
        s={'data':{**{f't{i}':[0,'h'] for i in range(58)},'users':[0,'h']}}
        e={'main_identity':ident,'main_snapshot':{'data':{'users':[1,'x']}}}
        hashes={'sql':'hash'}
        m={'run_id':'r','main_identity':ident,'source_snapshot':source,'sql_sha256':hashes}
        ready={**m,'expected_rehearsal_snapshot':s}
        mitre={'run_id':'r','source_snapshot':source,'rehearsal_snapshot':s,'scope':'inactive MITRE rehearsal installation only; no real approval'}
        http={**mitre,'scope':'ASGI HTTP/SCRAM/DPAPI in memory; no real account enrollment'}
        pipeline={'scope':f.pipe.SCOPE,'run_id':'r','main_identity':ident,'main_snapshot':e['main_snapshot'],'rehearsal_snapshot':s,'worker_sha256':f.pipe.SOURCE_HASH}
        return deepcopy([e,m,ready,mitre,http,pipeline,'r',hashes])
    def test_chain(self):f.check_chain(*self.fixture())
    def test_run_mismatch(self):
        a=self.fixture();a[2]['run_id']='wrong'
        with self.assertRaises(RuntimeError):f.check_chain(*a)
    def test_identity_mismatch(self):
        a=self.fixture();a[1]['main_identity']={'database_oid':43}
        with self.assertRaises(RuntimeError):f.check_chain(*a)
    def test_source_mismatch(self):
        a=self.fixture();a[4]['source_snapshot']={}
        with self.assertRaises(RuntimeError):f.check_chain(*a)
    def test_sql_mismatch(self):
        a=self.fixture();a[2]['sql_sha256']={}
        with self.assertRaises(RuntimeError):f.check_chain(*a)
    def test_rehearsal_mismatch(self):
        a=self.fixture();a[4]['rehearsal_snapshot']={}
        with self.assertRaises(RuntimeError):f.check_chain(*a)
    def test_scope_mismatch(self):
        a=self.fixture();a[3]['scope']='approved'
        with self.assertRaises(RuntimeError):f.check_chain(*a)
    def test_pipeline_mismatch(self):
        for k in self.fixture()[5]:
            a=self.fixture();a[5][k]=None
            with self.subTest(k=k),self.assertRaises(RuntimeError):f.check_chain(*a)
    def test_inventory(self):f.check_inventory((31799,31799,1,6,0,0,0,0))
    def test_wrong_inventory(self):
        for i in range(8):
            row=[31799,31799,1,6,0,0,0,0];row[i]+=1
            with self.subTest(i=i),self.assertRaises(RuntimeError):f.check_inventory(tuple(row))
    def test_stopped(self):
        with patch.object(f.life,'assert_stopped') as stopped,patch.object(f.life,'port_open',return_value=False) as port:
            f.check_stopped();stopped.assert_called_once();port.assert_called_once_with(55433)
    def test_rehearsal_running(self):
        with patch.object(f.life,'assert_stopped'),patch.object(f.life,'port_open',return_value=True),self.assertRaises(RuntimeError):f.check_stopped()

if __name__=='__main__':unittest.main()

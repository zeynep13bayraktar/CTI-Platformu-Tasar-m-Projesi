import copy, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import cti14_cutover_preflight as p

class Gate(unittest.TestCase):
    def setUp(self):
        self.cluster=Path('retained/cluster')
        old={f't{i}':[0,'x'] for i in range(51)}
        old.update(roles=[8,'a'],permissions=[19,'b'],role_permissions=[16,'c'],users=[0,'d'],v2_db_actor_bindings=[0,'e'])
        snap={'data':old,'memberships':'unchanged'}
        end=copy.deepcopy(snap)
        end['data'].update(roles=[10,'a2'],permissions=[20,'b2'],role_permissions=[18,'c2'],v2_mitre_local_read_app=[31795,'m'],v2_mitre_review_gate_app=[1,'g'],v2_mitre_review_events_app=[1,'e'])
        self.source=(snap,[],[('a',)],{'column':'hash'})
        self.records={k:{'run_id':p.RUN_ID,'source_snapshot':copy.deepcopy(snap),'rehearsal_snapshot':copy.deepcopy(end)} for k in p.MARKERS}
        self.records[p.MARKERS[0]].update(source_db=p.DB,source_port=p.SOURCE_PORT,rehearsal_port=p.REHEARSAL_PORT,cluster=str(self.cluster),source_extra_acl_hashes=copy.deepcopy(self.source[3]),source_extended_acl_hash=p.digest(self.source[2]))
        self.records[p.MARKERS[1]]['sql_sha256']=p.FILES[next(iter(p.FILES))]
        self.records[p.MARKERS[2]]['candidate_sha256']=p.FILES['01_pipeline_candidate_clone.sql']
        self.records[p.MARKERS[3]]['candidate_sha256']={k:v for k,v in p.FILES.items() if k.startswith(('02_','03_'))}
        self.records[p.MARKERS[4]]['scope']='ASGI HTTP/SCRAM/DPAPI in memory; no real account enrollment'
    def verify(self): return p.check_markers(self.records,self.source,self.cluster)
    def test_exact_markers(self): self.assertEqual(len(self.verify()['data']),59)
    def test_changed_main(self):
        self.source[0]['data']['t0'][0]=1
        with self.assertRaises(RuntimeError): self.verify()
    def test_wrong_restore_path(self):
        self.records[p.MARKERS[0]]['cluster']='wrong'
        with self.assertRaises(RuntimeError): self.verify()
    def test_acl_change(self):
        self.source[3]['column']='other'
        with self.assertRaises(RuntimeError): self.verify()
    def test_wrong_hash(self):
        self.records[p.MARKERS[1]]['sql_sha256']='wrong'
        with self.assertRaises(RuntimeError): self.verify()
    def test_different_http_snapshot(self):
        self.records[p.MARKERS[4]]['rehearsal_snapshot']['data']['users']=[1,'changed']
        with self.assertRaises(RuntimeError): self.verify()
    def test_unexpected_rehearsal_data(self):
        for k in p.MARKERS[3:]: self.records[k]['rehearsal_snapshot']['data']['t0']=[1,'changed']
        with self.assertRaises(RuntimeError): self.verify()
    def test_extra_table(self):
        for k in p.MARKERS[3:]: self.records[k]['rehearsal_snapshot']['data']['bad']=[0,'x']
        with self.assertRaises(RuntimeError): self.verify()
    def test_changed_memberships(self):
        for k in p.MARKERS[3:]: self.records[k]['rehearsal_snapshot']['memberships']='changed'
        with self.assertRaises(RuntimeError): self.verify()
    def test_main_state_and_identity_change(self):
        p.check_unchanged(self.source,self.source,{'oid':1},{'oid':1})
        with self.assertRaises(RuntimeError): p.check_unchanged(self.source,(),{}, {})
        with self.assertRaises(RuntimeError): p.check_unchanged(self.source,self.source,{'oid':1},{'oid':2})
    def test_backup_command_targets_and_offline_restore(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d); calls=[]
            def fake_run(name,args,password=None):
                calls.append((name,args,password)); target=Path(args[args.index('-f')+1]);
                if target.name in ('main_before_cutover.dump','roles_without_passwords.sql','archive_catalog.txt'): target.write_bytes(b'private test')
            with patch.object(p,'run',fake_run): files=p.backup('fake',out)
            self.assertEqual(set(files),{'main_before_cutover.dump','roles_without_passwords.sql','archive_catalog.txt'})
            self.assertEqual([c[0] for c in calls],['pg_dump','pg_dumpall','pg_restore','pg_restore'])
            self.assertIn('--no-role-passwords',calls[1][1]); self.assertEqual(calls[0][1][calls[0][1].index('-p')+1],'5432')
            for _,args,pw in calls[2:]: self.assertNotIn('-d',args); self.assertNotIn('--dbname',args); self.assertIsNone(pw)
    def test_sql_tamper_missing(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with self.assertRaises(RuntimeError): p.check_files(root)
            (root/next(iter(p.FILES))).write_text('modified')
            with self.assertRaises(RuntimeError): p.check_files(root)

if __name__=='__main__': unittest.main()

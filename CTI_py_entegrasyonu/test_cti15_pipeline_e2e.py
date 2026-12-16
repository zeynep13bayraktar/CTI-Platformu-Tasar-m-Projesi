import unittest
from unittest.mock import Mock, patch
import json, sys
from contextlib import contextmanager
from types import SimpleNamespace
from pathlib import Path
import cti15_pipeline_e2e as p
import cti15_worker_core as core

class Tests(unittest.TestCase):
    def test_name(self): self.assertTrue(p.valid_name('cti15ing_'+'a'*16))
    def test_wrong_names(self):
        for n in (None,'cti_platformu_vt','cti_api_dev','cti15ing_a','cti15ing_'+'a'*16+';','cti14mr_'+'a'*16): self.assertFalse(p.valid_name(n))
    def test_page(self):
        raw,h=p.page([{'type':'identity'},{}]);self.assertEqual(json.loads(raw),{'objects':[{'type':'identity'},{}],'more':False});self.assertEqual(h,p.sha(raw))
    def test_invalid_page(self):
        for o in ([],[None],[{}]*101):
            with self.assertRaises(RuntimeError):p.page(o)
    def test_changed_worker(self):
        with self.assertRaises(RuntimeError):p.core_text('changed')
    def test_core_has_no_live_launcher(self):
        self.assertFalse(hasattr(core,'main'));self.assertFalse(hasattr(core,'DB'));self.assertFalse(hasattr(core,'PORT'))
    def test_receipt(self):
        e=dict(main_identity={'id':1},user_id=2,vault_sha256='h',main_snapshot={'data':{}},extra_acl_digest='a');r=dict(e,scope='scope',run_id='run',api_version='v');p.verify_receipt(r,e,'run','v','scope')
        for key in r:
            bad=dict(r);bad[key]=None
            with self.assertRaises(RuntimeError):p.verify_receipt(bad,e,'run','v','scope')
    def test_baseline(self):
        data={f't{i}':[0,'hash'] for i in range(58)};data['users']=[0,'hash'];s={'data':data};r={'run_id':'run','source_snapshot':{},'rehearsal_snapshot':s};p.verify_baseline((s,),r,r,'run')
        with self.assertRaises(RuntimeError):p.verify_baseline(({'data':{}},),r,r,'run')
    def test_identity(self):
        name='cti15ing_'+'a'*16;role=name+'_c';c=Mock();row=(name,'55433',role,role,42,'127.0.0.1','read committed','off');c.execute.return_value.fetchone.return_value=row;p.identity(c,name,role,42)
        for i in range(len(row)):
            bad=list(row);bad[i]='wrong';c.execute.return_value.fetchone.return_value=tuple(bad)
            with self.assertRaises(RuntimeError):p.identity(c,name,role,42)
    def test_counts(self):
        p.check_counts({'counts':{'validated':2,'rejected':1},'processed':3},{'validated':2,'rejected':1})
        with self.assertRaises(RuntimeError):p.check_counts({'counts':{'validated':2,'rejected':1},'processed':2},{'validated':2,'rejected':1})
    def test_collect_core(self):
        raw,h=p.page([{}]);c=Mock();c.execute.return_value.fetchone.return_value=({'status':'queued','sha256':h,'count':1,'document_id':1,'run_id':2},);r=core.run(c,'collect',1,raw,h);self.assertEqual(r['status'],'queued');c.execute.assert_called_once_with('SELECT cti.v2_collect_taxii_page(%s)',(raw,))
    def test_collect_bad_hash_no_sql(self):
        c=Mock();raw,h=p.page([{}]);
        with self.assertRaises(RuntimeError):core.run(c,'collect',1,raw,'bad')
        c.execute.assert_not_called()
    def test_validator_core(self):
        c=Mock();c.execute.return_value.fetchone.side_effect=[([{'item_id':1,'token':'t','payload':{}}],),({'status':'rejected'},),([],)]
        with patch.object(core,'validate',return_value=(False,[{'severity':'error','message':'fixture'}])):r=core.run(c,'validate',3)
        p.check_counts(r,{'rejected':1});self.assertEqual(r['status'],'no_claimable_work')
    def test_importer_core(self):
        c=Mock();c.execute.return_value.fetchone.side_effect=[([{'item_id':1,'token':'t'}],),({'status':'duplicate'},),([],)]
        r=core.run(c,'import',3);p.check_counts(r,{'duplicate':1})
    def test_groups_separate(self):self.assertEqual(len(set(p.GROUPS.values())),4);self.assertEqual(set(p.RPC),set(p.GROUPS))

    def precheck_fixture(self, rows, auto=True, error=None):
        c=Mock(); c.autocommit=auto; events=[]; results=iter(rows)
        @contextmanager
        def tx():
            events.append('begin')
            try: yield
            finally: events.append('end')
        c.transaction.side_effect=tx
        def execute(q):
            events.append(q)
            r=Mock()
            if q.startswith('SELECT session_user'): r.fetchone.return_value=next(results)
            return r
        c.execute.side_effect=execute
        def check(conn):
            self.assertIs(conn,c); self.assertIn('begin',events);self.assertNotIn('end',events)
            events.append('check_inactive')
            if error: raise error
        modules={'cti14_app_actor_proof':SimpleNamespace(guard=lambda *args:events.append('guard')),'cti14_mitre_install':SimpleNamespace(check_inactive=check)}
        return c,events,modules
    def test_precheck_explicit_transaction(self):
        c,e,m=self.precheck_fixture([('cti_tenant_reader','cti_tenant_reader',None),('postgres','postgres')])
        with patch.dict(sys.modules,m),patch('builtins.print'):p.inactive_precheck(c,'cluster','clone')
        self.assertEqual(e,['guard','begin','SET TRANSACTION READ ONLY','SET LOCAL SESSION AUTHORIZATION cti_tenant_reader','SELECT session_user,current_user,cti.v2_actor_id()','RESET SESSION AUTHORIZATION','check_inactive','SELECT session_user,current_user','end','guard'])
    def test_precheck_wrong_session(self):
        c,e,m=self.precheck_fixture([('postgres','postgres',None)])
        with patch.dict(sys.modules,m),self.assertRaisesRegex(RuntimeError,'Unbound test session identity mismatch'):p.inactive_precheck(c,'cluster','clone')
        self.assertNotIn('check_inactive',e);self.assertEqual(e[-1],'end')
    def test_precheck_bound_group_rejected(self):
        c,e,m=self.precheck_fixture([('cti_tenant_reader','cti_tenant_reader',42)])
        with patch.dict(sys.modules,m),self.assertRaisesRegex(RuntimeError,'Unbound test session identity mismatch'):p.inactive_precheck(c,'cluster','clone')
    def test_precheck_admin_not_restored(self):
        c,e,m=self.precheck_fixture([('cti_tenant_reader','cti_tenant_reader',None),('cti_tenant_reader','cti_tenant_reader')])
        with patch.dict(sys.modules,m),self.assertRaisesRegex(RuntimeError,'Admin identity not restored'):p.inactive_precheck(c,'cluster','clone')
    def test_precheck_failure_not_suppressed(self):
        c,e,m=self.precheck_fixture([('cti_tenant_reader','cti_tenant_reader',None)],error=RuntimeError('ACL mismatch'))
        with patch.dict(sys.modules,m),self.assertRaisesRegex(RuntimeError,'ACL mismatch'):p.inactive_precheck(c,'cluster','clone')
        self.assertEqual(e[-1],'end')
    def test_reader_acl_all_three_denials(self):
        c=Mock()
        with patch.object(p,'one',return_value=True),patch.object(p,'denied') as d:p.check_reader_acl(c)
        self.assertEqual([a.args for a in d.call_args_list],[(c,'SELECT * FROM '+t+' LIMIT 1') for t in (p.GATE,p.MANIFEST,p.EVENTS)])
    def test_reader_acl_exposure_not_ignored(self):
        c=Mock()
        with patch.object(p,'one',return_value=False),patch.object(p,'denied') as d,self.assertRaisesRegex(RuntimeError,'unexpected direct MITRE ACL'):p.check_reader_acl(c)
        d.assert_not_called()

if __name__=='__main__':unittest.main()

"""Rollback-only: schema, fixture roles and records all in one transaction."""
from tracked_fixture import assign
import getpass
import pathlib
import uuid
from datetime import datetime, timedelta, timezone
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

DB = 'cti_platformu_v2_test_20261202_230037'
BASE = pathlib.Path(__file__).parent
FILE = BASE / '29_6_taxii_rpc_TEST.sql'

def run(conn):
    count=0
    with conn.cursor() as c:
        def scalar(q, args=()):
            c.execute(q,args)
            return c.fetchone()[0]
        def check(label, actual, expected=True):
            nonlocal count
            if actual != expected:
                raise AssertionError(f'{label}: beklenen={expected!r}, gelen={actual!r}')
            count+=1
            print('OK:',label)
        def admin(): c.execute('RESET SESSION AUTHORIZATION')
        def as_role(role):
            admin()
            c.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role)))
        def denied(label,q,args=()):
            c.execute('SAVEPOINT neg')
            try:
                c.execute(q,args)
            except psycopg.Error as e:
                c.execute('ROLLBACK TO SAVEPOINT neg')
                c.execute('RELEASE SAVEPOINT neg')
                check(label,e.sqlstate,'42501')
            else:
                c.execute('ROLLBACK TO SAVEPOINT neg')
                c.execute('RELEASE SAVEPOINT neg')
                raise AssertionError(label+': ERISIM ENGELLENMEDI')
        check('test DB',scalar('SELECT current_database()'),DB)
        if not scalar('SELECT rolsuper FROM pg_roles WHERE rolname=session_user'):
            raise RuntimeError('Test yoneticisi gerekli')
        c.execute('BEGIN')
        try:
            if scalar('SHOW port') != '55432':
                raise RuntimeError('Izole regresyon portu gerekli')
            if scalar("SELECT to_regprocedure('cti.v2_actor_id()') IS NOT NULL AND to_regclass('cti.v2_root_transition_events') IS NOT NULL AND to_regclass('cti.v2_operator_authorizations') IS NOT NULL") is not True:
                raise RuntimeError('Final schema required')
            suffix=uuid.uuid4().hex
            def org(name):
                return scalar('INSERT INTO cti.organizations(name) VALUES(%s) RETURNING id',(name+'_'+suffix,))
            a,b,home=org('A'),org('B'),org('HOME')
            def user(name,primary,member,role_name):
                uid=scalar('INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(primary,name+suffix+'@example.invalid','test:'+name+suffix))
                for oid in {primary,member}:
                    c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,oid))
                r='cti_29_'+name+'_'+suffix[:12]
                c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(r)))
                c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(r)))
                c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(r,uid))
                assign(c,uid,member,role_name)
                return uid,r
            au,ar=user('admin_a',home,a,'CTI v2 Org Administrator')
            bu,br=user('admin_b',b,b,'CTI v2 Org Administrator')
            _,lr=user('analyst_a',a,a,'CTI v2 Analyst')
            def stix(label,mark=None,granular=False):
                sid='attack-pattern--'+str(uuid.uuid4())
                data={'type':'attack-pattern','spec_version':'2.1','id':sid,'name':label,'created':'2026-01-01T00:00:00Z','modified':'2026-01-01T00:00:00Z'}
                if mark: data['object_marking_refs']=[mark]
                if granular: data['granular_markings']=[{'marking_ref':mark,'selectors':['name']}]
                c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid,'attack-pattern'))
                vid=scalar('INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid,'attack-pattern',Jsonb(data),'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z'))
                c.execute('INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility) VALUES(%s,%s,%s)',(vid,a,'private'))
                return vid
            _,vr=user('viewer_b',b,b,'CTI v2 Viewer')
            _,nr=user('no_permission',b,b,'CTI v2 Viewer')
            c.execute('DELETE FROM cti.v2_org_user_roles WHERE user_id=(SELECT user_id FROM cti.v2_db_actor_bindings WHERE db_role=%s)',(nr,))
            def source(owner, allowed=True, license='Fixture license: permitted'):
                return scalar('INSERT INTO cti.data_sources(name,source_type,owner_organization_id,redistribution_allowed,license_info,enabled,created_at,config) VALUES(%s,%s,%s,%s,%s,true,now(),%s) RETURNING id',('src_'+uuid.uuid4().hex,'test',owner,allowed,license,Jsonb({})))
            def attach(vid,src):
                doc=scalar('INSERT INTO cti.raw_documents(source_id,raw_text,fetched_at) VALUES(%s,%s,now()) RETURNING id',(src,'Fixture private raw text'))
                c.execute('INSERT INTO cti.object_sources(version_id,document_id,extraction_method,extracted_at) VALUES(%s,%s,%s,now())',(vid,doc,'test_review'))
                return doc
            good=source(a); bad=source(a,False); missing=source(a,True,None); foreign=source(b)
            other=org('OTHER')
            root=scalar('INSERT INTO cti.taxii_api_roots(path,title) VALUES(%s,%s) RETURNING id',('/fixture-'+suffix,'Fixture root'))
            col=uuid.uuid4()
            c.execute('INSERT INTO cti.taxii_collections(id,api_root_id,owner_organization_id,title) VALUES(%s,%s,%s,%s)',(col,root,a,'Fixture collection'))
            c.execute('INSERT INTO cti.collection_permissions(collection_id,organization_id,can_read,can_write) VALUES(%s,%s,true,false)',(col,b))
            def eligible_fixture(label,src=good,mark=None,redistribute=True,granular=False):
                vid=stix(label,mark,granular)
                if src is not None: attach(vid,src)
                c.execute('UPDATE cti.object_access_policies SET redistribution_allowed=%s WHERE version_id=%s',(redistribute,vid))
                # Pre-provisioned external rights; not granted by this RPC.
                c.execute('UPDATE cti.object_access_policies SET visibility=%s WHERE version_id=%s',('shared',vid))
                c.execute('INSERT INTO cti.organization_object_grants(version_id,organization_id,can_read) VALUES(%s,%s,true)',(vid,b))
                c.execute('INSERT INTO cti.taxii_collection_objects(collection_id,version_id) VALUES(%s,%s)',(col,vid))
                return vid
            clear_ref='marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487'
            c.execute("INSERT INTO cti.marking_share_rules(marking_ref,marking_kind,tlp_label,cross_org_allowed,reviewed_by_user_id,reviewed_at) VALUES(%s,'tlp','TLP:CLEAR',true,%s,now()) ON CONFLICT(marking_ref) DO UPDATE SET marking_kind='tlp',tlp_label='TLP:CLEAR',cross_org_allowed=true,reviewed_by_user_id=excluded.reviewed_by_user_id,reviewed_at=excluded.reviewed_at",(clear_ref,au))
            clear=eligible_fixture('clear',mark=clear_ref)
            granular=eligible_fixture('granular',mark=clear_ref,granular=True)
            v=eligible_fixture('normal'); noexternal=eligible_fixture('internal only',redistribute=False)
            no_source=eligible_fixture('no source',None); bad_license=eligible_fixture('bad license',bad); no_license=eligible_fixture('missing license',missing); foreign_version=eligible_fixture('foreign source',foreign)
            mixed=eligible_fixture('mixed'); attach(mixed,bad)
            unknown=eligible_fixture('unknown',mark='marking-definition--'+str(uuid.uuid4()))
            restricted=eligible_fixture('restricted'); c.execute('INSERT INTO cti.v2_object_restrictions(version_id,changed_by) VALUES(%s,%s)',(restricted,au))
            embargo=eligible_fixture('embargo'); c.execute("UPDATE cti.object_access_policies SET embargo_until=now()+interval '1 day' WHERE version_id=%s",(embargo,))
            no_grant=eligible_fixture('no grant'); c.execute('DELETE FROM cti.organization_object_grants WHERE version_id=%s',(no_grant,))
            no_collection=eligible_fixture('not member'); c.execute('DELETE FROM cti.taxii_collection_objects WHERE collection_id=%s AND version_id=%s',(col,no_collection))
            public=eligible_fixture('public'); c.execute("UPDATE cti.object_access_policies SET visibility='public' WHERE version_id=%s",(public,))
            approve='SELECT cti.v2_approve_taxii_release(%s,%s,%s,%s,%s,%s)'
            revoke='SELECT cti.v2_revoke_taxii_release(%s,%s,%s,%s,%s)'
            def ap(vid=v,recipient=b,expires='default',evidence='Fixture verified source, license, marking and recipient'):
                return (col,vid,recipient,datetime.now(timezone.utc)+timedelta(days=3) if expires=='default' else expires,evidence,uuid.uuid4())
            def rv(vid=v,reason='Fixture revocation'): return (col,vid,b,reason,uuid.uuid4())
            def candidate(vid=v,recipient=b): return scalar('SELECT cti.is_taxii_export_candidate(%s,%s,%s)',(col,vid,recipient))
            def audit(rid,action): return scalar('SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_user_id=%s AND organization_id=%s AND action=%s AND actor_ref IS NOT NULL',(rid,au,a,action))
            check('onaysiz dis yayin yok',candidate(),False)
            c.execute("INSERT INTO cti.taxii_release_decisions(collection_id,version_id,recipient_organization_id,decision,tlp_reviewed,granular_reviewed,source_license_reviewed,provenance_reviewed,approved_by_user_id,approved_at,expires_at) VALUES(%s,%s,%s,'approved',true,true,true,true,%s,now(),now()+interval '3 days')",(col,v,b,au))
            check('eski onay otomatik gecmez',candidate(),False)
            as_role(vr); check('B platform icinde okur',scalar('SELECT cti.v2_can_read_version(%s)',(v,))); denied('viewer onaylayamaz',approve,ap()); denied('aday kontrolu disariya kapali','SELECT cti.is_taxii_export_candidate(%s,%s,%s)',(col,v,b))
            as_role(lr); denied('analyst onaylayamaz',approve,ap()); as_role(br); denied('yabanci kurum admin onaylayamaz',approve,ap())
            as_role(ar)
            for label,vid in [('dis dagitim kapali',noexternal),('kaynaksiz',no_source),('lisans yasak',bad_license),('lisans eksik',no_license),('yabanci kaynak',foreign_version),('karisik lisans',mixed),('bilinmeyen marking',unknown),('granular marking',granular),('AM etkin',restricted),('ambargo',embargo),('grant yok',no_grant),('koleksiyon uyeligi yok',no_collection),('public kapsam disi',public)]:
                denied(label,approve,ap(vid))
            denied('alici koleksiyon izni yok',approve,ap(recipient=other)); denied('kendi kurumuna dis yayin yok',approve,ap(recipient=a)); denied('bos kanit',approve,ap(evidence=' ')); denied('sure zorunlu',approve,ap(expires=None)); denied('gecmis sure',approve,ap(expires=datetime.now(timezone.utc)-timedelta(days=1))); denied('30 gun ustu',approve,ap(expires=datetime.now(timezone.utc)+timedelta(days=31)))
            denied('dogrudan onay INSERT','INSERT INTO cti.taxii_release_decisions(collection_id,version_id,recipient_organization_id) VALUES(%s,%s,%s)',(col,v,b)); denied('dogrudan redistribution UPDATE','UPDATE cti.object_access_policies SET redistribution_allowed=true WHERE version_id=%s',(noexternal,)); denied('internal helper kapali','SELECT cti.v2_taxii_release_eligible(%s,%s,%s,%s)',(col,v,b,au))
            c.execute(approve,ap(clear)); args=ap(); c.execute(approve,args); denied('ikinci onay',approve,ap()); denied('dogrudan onay UPDATE',"UPDATE cti.taxii_release_decisions SET decision='revoked' WHERE version_id=%s",(v,)); denied('dogrudan onay DELETE','DELETE FROM cti.taxii_release_decisions WHERE version_id=%s',(v,))
            admin(); check('onay audit aktor ve islem kurumu',audit(args[-1],'taxii.export.approve'),1); check('onay kaydi',scalar("SELECT count(*) FROM cti.taxii_release_decisions WHERE collection_id=%s AND version_id=%s AND recipient_organization_id=%s AND decision='approved' AND v2_review_request_id=%s",(col,v,b,args[-1])),1); check('onay sonrasi aday',candidate()); check('CLEAR onay sonrasi aday',candidate(clear)); check('baska alici aday degil',candidate(recipient=other),False)
            as_role('cti_taxii_function_owner'); check('internal export owner adayi kontrol eder',candidate()); admin()
            c.execute('UPDATE cti.collection_permissions SET can_read=false WHERE collection_id=%s AND organization_id=%s',(col,b)); check('koleksiyon izni geri alininca aday degil',candidate(),False); c.execute('UPDATE cti.collection_permissions SET can_read=true WHERE collection_id=%s AND organization_id=%s',(col,b))
            c.execute('UPDATE cti.taxii_collections SET enabled=false WHERE id=%s',(col,)); check('koleksiyon kapali',candidate(),False); c.execute('UPDATE cti.taxii_collections SET enabled=true WHERE id=%s',(col,))
            c.execute('UPDATE cti.taxii_api_roots SET enabled=false WHERE id=%s',(root,)); check('root kapali',candidate(),False); c.execute('UPDATE cti.taxii_api_roots SET enabled=true WHERE id=%s',(root,))
            c.execute('UPDATE cti.data_sources SET redistribution_allowed=false WHERE id=%s',(good,)); check('lisans izni kalkti',candidate(),False); c.execute('UPDATE cti.data_sources SET redistribution_allowed=true WHERE id=%s',(good,))
            c.execute('UPDATE cti.users SET is_active=false WHERE id=%s',(au,)); check('onaylayan pasif',candidate(),False); c.execute('UPDATE cti.users SET is_active=true WHERE id=%s',(au,))
            c.execute('DELETE FROM cti.v2_org_user_roles WHERE user_id=%s AND organization_id=%s',(au,a)); check('onaylayan RBAC iptal',candidate(),False); assign(c,au,a,'CTI v2 Org Administrator')
            c.execute('UPDATE cti.organization_object_grants SET granted_at=now()-interval \'2 days\',expires_at=now()-interval \'1 day\' WHERE version_id=%s AND organization_id=%s',(v,b)); check('grant suresi doldu',candidate(),False); c.execute('UPDATE cti.organization_object_grants SET expires_at=NULL WHERE version_id=%s AND organization_id=%s',(v,b))
            c.execute("UPDATE cti.taxii_release_decisions SET approved_at=now()-interval '2 days',expires_at=now()-interval '1 day' WHERE collection_id=%s AND version_id=%s AND recipient_organization_id=%s",(col,v,b)); check('onay suresi doldu',candidate(),False)
            as_role(ar); args=ap(); c.execute(approve,args); admin(); check('suresi dolan onay yeniden incelendi',candidate());
            as_role(br); denied('B iptal edemez',revoke,rv()); as_role(lr); denied('analist iptal edemez',revoke,rv()); as_role(ar); denied('bos iptal nedeni',revoke,rv(reason=' ')); args=rv(); c.execute(revoke,args); denied('ikinci iptal',revoke,rv()); admin(); check('iptal audit',audit(args[-1],'taxii.export.revoke'),1); check('iptal sonrasi dis aday yok',candidate(),False)
            as_role(vr); check('iptal platform ici okumayi kapatmaz',scalar('SELECT cti.v2_can_read_version(%s)',(v,))); as_role(ar); args=ap(); c.execute(approve,args); admin(); check('yeniden onay',candidate());
            as_role(ar); c.execute('SELECT cti.v2_revoke_org_grant(%s,%s,%s)',(v,b,uuid.uuid4())); admin(); check('grant iptal dis aday degil',candidate(),False); as_role(vr); check('grant iptal platform ici erisim yok',scalar('SELECT cti.v2_can_read_version(%s)',(v,)),False)
            print('BASARILI:',count,'kontrol gecti; rollback uygulanacak.')
        finally:
            c.execute('ROLLBACK')
            admin()
        if count != 58:
            raise AssertionError(f"Expected 58 checks, got {count}")
        return []

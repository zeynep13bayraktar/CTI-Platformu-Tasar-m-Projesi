"""Rollback-only: schema, fixture roles and records all in one transaction."""
from tracked_fixture import assign
import getpass
import pathlib
import uuid
import time
from datetime import datetime, timedelta, timezone
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

DB = 'cti_platformu_v2_test_20261202_230037'
BASE = pathlib.Path(__file__).parent
FILE = BASE / '29_6_taxii_rpc_TEST.sql'

def run(conn):
    count=0
    findings=[]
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
            vu,vr=user('viewer_b',b,b,'CTI v2 Viewer')
            nu,nr=user('no_permission',b,b,'CTI v2 Viewer')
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
            # Integrated fixture: real management RPC calls under non-superuser session identity.
            def probe(label, actual, expected):
                if actual != expected:
                    findings.append(label)
                    print('BULGU:',label,'| beklenen:',expected,'| gelen:',actual)
                else:
                    check(label,actual,expected)
            def reads(role,vid,expected,label):
                as_role(role)
                check(label+' predicate',scalar('SELECT cti.v2_can_read_version(%s)',(vid,)),expected)
                check(label+' RLS',scalar('SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)',(vid,)),expected)
                check(label+' liste',scalar('SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(vid,)),expected)
                admin()
            owners=['cti_v2_share_rpc_owner','cti_v2_publish_rpc_owner','cti_v2_am_rpc_owner','cti_v2_marking_rpc_owner','cti_v2_iam_rpc_owner','cti_v2_iam_group_rpc_owner','cti_v2_taxii_rpc_owner']
            check('7 RPC sahibi en az yetki',scalar("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s) AND NOT (rolsuper OR rolcanlogin OR rolinherit OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication)",(owners,)),7)
            check('tenant reader RPC owner uyeligi yok',scalar("SELECT NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=ANY(%s) AND pg_has_role('cti_tenant_reader',oid,'MEMBER'))",(owners,)))
            check('RPC owner fonksiyonlari PUBLIC execute yok',scalar("SELECT NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner JOIN pg_namespace n ON n.oid=p.pronamespace CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE n.nspname='cti' AND r.rolname=ANY(%s) AND a.grantee=0 AND a.privilege_type='EXECUTE')",(owners,)))
            check('RPC owner definer guvenli search_path',scalar("SELECT NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND r.rolname=ANY(%s) AND p.prosecdef AND NOT EXISTS(SELECT 1 FROM unnest(p.proconfig) x WHERE regexp_replace(x,'[[:space:]]','','g')='search_path=pg_catalog,cti,pg_temp'))",(owners,)))
            probe('tenant reader CTI schema CREATE yok',scalar("SELECT has_schema_privilege('cti_tenant_reader','cti','CREATE')"),False)
            as_role(vr)
            c.execute("SELECT set_config('app.user_id',%s,true),set_config('app.organization_id',%s,true)",(str(au),str(a)))
            check('sahte GUC aktor degistirmez',scalar('SELECT cti.v2_actor_id()'),vu)
            denied('sahte GUC dis yayin onayi veremez',approve,ap())
            admin()
            # Shared STIX vs export, including revocation/regrant of the underlying grant.
            reads(vr,v,True,'B paylasilan')
            as_role(ar); c.execute(approve,ap()); admin(); check('TAXII ilk onay',candidate())
            as_role(ar); c.execute('SELECT cti.v2_revoke_org_grant(%s,%s,%s)',(v,b,uuid.uuid4())); admin()
            reads(vr,v,False,'B grant iptal')
            check('TAXII grant iptal',candidate(),False)
            as_role(ar); c.execute('SELECT cti.v2_grant_org_read(%s,%s,%s,%s,%s)',(v,b,None,'Fixture platform read only',uuid.uuid4())); admin()
            reads(vr,v,True,'B yeni okuma grant')
            probe('eski TAXII onayi yeni okuma grant ile canlanmamali',candidate(),False)
            as_role(ar); c.execute(approve,ap()); admin(); check('yeni acik TAXII onayi sonrasi aday',candidate())
            as_role(ar); c.execute('SELECT cti.v2_grant_org_read(%s,%s,%s,%s,%s)',(v,b,None,'Fixture renewal',uuid.uuid4())); admin()
            check('grant guncelleme eski TAXII onayini gecersiz kilar',candidate(),False)
            reads(vr,v,True,'grant guncelleme platform ici okuma')
            as_role(ar); c.execute(approve,ap()); admin(); check('guncellenen grant icin yeni onay',candidate())
            c.execute("UPDATE cti.organization_object_grants SET granted_at=now()-interval '2 days',expires_at=now()-interval '1 day' WHERE version_id=%s AND organization_id=%s",(v,b)); check('grant suresi gecmis TAXII kapali',candidate(),False)
            as_role(ar); c.execute('SELECT cti.v2_grant_org_read(%s,%s,%s,%s,%s)',(v,b,None,'Fixture after expiry',uuid.uuid4())); admin()
            check('sure sonrasi yenileme eski TAXII onayini acmaz',candidate(),False)
            as_role(ar); c.execute(approve,ap()); admin(); check('sure sonrasi yeni onay',candidate())

            # Common publication + basic IAM + membership using independent manager roles.
            common=stix('integration common'); raw=attach(common,good)
            mu,mr=user('member_mgr',b,b,'CTI v2 Membership Manager')
            iu,ir=user('iam_mgr',b,b,'CTI v2 IAM Manager')
            gu,gr=user('group_mgr',b,b,'CTI v2 Group Manager')
            tu,tr=user('target_home',home,home,'CTI v2 Viewer')
            c.execute('DELETE FROM cti.v2_org_user_roles WHERE user_id=%s',(tu,))
            as_role(ar); c.execute('SELECT cti.v2_publish_common(%s,%s,%s,%s,%s)',(common,'Fixture source','Fixture license','Fixture markings',uuid.uuid4())); admin()
            reads(tr,common,False,'hedef RBAC yok')
            as_role(mr); c.execute('SELECT cti.v2_manage_secondary_membership(%s,%s,%s,%s,%s,%s)',(b,tu,'add',None,'Fixture add',uuid.uuid4())); admin()
            reads(tr,common,False,'uyelik rolsuz')
            as_role(ir); c.execute('SELECT cti.v2_grant_basic_role(%s,%s,%s,%s,%s)',(b,tu,'CTI v2 Viewer','Fixture role',uuid.uuid4())); admin()
            reads(tr,common,True,'dogrudan rol ortak erisim')
            as_role(tr); check('ortak nesne ham belge acmaz',scalar('SELECT EXISTS(SELECT 1 FROM cti.raw_documents WHERE id=%s)',(raw,)),False); admin()
            as_role(gr); gid=scalar('SELECT cti.v2_create_basic_group(%s,%s,%s,%s)',(b,'integration_group_'+suffix,'Fixture group',uuid.uuid4())); c.execute('SELECT cti.v2_manage_basic_group(%s,%s,%s,%s,%s,%s,%s)',(b,gid,'add_user',tu,None,'Fixture add',uuid.uuid4())); c.execute('SELECT cti.v2_manage_basic_group(%s,%s,%s,%s,%s,%s,%s)',(b,gid,'grant_role',None,'CTI v2 Viewer','Fixture role',uuid.uuid4())); admin()
            as_role(ir); c.execute('SELECT cti.v2_revoke_basic_role(%s,%s,%s,%s,%s)',(b,tu,'CTI v2 Viewer','Fixture revoke',uuid.uuid4())); admin()
            reads(tr,common,True,'grup rolu bagimsiz')
            as_role(mr); c.execute('SELECT cti.v2_manage_secondary_membership(%s,%s,%s,%s,%s,%s)',(b,tu,'remove',None,'Fixture remove',uuid.uuid4())); admin()
            reads(tr,common,False,'uyelik iptal grup erisimi yok')
            as_role(mr); c.execute('SELECT cti.v2_manage_secondary_membership(%s,%s,%s,%s,%s,%s)',(b,tu,'add',None,'Fixture rejoin',uuid.uuid4())); admin()
            reads(tr,common,False,'yeniden uyelik eski rol acmaz')
            as_role(ir); c.execute('SELECT cti.v2_grant_basic_role(%s,%s,%s,%s,%s)',(b,tu,'CTI v2 Viewer','Fixture role',uuid.uuid4())); admin()
            reads(tr,common,True,'yeni rol ortak erisim')
            as_role(ar); c.execute('SELECT cti.v2_revoke_common(%s,%s,%s)',(common,'Fixture revoke common',uuid.uuid4())); admin()
            reads(tr,common,False,'ortak iptal')
            # Real clock expiry within the same transaction; known risk of transaction-stable now().
            exp=stix('integration expiry')
            expires=scalar("SELECT clock_timestamp()+interval '5 seconds'")
            as_role(ar); c.execute('SELECT cti.v2_grant_org_read(%s,%s,%s,%s,%s)',(exp,b,expires,'Fixture expiry',uuid.uuid4())); admin()
            reads(vr,exp,True,'sure dolmadan')
            c.execute('SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM (%s::timestamptz-clock_timestamp())))+0.3)',(expires,))
            as_role(vr)
            probe('uzun transaction sure dolunca predicate kapanir',scalar('SELECT cti.v2_can_read_version(%s)',(exp,)),False)
            probe('uzun transaction sure dolunca RLS kapanir',scalar('SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)',(exp,)),False)
            probe('uzun transaction sure dolunca liste kapanir',scalar('SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(exp,)),False)
            admin()
            check('sure dolduktan sonra yeni SQL sorgusu zamani',scalar('SELECT statement_timestamp() > %s',(expires,)))
            check('transaction baslangici hala eski',scalar('SELECT transaction_timestamp() < %s',(expires,)))
            print('ENTEGRE:',count,'kontrol gecti;',len(findings),'bulgu; rollback uygulanacak.')
        finally:
            c.execute('ROLLBACK')
            admin()
        if count != 62:
            raise AssertionError(f"Expected 62 checks, got {count}")
        return findings

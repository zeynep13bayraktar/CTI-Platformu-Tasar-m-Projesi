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
FILE = BASE / '29_2_ortak_istihbarat_rpc_TEST.sql'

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
            def stix(label,mark=None):
                sid='attack-pattern--'+str(uuid.uuid4())
                data={'type':'attack-pattern','spec_version':'2.1','id':sid,'name':label,'created':'2026-01-01T00:00:00Z','modified':'2026-01-01T00:00:00Z'}
                if mark: data['object_marking_refs']=[mark]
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
            v=stix('normal'); doc=attach(v,good)
            nosrc=stix('no source'); banned=stix('denied license'); attach(banned,bad)
            unlicensed=stix('no license'); attach(unlicensed,missing)
            mixed=stix('mixed rights'); attach(mixed,good); attach(mixed,bad)
            foreign_v=stix('foreign source'); attach(foreign_v,foreign)
            marked=stix('unknown','marking-definition--'+str(uuid.uuid4())); attach(marked,good)
            restricted=stix('restricted'); attach(restricted,good)
            embargo=stix('embargo'); attach(embargo,good)
            ext=stix('external'); attach(ext,good)
            shared=stix('shared'); attach(shared,good)
            c.execute('INSERT INTO cti.v2_object_restrictions(version_id,changed_by) VALUES(%s,%s)',(restricted,au))
            c.execute("UPDATE cti.object_access_policies SET embargo_until=now()+interval '1 day' WHERE version_id=%s",(embargo,))
            c.execute('UPDATE cti.object_access_policies SET redistribution_allowed=true WHERE version_id=%s',(ext,))
            c.execute("UPDATE cti.object_access_policies SET visibility='shared' WHERE version_id=%s",(shared,))
            c.execute('INSERT INTO cti.organization_object_grants(version_id,organization_id,can_read) VALUES(%s,%s,true)',(shared,b))
            publish='SELECT cti.v2_publish_common(%s,%s,%s,%s,%s)'
            revoke='SELECT cti.v2_revoke_common(%s,%s,%s)'
            def args(vid=v,source='Fixture source review',license='Fixture license review',marking='Fixture marking review'):
                return (vid,source,license,marking,uuid.uuid4())
            def read(vid): return scalar('SELECT cti.v2_can_read_version(%s)',(vid,))
            def direct(vid): return scalar('SELECT count(*) FROM cti.stix_object_versions WHERE version_id=%s',(vid,))
            def listed(vid): return scalar('SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(vid,))
            as_role(br); check('B private goremez',read(v),False); denied('B sahibi olmayan admin',publish,args())
            as_role(lr); denied('A analyst yayinlayamaz',publish,args())
            as_role(ar)
            denied('kaynaksiz',publish,args(nosrc)); denied('lisans izin vermiyor',publish,args(banned)); denied('lisans kaydi eksik',publish,args(unlicensed)); denied('karisik kaynak lisansi',publish,args(mixed)); denied('yabanci kaynak',publish,args(foreign_v))
            denied('bilinmeyen marking',publish,args(marked)); denied('AM etkin',publish,args(restricted)); denied('ambargo',publish,args(embargo)); denied('dis dagitim etkin',publish,args(ext)); denied('mevcut paylasim',publish,args(shared))
            denied('bos kaynak kaniti',publish,args(source=' ')); denied('bos lisans kaniti',publish,args(license=' ')); denied('bos marking kaniti',publish,args(marking=' '))
            denied('dogrudan approval INSERT',"INSERT INTO cti.v2_common_intel_approvals(version_id,status,reviewer_id,license_evidence) VALUES(%s,'approved',%s,'fake')",(v,au))
            denied('dogrudan visibility UPDATE',"UPDATE cti.object_access_policies SET visibility='public' WHERE version_id=%s",(v,))
            request=args(); c.execute(publish,request); check('ortak yayin RPC',True)
            denied('ikinci onay',publish,args())
            denied('ortak nesne grant RPC ile shared yapilamaz','SELECT cti.v2_grant_org_read(%s,%s,%s,%s,%s)',(v,b,None,'Fixture review',uuid.uuid4()))
            admin(); check('onay kaydi',scalar("SELECT count(*) FROM cti.v2_common_intel_approvals WHERE version_id=%s AND status='approved' AND reviewer_id=%s AND source_reviewed AND markings_reviewed AND revoked_at IS NULL",(v,au)),1)
            check('audit gercek actor ve kurum',scalar("SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_user_id=%s AND organization_id=%s AND action='stix.object.publish' AND actor_ref IS NOT NULL",(request[-1],au,a)),1)
            check('dis yayin acilmadi',scalar('SELECT redistribution_allowed FROM cti.object_access_policies WHERE version_id=%s',(v,)),False)
            as_role(vr); check('B viewer ortak okur',read(v)); check('B viewer RLS',direct(v),1); check('B viewer liste',listed(v)); check('B ham belgeyi goremez',scalar('SELECT count(*) FROM cti.raw_documents WHERE id=%s',(doc,)),0); check('B kaynak metadatasini goremez',scalar('SELECT count(*) FROM cti.data_sources WHERE id=%s',(good,)),0)
            as_role(nr); check('RBAC olmayan okuyamaz',read(v),False)
            as_role(br); denied('B iptal edemez',revoke,(v,'fixture reason',uuid.uuid4()))
            as_role(lr); denied('analist iptal edemez',revoke,(v,'fixture reason',uuid.uuid4()))
            as_role(ar); denied('bos iptal nedeni',revoke,(v,' ',uuid.uuid4()))
            rid=uuid.uuid4(); c.execute(revoke,(v,'Fixture: withdrawn',rid)); check('iptal RPC',True)
            as_role(vr); check('iptal sonrasi okuma yok',read(v),False); check('iptal sonrasi RLS yok',direct(v),0); check('iptal sonrasi listede yok',listed(v),False)
            as_role(ar); check('sahip kurum hala okur',read(v)); denied('ikinci iptal',revoke,(v,'fixture reason',uuid.uuid4()))
            admin(); check('iptal durum kaydi',scalar("SELECT count(*) FROM cti.v2_common_intel_approvals WHERE version_id=%s AND status='revoked' AND revoked_at IS NOT NULL",(v,)),1)
            check('iptal audit',scalar("SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_user_id=%s AND organization_id=%s AND action='stix.object.publish.revoke'",(rid,au,a)),1)
            as_role(ar); c.execute(publish,args()); check('yeniden inceleme ve onay',True)
            as_role(vr); check('yeniden onay sonrasi erisim',read(v))
            admin()
            print('BASARILI:',count,'kontrol gecti; rollback uygulanacak.')
        finally:
            c.execute('ROLLBACK')
            admin()
        if count != 44:
            raise AssertionError(f"Expected 44 checks, got {count}")
        return []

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
FILE = pathlib.Path(__file__).with_name('29_1_paylasim_rpc_TEST.sql')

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
            v=stix('normal'); marked=stix('unknown','marking-definition--'+str(uuid.uuid4())); restricted=stix('restricted'); embargo=stix('embargo')
            c.execute('INSERT INTO cti.v2_object_restrictions(version_id,changed_by) VALUES(%s,%s)',(restricted,au))
            c.execute("UPDATE cti.object_access_policies SET embargo_until=now()+interval '1 day' WHERE version_id=%s",(embargo,))
            grant='SELECT cti.v2_grant_org_read(%s,%s,%s,%s,%s)'
            revoke='SELECT cti.v2_revoke_org_grant(%s,%s,%s)'
            def args(vid=v,recipient=b,expiry=None,evidence='Fixture: simulated review only'):
                return (vid,recipient,expiry,evidence,uuid.uuid4())
            def read(vid): return scalar('SELECT cti.v2_can_read_version(%s)',(vid,))
            as_role(br); check('B private goremez',read(v),False); denied('B sahip olmayan admin',grant,args())
            as_role(lr); denied('A analyst paylasamaz',grant,args()); denied('dogrudan grant INSERT', 'INSERT INTO cti.organization_object_grants(version_id,organization_id) VALUES(%s,%s)',(v,b))
            as_role(ar)
            denied('bilinmeyen marking',grant,args(marked)); denied('AM etkin',grant,args(restricted)); denied('ambargo',grant,args(embargo)); denied('gecmis sure',grant,args(expiry=datetime.now(timezone.utc)-timedelta(days=1))); denied('bos inceleme kaniti',grant,args(evidence=' ')); denied('kendi kurumu',grant,args(recipient=a)); denied('dogrudan audit INSERT',"INSERT INTO cti.audit_logs(action) VALUES('forged')")
            request=args(expiry=datetime.now(timezone.utc)+timedelta(days=1))
            c.execute(grant,request); check('grant RPC tamamlandi',True)
            as_role(br); check('B grant sonrasi okur',read(v)); check('B direkt RLS okur',scalar('SELECT count(*) FROM cti.stix_object_versions WHERE version_id=%s',(v,)),1); denied('B grant iptal edemez',revoke,(v,b,uuid.uuid4())); denied('B audit tablosu okuyamaz','SELECT * FROM cti.audit_logs')
            admin(); check('grant dogru actor',scalar('SELECT granted_by_user_id FROM cti.organization_object_grants WHERE version_id=%s AND organization_id=%s',(v,b)),au)
            check('audit actor + islem kurumu (ana kurum degil)',scalar("SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_user_id=%s AND organization_id=%s AND actor_kind='user' AND event_status='success' AND actor_ref IS NOT NULL",(request[-1],au,a)),1)
            check('yeniden dagitim kapali',scalar('SELECT can_redistribute FROM cti.organization_object_grants WHERE version_id=%s AND organization_id=%s',(v,b)),False)
            as_role(ar); modified=args(expiry=datetime.now(timezone.utc)+timedelta(days=2)); c.execute(grant,modified)
            admin(); check('grant sure guncelleme',scalar('SELECT expires_at FROM cti.organization_object_grants WHERE version_id=%s AND organization_id=%s',(v,b)),modified[2])
            # Expired fixture is written by test admin, not through RPC.
            c.execute("UPDATE cti.organization_object_grants SET granted_at=now()-interval '2 days',expires_at=now()-interval '1 day' WHERE version_id=%s AND organization_id=%s",(v,b))
            as_role(br); check('sure dolunca erisim yok',read(v),False)
            as_role(ar); c.execute(grant,args()); rid=uuid.uuid4(); c.execute(revoke,(v,b,rid))
            as_role(br); check('iptal sonrasi erisim yok',read(v),False); check('iptal sonrasi dogrudan RLS yok',scalar('SELECT count(*) FROM cti.stix_object_versions WHERE version_id=%s',(v,)),0)
            admin(); check('iptal audit',scalar("SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND organization_id=%s AND actor_user_id=%s AND action='stix.object.share.revoke'",(rid,a,au)),1)
            check('iptal grant silindi',scalar('SELECT count(*) FROM cti.organization_object_grants WHERE version_id=%s AND organization_id=%s',(v,b)),0)
            print('BASARILI:',count,'kontrol gecti; rollback uygulanacak.')
        finally:
            c.execute('ROLLBACK')
            admin()
        if count != 26:
            raise AssertionError(f"Expected 26 checks, got {count}")
        return []

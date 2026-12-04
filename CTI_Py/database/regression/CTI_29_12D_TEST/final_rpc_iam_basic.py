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
FILE = BASE / '29_5a_iam_rpc_TEST.sql'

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
            au,ar=user('admin_a',a,a,'CTI v2 Org Administrator')
            mu,mr=user('iam_a',home,a,'CTI v2 IAM Manager')
            bu,br=user('iam_b',b,b,'CTI v2 IAM Manager')
            lu,lr=user('analyst',a,a,'CTI v2 Analyst')
            vu,vr=user('viewer',a,a,'CTI v2 Viewer')
            wu,wr=user('viewer_b',b,b,'CTI v2 Viewer')
            nu,nr=user('no_roles',a,a,'CTI v2 Viewer')
            c.execute('DELETE FROM cti.v2_org_user_roles WHERE user_id=%s',(nu,))
            du,dr=user('disabled',a,a,'CTI v2 Viewer')
            c.execute('UPDATE cti.users SET is_active=false WHERE id=%s',(du,))
            eu,er=user('expired',a,a,'CTI v2 Viewer')
            c.execute("UPDATE cti.v2_org_memberships SET expires_at=now()-interval '1 day' WHERE user_id=%s AND organization_id=%s",(eu,a))
            # A second, independent membership for the same target.
            c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(nu,b))
            sid='attack-pattern--'+str(uuid.uuid4())
            data={'type':'attack-pattern','spec_version':'2.1','id':sid,'name':'IAM fixture','created':'2026-01-01T00:00:00Z','modified':'2026-01-01T00:00:00Z'}
            c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid,'attack-pattern'))
            v=scalar('INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid,'attack-pattern',Jsonb(data),'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z'))
            c.execute("INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility) VALUES(%s,%s,'private')",(v,a))
            viewer='CTI v2 Viewer'; analyst='CTI v2 Analyst'; manager='CTI v2 IAM Manager'
            q='SELECT cti.v2_grant_basic_role(%s,%s,%s,%s,%s)'; rq='SELECT cti.v2_revoke_basic_role(%s,%s,%s,%s,%s)'
            def args(org=a,uid=nu,role=viewer,reason='Fixture: reviewed basic role'):
                return (org,uid,role,reason,uuid.uuid4())
            def change(query=q,**kw):
                x=args(**kw); c.execute(query,x); return x[-1]
            def read(): return scalar('SELECT cti.v2_can_read_version(%s)',(v,))
            def direct(): return scalar('SELECT count(*) FROM cti.stix_object_versions WHERE version_id=%s',(v,))
            def listed(): return scalar('SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(v,))
            def has(uid,org,code): return scalar('SELECT cti.v2_has_permission(%s,%s,%s)',(uid,org,code))
            def audit(rid,action,role): return scalar("SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_user_id=%s AND organization_id=%s AND actor_ref IS NOT NULL AND action=%s AND target_id=%s AND metadata->>'role'=%s",(rid,mu,a,action,str(nu),role))
            as_role(nr); check('rol yok okuma yok',read(),False); check('RLS yok',direct(),0); check('liste yok',listed(),False); denied('rolsuz atayamaz',q,args())
            as_role(vr); denied('viewer rol atayamaz',q,args()); as_role(lr); denied('analyst rol atayamaz',q,args()); as_role(ar); denied('org admin otomatik IAM degil',q,args()); as_role(br); denied('B yoneticisi A rol atayamaz',q,args()); as_role(mr); check('IAM manager otomatik STIX okuyamaz',read(),False)
            denied('self grant',q,args(uid=mu)); denied('yabanci kurum',q,args(org=b)); denied('uyelik yok',q,args(uid=wu)); denied('pasif kullanici',q,args(uid=du,role=analyst)); denied('suresi dolmus uye',q,args(uid=eu,role=analyst)); denied('olmayan kullanici',q,args(uid=-1)); denied('admin atama',q,args(role='CTI v2 Org Administrator')); denied('marking manager atama',q,args(role='CTI v2 Marking Manager')); denied('IAM manager atama',q,args(role=manager)); denied('bilinmeyen rol',q,args(role='missing')); denied('bos neden',q,args(reason=' ')); denied('null request',q,(*args()[:-1],None))
            denied('dogrudan role INSERT',"INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(%s,%s,1)",(nu,a)); denied('dogrudan role UPDATE','UPDATE cti.v2_org_user_roles SET role_id=1 WHERE user_id=%s',(nu,)); denied('dogrudan role DELETE','DELETE FROM cti.v2_org_user_roles WHERE user_id=%s',(nu,)); denied('dogrudan uyelik UPDATE','UPDATE cti.v2_org_memberships SET enabled=true WHERE user_id=%s',(eu,)); denied('dogrudan katalog UPDATE',"UPDATE cti.roles SET name='fake' WHERE name=%s",(viewer,)); denied('dogrudan grup rolu INSERT','INSERT INTO cti.v2_group_roles(group_id,role_id) VALUES(1,1)'); denied('dogrudan audit INSERT',"INSERT INTO cti.audit_logs(action) VALUES('fake')")
            # Catalog drift: even a whitelisted role name cannot carry an extra privileged code.
            admin(); c.execute('INSERT INTO cti.role_permissions(role_id,permission_id) SELECT r.id,p.id FROM cti.roles r CROSS JOIN cti.permissions p WHERE r.name=%s AND p.code=%s',(viewer,'tenant.role.assign.basic')); as_role(mr); denied('viewer kataloguna ek yetki sizmis',q,args()); admin(); c.execute('DELETE FROM cti.role_permissions rp USING cti.roles r,cti.permissions p WHERE rp.role_id=r.id AND rp.permission_id=p.id AND r.name=%s AND p.code=%s',(viewer,'tenant.role.assign.basic'))
            as_role(mr); rid=change(); denied('ayni rol ikinci kez',q,args()); admin(); check('viewer audit gercek aktor ve kurum',audit(rid,'iam.role.grant',viewer),1); check('A okuma RBAC',has(nu,a,'stix.object.read')); check('B uyelik var rol yok',has(nu,b,'stix.object.read'),False); check('yonetim yetkisi yok',has(nu,a,'stix.object.share'),False)
            as_role(nr); check('viewer okur',read()); check('viewer RLS',direct(),1); check('viewer liste',listed()); denied('viewer kendini analyst yapamaz',q,args(role=analyst)); as_role(mr); rid=change(role=analyst); admin(); check('analyst audit',audit(rid,'iam.role.grant',analyst),1); check('analyst source yetkisi',has(nu,a,'source.document.read')); check('analyst TAXII okuma',has(nu,a,'taxii.collection.read')); check('analyst publish yok',has(nu,a,'stix.object.publish'),False); check('analyst export onay yok',has(nu,a,'taxii.export.approve'),False)
            as_role(br); denied('B A rolunu kaldiramaz',rq,args()); as_role(ar); denied('normal admin rol kaldiramaz',rq,args()); as_role(mr); denied('admin rolunu kaldiramaz',rq,args(uid=au,role='CTI v2 Org Administrator')); denied('bos iptal nedeni',rq,args(reason='')); rid=change(rq,role=analyst); admin(); check('analyst iptal audit',audit(rid,'iam.role.revoke',analyst),1); check('source yetkisi kapandi',has(nu,a,'source.document.read'),False); as_role(nr); check('viewer kaldigi icin okur',read()); as_role(mr); rid=change(rq); admin(); check('viewer iptal audit',audit(rid,'iam.role.revoke',viewer),1); as_role(nr); check('son rol iptali okuma yok',read(),False); check('son rol iptali RLS yok',direct(),0); check('son rol iptali liste yok',listed(),False); as_role(mr); denied('ikinci iptal',rq,args()); change(rq,uid=du); admin(); check('pasif kullanicinin rolunu temizle',scalar('SELECT count(*) FROM cti.v2_org_user_roles WHERE user_id=%s AND organization_id=%s',(du,a)),0)
            # Direct role revocation is not a global deny: independently assigned group roles remain.
            gid=scalar('INSERT INTO cti.v2_groups(organization_id,name) VALUES(%s,%s) RETURNING id',(a,'fixture_'+suffix)); c.execute('INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(%s,%s,%s)',(gid,a,nu)); c.execute('INSERT INTO cti.v2_group_roles(group_id,role_id) SELECT %s,id FROM cti.roles WHERE name=%s',(gid,viewer)); as_role(mr); change(); change(rq); as_role(nr); check('bagimsiz grup rolu korunur',read()); admin(); c.execute('DELETE FROM cti.v2_group_users WHERE group_id=%s AND user_id=%s',(gid,nu)); as_role(nr); check('grup yolu da kalkinca erisim yok',read(),False)
            print('BASARILI:',count,'kontrol gecti; rollback uygulanacak.')
        finally:
            c.execute('ROLLBACK')
            admin()
        if count != 59:
            raise AssertionError(f"Expected 59 checks, got {count}")
        return []

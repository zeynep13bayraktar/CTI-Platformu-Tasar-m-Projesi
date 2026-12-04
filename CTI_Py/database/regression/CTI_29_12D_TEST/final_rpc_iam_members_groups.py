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
FILE = BASE / '29_5b_iam_members_groups_rpc_TEST.sql'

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
            viewer='CTI v2 Viewer'; analyst='CTI v2 Analyst'; orgadmin='CTI v2 Org Administrator'
            mu,mr=user('membership_a',home,a,'CTI v2 Membership Manager')
            gu,gr=user('group_a',home,a,'CTI v2 Group Manager')
            bu,br=user('group_b',b,b,'CTI v2 Group Manager')
            bm,bmr=user('membership_b',b,b,'CTI v2 Membership Manager')
            iu,ir=user('iam_a',a,a,'CTI v2 IAM Manager')
            au,ar=user('admin_a',a,a,orgadmin)
            vu,vr=user('viewer',a,a,viewer)
            tu,tr=user('target',b,b,viewer)
            du,dr=user('disabled',b,b,viewer)
            c.execute('UPDATE cti.users SET is_active=false WHERE id=%s',(du,))
            eu,er=user('expired',b,a,viewer)
            c.execute("UPDATE cti.v2_org_memberships SET expires_at=now()-interval '1 day' WHERE user_id=%s AND organization_id=%s",(eu,a))
            pu,pr=user('privileged',b,a,orgadmin)
            sid='attack-pattern--'+str(uuid.uuid4())
            data={'type':'attack-pattern','spec_version':'2.1','id':sid,'name':'IAM groups fixture','created':'2026-01-01T00:00:00Z','modified':'2026-01-01T00:00:00Z'}
            c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid,'attack-pattern'))
            v=scalar('INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid,'attack-pattern',Jsonb(data),'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z'))
            c.execute("INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility) VALUES(%s,%s,'private')",(v,a))
            # Restricted report fixture with a separate group, using the actual AM RPC.
            sid2='report--'+str(uuid.uuid4())
            report={'type':'report','spec_version':'2.1','id':sid2,'name':'Restricted fixture','created':'2026-01-01T00:00:00Z','modified':'2026-01-01T00:00:00Z','published':'2026-01-01T00:00:00Z','report_types':['threat-report'],'object_refs':[sid]}
            c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid2,'report'))
            rv=scalar('INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid2,'report',Jsonb(report),'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z'))
            c.execute("INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility) VALUES(%s,%s,'private')",(rv,a))
            mquery='SELECT cti.v2_manage_secondary_membership(%s,%s,%s,%s,%s,%s)'
            cquery='SELECT cti.v2_create_basic_group(%s,%s,%s,%s)'
            gquery='SELECT cti.v2_manage_basic_group(%s,%s,%s,%s,%s,%s,%s)'
            def ma(org=a,uid=tu,action='add',expires=None,reason='Fixture: reviewed membership'):
                return (org,uid,action,expires,reason,uuid.uuid4())
            def ca(org=a,name='basic_'+suffix,reason='Fixture: reviewed group'):
                return (org,name,reason,uuid.uuid4())
            def ga(group,action='add_user',uid=tu,role=None,org=a,reason='Fixture: reviewed group action'):
                return (org,group,action,uid,role,reason,uuid.uuid4())
            def runchange(q,x):
                c.execute(q,x); return x[-1]
            def audit(rid,actor,action,target):
                return scalar('SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_user_id=%s AND organization_id=%s AND actor_ref IS NOT NULL AND action=%s AND target_id=%s AND event_status=%s',(rid,actor,a,action,str(target),'success'))
            def read(version=v): return scalar('SELECT cti.v2_can_read_version(%s)',(version,))
            def direct(version=v): return scalar('SELECT count(*) FROM cti.stix_object_versions WHERE version_id=%s',(version,))
            def listed(version=v): return scalar('SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(version,))
            def has(uid,org,code): return scalar('SELECT cti.v2_has_permission(%s,%s,%s)',(uid,org,code))
            def member(uid,org): return scalar('SELECT cti.v2_has_membership(%s,%s)',(uid,org))
            def raw_group(org,name): return scalar('INSERT INTO cti.v2_groups(organization_id,name) VALUES(%s,%s) RETURNING id',(org,name+'_'+suffix))
            as_role(tr); check('B private goremez',read(),False); denied('viewer uyelik veremez',mquery,ma()); denied('viewer grup kuramaz',cquery,ca())
            as_role(ar); denied('org admin otomatik uyelik yoneticisi degil',mquery,ma()); denied('org admin otomatik grup yoneticisi degil',cquery,ca())
            as_role(ir); denied('IAM rol yoneticisi uyelik veremez',mquery,ma()); denied('IAM rol yoneticisi grup kuramaz',cquery,ca())
            as_role(bmr); denied('B yoneticisi A uyelik veremez',mquery,ma()); as_role(br); denied('B yoneticisi A grup kuramaz',cquery,ca())
            as_role(gr); denied('grup yoneticisi uyelik veremez',mquery,ma()); check('grup yoneticisi otomatik STIX okumaz',read(),False)
            as_role(mr); denied('uyelik yoneticisi grup kuramaz',cquery,ca()); check('uyelik yoneticisi otomatik STIX okumaz',read(),False)
            denied('self membership',mquery,ma(uid=mu)); denied('ana kurum uyelik silme',mquery,ma(uid=vu,action='remove')); denied('pasif kullanici',mquery,ma(uid=du)); denied('olmayan kullanici',mquery,ma(uid=-1)); denied('mevcut suresi dolmus uyelik yeniden etkinlesmez',mquery,ma(uid=eu)); denied('gecmis sure',mquery,ma(expires=datetime.now(timezone.utc)-timedelta(days=1))); denied('bos neden',mquery,ma(reason=' ')); denied('ayricalikli uye silinemez',mquery,ma(uid=pu,action='remove')); denied('dogrudan uyelik INSERT','INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(tu,a)); denied('dogrudan uyelik DELETE','DELETE FROM cti.v2_org_memberships WHERE user_id=%s AND organization_id=%s',(pu,a))
            rid=runchange(mquery,ma(expires=datetime.now(timezone.utc)+timedelta(days=5))); denied('ayni uyelik tekrar',mquery,ma()); admin(); check('uyelik audit aktor ve kurum',audit(rid,mu,'iam.membership.add',tu),1); check('ikincil uyelik var',member(tu,a)); check('yeni uyelik otomatik rol vermez',has(tu,a,'stix.object.read'),False); check('B bagimsiz rol korunur',has(tu,b,'stix.object.read'))
            as_role(tr); check('sadece uyelik private acmaz',read(),False); check('RLS yok',direct(),0); check('liste yok',listed(),False)
            as_role(gr); denied('bos grup adi',cquery,ca(name=' ')); denied('bos grup nedeni',cquery,ca(reason='')); denied('dogrudan grup INSERT','INSERT INTO cti.v2_groups(organization_id,name) VALUES(%s,%s)',(a,'bypass')); x=ca(); gid=scalar(cquery,x); denied('grup adi tekrar',cquery,ca()); admin(); check('grup olusturma audit',audit(x[-1],gu,'iam.group.create',gid),1); check('grup bos',scalar('SELECT count(*) FROM cti.v2_group_users WHERE group_id=%s',(gid,)),0); check('grup rolsuz',scalar('SELECT count(*) FROM cti.v2_group_roles WHERE group_id=%s',(gid,)),0)
            bg=raw_group(b,'foreign'); pg=raw_group(a,'privileged'); ag=raw_group(a,'restricted'); dg=raw_group(a,'disabled'); sg=raw_group(a,'self'); drift=raw_group(a,'drift')
            c.execute('UPDATE cti.v2_groups SET enabled=false WHERE id=%s',(dg,)); denied('privileged group assignment denied even DBA', 'INSERT INTO cti.v2_group_roles(group_id,role_id) SELECT %s,id FROM cti.roles WHERE name=%s',(pg,orgadmin)); c.execute('INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(%s,%s,%s)',(sg,a,gu))
            as_role(ar); review=scalar('SELECT cti.v2_get_group_review(%s)',(ag,)); c.execute('SELECT cti.v2_replace_authorized_members(%s,%s,%s,%s)',(rv,Jsonb([{'member_kind':'group','member_id':ag,'group_revision':review['group_revision']}]),'Fixture reviewed',uuid.uuid4()))
            as_role(gr); denied('yabanci grup',gquery,ga(bg)); denied('pasif grup',gquery,ga(dg)); denied('AM grubuna uye ekleme',gquery,ga(ag)); denied('AM grubuna rol ekleme',gquery,ga(ag,'grant_role',None,viewer)); denied('self grup uyeligi',gquery,ga(gid,uid=gu)); denied('self dolayli rol',gquery,ga(sg,'grant_role',None,viewer)); denied('gecersiz rol',gquery,ga(gid,'grant_role',None,orgadmin)); denied('IAM rol gruba atanamaz',gquery,ga(gid,'grant_role',None,'CTI v2 IAM Manager')); denied('grup yoneticisi rol atanamaz',gquery,ga(gid,'grant_role',None,'CTI v2 Group Manager')); denied('pasif uye',gquery,ga(gid,uid=du)); denied('suresi dolmus uye',gquery,ga(gid,uid=eu)); denied('olmayan uye',gquery,ga(gid,uid=-1)); denied('belirsiz parametre',gquery,ga(gid,role=viewer)); denied('dogrudan grup uye INSERT','INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(%s,%s,%s)',(gid,a,tu)); denied('dogrudan grup rol INSERT','INSERT INTO cti.v2_group_roles(group_id,role_id) VALUES(%s,1)',(gid,)); denied('dogrudan grup UPDATE','UPDATE cti.v2_groups SET enabled=false WHERE id=%s',(gid,)); denied('dogrudan audit INSERT',"INSERT INTO cti.audit_logs(action) VALUES('fake')"); denied('internal helper disariya kapali','SELECT cti.v2_is_basic_role(1)')
            # Reject catalog drift before delegation, even under a whitelisted name.
            admin(); c.execute('INSERT INTO cti.role_permissions(role_id,permission_id) SELECT r.id,p.id FROM cti.roles r CROSS JOIN cti.permissions p WHERE r.name=%s AND p.code=%s',(viewer,'tenant.role.assign.basic')); as_role(gr); denied('rol katalogu sizintisi',gquery,ga(drift,'grant_role',None,viewer)); admin(); c.execute('DELETE FROM cti.role_permissions rp USING cti.roles r,cti.permissions p WHERE rp.role_id=r.id AND rp.permission_id=p.id AND r.name=%s AND p.code=%s',(viewer,'tenant.role.assign.basic'))
            as_role(gr); rid=runchange(gquery,ga(gid)); denied('ikinci uye ekleme',gquery,ga(gid)); admin(); check('grup uyeligi audit',audit(rid,gu,'iam.group.add_user',gid),1); as_role(tr); check('rolsuz grup okumayi acmaz',read(),False); as_role(gr); rid=runchange(gquery,ga(gid,'grant_role',None,viewer)); denied('ikinci grup rolu',gquery,ga(gid,'grant_role',None,viewer)); admin(); check('grup rol audit',audit(rid,gu,'iam.group.grant_role',gid),1); check('grup role read',has(tu,a,'stix.object.read')); check('grup role admin yok',has(tu,a,'stix.object.share'),False)
            as_role(tr); check('grup ile okur',read()); check('grup RLS',direct(),1); check('grup liste',listed()); check('AM raporuna dolayli erisim yok',read(rv),False)
            as_role(gr); runchange(gquery,ga(gid,'grant_role',None,analyst)); admin(); check('analyst grup source',has(tu,a,'source.document.read')); as_role(gr); rid=runchange(gquery,ga(gid,'revoke_role',None,analyst)); admin(); check('grup rol iptal audit',audit(rid,gu,'iam.group.revoke_role',gid),1); check('source rolu iptal',has(tu,a,'source.document.read'),False)
            as_role(ir); c.execute('SELECT cti.v2_grant_basic_role(%s,%s,%s,%s,%s)',(a,tu,viewer,'Fixture direct role',uuid.uuid4())); as_role(gr); rid=runchange(gquery,ga(gid,'remove_user')); denied('ikinci grup uye iptal',gquery,ga(gid,'remove_user')); admin(); check('grup uye iptal audit',audit(rid,gu,'iam.group.remove_user',gid),1); as_role(tr); check('dogrudan rol korunur',read()); as_role(ir); c.execute('SELECT cti.v2_revoke_basic_role(%s,%s,%s,%s,%s)',(a,tu,viewer,'Fixture direct revoke',uuid.uuid4())); as_role(tr); check('son rol kalkinca okuma yok',read(),False); as_role(gr); runchange(gquery,ga(gid)); as_role(tr); check('grup yeniden okur',read())
            # Membership deletion cascades direct roles, group membership and marking clearance.
            as_role(ir); c.execute('SELECT cti.v2_grant_basic_role(%s,%s,%s,%s,%s)',(a,tu,viewer,'Fixture direct role',uuid.uuid4())); admin(); c.execute('INSERT INTO cti.v2_marking_clearances(user_id,organization_id,marking_ref) VALUES(%s,%s,%s)',(tu,a,'marking-definition--'+str(uuid.uuid4())))
            as_role(mr); rid=runchange(mquery,ma(action='remove')); denied('ikinci uyelik iptal',mquery,ma(action='remove')); admin(); check('uyelik iptal audit',audit(rid,mu,'iam.membership.remove',tu),1); check('uyelik kalkti',member(tu,a),False)
            for table in ['v2_org_user_roles','v2_group_users','v2_marking_clearances']:
                check('cascade '+table,scalar(sql.SQL('SELECT count(*) FROM cti.{} WHERE user_id=%s AND organization_id=%s').format(sql.Identifier(table)),(tu,a)),0)
            check('B rolu korunur',has(tu,b,'stix.object.read')); as_role(tr); check('uyelik iptal okuma yok',read(),False); check('uyelik iptal RLS yok',direct(),0); check('uyelik iptal liste yok',listed(),False)
            as_role(mr); runchange(mquery,ma()); admin(); check('yeniden uye rolsuz',has(tu,a,'stix.object.read'),False); as_role(tr); check('yeniden uyelik eski erisim acmaz',read(),False); as_role(mr); runchange(mquery,ma(uid=eu,action='remove')); admin(); check('suresi dolmus uyelik temizlendi',scalar('SELECT count(*) FROM cti.v2_org_memberships WHERE user_id=%s AND organization_id=%s',(eu,a)),0)
            print('BASARILI:',count,'kontrol gecti; rollback uygulanacak.')
        finally:
            c.execute('ROLLBACK')
            admin()
        if count != 91:
            raise AssertionError(f"Expected 91 checks, got {count}")
        return []

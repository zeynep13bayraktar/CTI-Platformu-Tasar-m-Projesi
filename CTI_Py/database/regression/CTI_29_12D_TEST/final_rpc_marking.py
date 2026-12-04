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
FILE = BASE / '29_4_marking_rpc_TEST.sql'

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
            def stix(label,mark=None,kind="attack-pattern",refs=None):
                sid=kind+'--'+str(uuid.uuid4())
                data={'type':kind,'spec_version':'2.1','id':sid,'name':label,'created':'2026-01-01T00:00:00Z','modified':'2026-01-01T00:00:00Z'}
                if kind=='report': data.update({'published':'2026-01-01T00:00:00Z','report_types':['threat-report'],'object_refs':refs or []})
                if mark: data['object_marking_refs']=mark if isinstance(mark,list) else [mark]
                c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid,kind))
                vid=scalar('INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid,kind,Jsonb(data),'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z'))
                c.execute('INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility) VALUES(%s,%s,%s)',(vid,a,'private'))
                return vid
            mu,mr=user('mark_manager_a',home,a,'CTI v2 Marking Manager')
            mb,mbr=user('mark_manager_b',b,b,'CTI v2 Marking Manager')
            vu,vr=user('viewer_a',a,a,'CTI v2 Viewer')
            wu,wr=user('viewer_b',b,b,'CTI v2 Viewer')
            nu,nr=user('no_read',a,a,'CTI v2 Viewer')
            c.execute('DELETE FROM cti.v2_org_user_roles WHERE user_id=%s',(nu,))
            du,dr=user('disabled_a',a,a,'CTI v2 Viewer')
            c.execute('UPDATE cti.users SET is_active=false WHERE id=%s',(du,))
            eu,er=user('expired_a',a,a,'CTI v2 Viewer')
            c.execute("UPDATE cti.v2_org_memberships SET expires_at=now()-interval '1 day' WHERE user_id=%s AND organization_id=%s",(eu,a))
            def rule(label,review=True):
                ref='marking-definition--'+str(uuid.uuid4())
                c.execute('INSERT INTO cti.marking_share_rules(marking_ref,marking_kind,tlp_label,cross_org_allowed,reviewed_by_user_id,reviewed_at) VALUES(%s,%s,%s,false,%s,CASE WHEN %s THEN now() ELSE NULL END)',(ref,'tlp',label,au if review else None,review))
                return ref
            amber=rule('TLP:AMBER'); strict=rule('TLP:AMBER+STRICT'); red=rule('TLP:RED'); clear=rule('TLP:CLEAR'); green=rule('TLP:GREEN'); unreviewed=rule('TLP:AMBER',False)
            unknown='marking-definition--'+str(uuid.uuid4())
            v=stix('amber',amber); both=stix('two marks',[amber,strict]); cl=stix('clear',clear); unk=stix('unknown',unknown); plain=stix('unmarked'); rd=stix('red',red)
            q='SELECT cti.v2_grant_marking_clearance(%s,%s,%s,%s,%s,%s)'
            rq='SELECT cti.v2_revoke_marking_clearance(%s,%s,%s,%s,%s)'
            def future(days=1): return datetime.now(timezone.utc)+timedelta(days=days)
            def args(org=a,uid=vu,ref=amber,exp='default',review='Fixture: need-to-know and source recipient reviewed'):
                return (org,uid,ref,future() if exp=='default' else exp,review,uuid.uuid4())
            def grant(**kwargs):
                data=args(**kwargs); c.execute(q,data); return data[-1]
            def revoke(org=a,uid=vu,ref=amber,reason='Fixture: revoke'):
                rid=uuid.uuid4(); c.execute(rq,(org,uid,ref,reason,rid)); return rid
            def read(vid=v): return scalar('SELECT cti.v2_can_read_version(%s)',(vid,))
            def direct(vid=v): return scalar('SELECT count(*) FROM cti.stix_object_versions WHERE version_id=%s',(vid,))
            def listed(vid=v): return scalar('SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(vid,))
            as_role(vr); check('private AMBER clearance yok',read(),False); check('RLS clearance yok',direct(),0); check('listede yok',listed(),False); check('CLEAR ek izin gerektirmez',read(cl)); check('isaretsiz okur',read(plain)); denied('viewer clearance veremez',q,args())
            as_role(lr); denied('analyst clearance veremez',q,args()); as_role(ar); denied('org admin otomatik yetkili degil',q,args()); check('org admin AMBER otomatik okuyamaz',read(),False)
            as_role(mbr); denied('baska kurum yoneticisi A izni veremez',q,args())
            as_role(mr); check('marking manager otomatik STIX okuyamaz',read(plain),False)
            admin(); c.execute("INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name='CTI v2 Viewer'",(mu,a)); as_role(mr); check('manager ek RBAC ile isaretsiz okur',read(plain)); denied('self grant RBAC olsa da',q,args(uid=mu)); denied('uyeligi olmayan kullanici',q,args(uid=wu)); denied('yabanci kurum kapsaminda grant',q,args(org=b,uid=wu)); denied('RBAC yok',q,args(uid=nu)); denied('pasif kullanici',q,args(uid=du)); denied('uyelik suresi dolmus',q,args(uid=eu)); denied('bilinmeyen marking',q,args(ref=unknown)); denied('incelemesiz marking',q,args(ref=unreviewed)); denied('RED bu akista kapsam disi',q,args(ref=red)); denied('GREEN bu akista kapsam disi',q,args(ref=green)); denied('CLEAR icin clearance verilmez',q,args(ref=clear)); denied('bos kanit',q,args(review=' ')); denied('sure zorunlu',q,args(exp=None)); denied('gecmis sure',q,args(exp=future(-1))); denied('30 gun ustu',q,args(exp=future(31)))
            denied('dogrudan clearance INSERT','INSERT INTO cti.v2_marking_clearances(user_id,organization_id,marking_ref,expires_at) VALUES(%s,%s,%s,%s)',(vu,a,amber,future())); denied('dogrudan marking UPDATE','UPDATE cti.marking_share_rules SET cross_org_allowed=true WHERE marking_ref=%s',(amber,))
            rid=grant(); admin(); check('clearance audit gercek aktor ve islem kurumu',scalar("SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_user_id=%s AND organization_id=%s AND actor_ref IS NOT NULL AND action='marking.clearance.grant' AND target_id=%s AND metadata->>'marking_ref'=%s",(rid,mu,a,str(vu),amber)),1)
            as_role(vr); check('AMBER clearance sonrasi okur',read()); check('RLS okur',direct(),1); check('liste okur',listed()); check('ikinci marking eksik',read(both),False); check('bilinmeyen marking acilmadi',read(unk),False); check('RED acilmadi',read(rd),False)
            denied('dogrudan clearance UPDATE','UPDATE cti.v2_marking_clearances SET expires_at=%s WHERE user_id=%s',(future(2),vu)); denied('dogrudan clearance DELETE','DELETE FROM cti.v2_marking_clearances WHERE user_id=%s',(vu,)); denied('dogrudan audit INSERT',"INSERT INTO cti.audit_logs(action) VALUES('fake')")
            as_role(mr); grant(ref=strict); as_role(vr); check('iki marking de izinli',read(both)); as_role(mr); grant(exp=future(2)); admin(); check('sure guncellendi',scalar('SELECT expires_at>now()+interval \'1 day\' FROM cti.v2_marking_clearances WHERE user_id=%s AND organization_id=%s AND marking_ref=%s',(vu,a,amber)))
            # Even a valid B marking clearance cannot bypass organization scope/cross-org policy.
            as_role(mbr); grant(org=b,uid=wu); as_role(wr); check('B clearance private acmaz',read(),False); admin(); c.execute("UPDATE cti.object_access_policies SET visibility='shared' WHERE version_id=%s",(v,)); c.execute('INSERT INTO cti.organization_object_grants(version_id,organization_id,can_read) VALUES(%s,%s,true)',(v,b)); as_role(wr); check('B grant ve clearance cross-org marking asamaz',read(),False); check('B RLS cross-org engeli',direct(),0)
            as_role(mbr); denied('B A clearance iptal edemez',rq,(a,vu,amber,'Fixture',uuid.uuid4())); as_role(ar); denied('org admin clearance iptal edemez',rq,(a,vu,amber,'Fixture',uuid.uuid4())); as_role(mr); denied('bos iptal nedeni',rq,(a,vu,amber,' ',uuid.uuid4())); rid=revoke(ref=strict); as_role(vr); check('tek marking iptali iki markingli nesneyi kapatir',read(both),False); check('diger clearance korunur',read()); admin(); check('iptal audit',scalar("SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_user_id=%s AND organization_id=%s AND action='marking.clearance.revoke' AND metadata->>'marking_ref'=%s",(rid,mu,a,strict)),1)
            admin(); c.execute("UPDATE cti.v2_marking_clearances SET expires_at=now()-interval '1 day' WHERE user_id=%s AND organization_id=%s AND marking_ref=%s",(vu,a,amber)); as_role(vr); check('sure doldu okuma yok',read(),False); check('sure doldu RLS yok',direct(),0); check('sure doldu liste yok',listed(),False)
            as_role(mr); grant(); as_role(vr); check('yenileme sonrasi okur',read()); as_role(mr); revoke(); as_role(vr); check('iptal sonrasi okuma yok',read(),False); check('iptal sonrasi RLS yok',direct(),0); check('iptal sonrasi liste yok',listed(),False)
            as_role(mr); denied('ikinci iptal',rq,(a,vu,amber,'Fixture',uuid.uuid4())); grant(); admin(); c.execute('UPDATE cti.users SET is_active=false WHERE id=%s',(vu,)); as_role(vr); check('pasif kullanici clearance olsa da okuyamaz',read(),False); as_role(mr); revoke(); admin(); check('pasif kullanici clearance temizlendi',scalar('SELECT count(*) FROM cti.v2_marking_clearances WHERE user_id=%s AND organization_id=%s AND marking_ref=%s',(vu,a,amber)),0)
            check('marking kural degismedi',scalar('SELECT cross_org_allowed FROM cti.marking_share_rules WHERE marking_ref=%s',(amber,)),False)
            print('BASARILI:',count,'kontrol gecti; rollback uygulanacak.')
        finally:
            c.execute('ROLLBACK')
            admin()
        if count != 62:
            raise AssertionError(f"Expected 62 checks, got {count}")
        return []

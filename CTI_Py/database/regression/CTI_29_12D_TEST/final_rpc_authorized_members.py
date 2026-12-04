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
FILE = BASE / '29_3_authorized_members_rpc_TEST.sql'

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
                if mark: data['object_marking_refs']=[mark]
                c.execute('INSERT INTO cti.stix_objects(stix_id,object_type) VALUES(%s,%s)',(sid,kind))
                vid=scalar('INSERT INTO cti.stix_object_versions(stix_id,object_type,payload,stix_created,stix_modified) VALUES(%s,%s,%s,%s,%s) RETURNING version_id',(sid,kind,Jsonb(data),'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z'))
                c.execute('INSERT INTO cti.object_access_policies(version_id,owner_organization_id,visibility) VALUES(%s,%s,%s)',(vid,a,'private'))
                return vid
            vu,vr=user('viewer_b',b,b,'CTI v2 Viewer')
            wu,wr=user('viewer_b2',b,b,'CTI v2 Viewer')
            lu,lr2=user('viewer_a',a,a,'CTI v2 Viewer')
            nu,nr=user('no_permission',b,b,'CTI v2 Viewer')
            c.execute('DELETE FROM cti.v2_org_user_roles WHERE user_id=%s',(nu,))
            du,dr=user('disabled',b,b,'CTI v2 Viewer')
            c.execute('UPDATE cti.users SET is_active=false WHERE id=%s',(du,))
            g=scalar('INSERT INTO cti.v2_groups(organization_id,name) VALUES(%s,%s) RETURNING id',(b,'group_'+suffix))
            dg=scalar('INSERT INTO cti.v2_groups(organization_id,name,enabled) VALUES(%s,%s,false) RETURNING id',(b,'disabled_'+suffix))
            c.execute('INSERT INTO cti.v2_group_users(group_id,organization_id,user_id) VALUES(%s,%s,%s)',(g,b,vu))
            linked=stix('linked private')
            linked_sid=scalar('SELECT stix_id FROM cti.stix_object_versions WHERE version_id=%s',(linked,))
            v=stix('restricted report',kind='report',refs=[linked_sid]); marked=stix('unknown','marking-definition--'+str(uuid.uuid4()),'report',[linked_sid]); embargo=stix('embargo',kind='report',refs=[linked_sid]); shared=stix('shared',kind='report',refs=[linked_sid]); common=stix('common',kind='report',refs=[linked_sid]); external=stix('external',kind='report',refs=[linked_sid])
            c.execute("UPDATE cti.object_access_policies SET embargo_until=now()+interval '1 day' WHERE version_id=%s",(embargo,))
            c.execute("UPDATE cti.object_access_policies SET visibility='shared' WHERE version_id=%s",(shared,))
            c.execute('INSERT INTO cti.organization_object_grants(version_id,organization_id,can_read) VALUES(%s,%s,true)',(shared,b))
            c.execute("UPDATE cti.object_access_policies SET visibility='public' WHERE version_id=%s",(common,))
            c.execute('UPDATE cti.object_access_policies SET redistribution_allowed=true WHERE version_id=%s',(external,))
            other_report=stix('second report',kind='report',refs=[linked_sid])
            q='SELECT cti.v2_replace_authorized_members(%s,%s,%s,%s)'
            disabled_revision=str(scalar('SELECT v2_review_revision FROM cti.v2_groups WHERE id=%s',(dg,)))
            def member(kind,id,expires=None):
                item={'member_kind':kind,'member_id':id,'expires_at':expires}
                if kind=='group' and id==dg: item['group_revision']=disabled_revision
                return item
            def args(members,vid=v,review='Fixture: reviewed recipient scope'):
                return (vid,Jsonb(members),review,uuid.uuid4())
            def read(vid=v): return scalar('SELECT cti.v2_can_read_version(%s)',(vid,))
            def direct(vid=v): return scalar('SELECT count(*) FROM cti.stix_object_versions WHERE version_id=%s',(vid,))
            def listed(vid=v): return scalar('SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(vid,))
            def replace(members):
                a0=args(members); c.execute(q,a0); return a0[-1]
            a_member=member('user',au); b_member=member('user',vu)
            as_role(br); check('B private goremez',read(),False); denied('B sahip olmayan admin',q,args([b_member]))
            as_role(lr); denied('A analyst liste yonetemez',q,args([b_member]))
            as_role(ar); check('A admin baslangicta okur',read()); denied('desteklenmeyen nesne tipi',q,args([b_member],linked)); denied('bilinmeyen marking',q,args([b_member],marked)); denied('ambargo',q,args([b_member],embargo)); denied('mevcut grant',q,args([b_member],shared)); denied('public nesne',q,args([b_member],common)); denied('dis dagitim',q,args([b_member],external)); denied('bos inceleme',q,args([b_member],review=' ')); denied('gecersiz tip',q,args([member('role',vu)])); denied('olmayan kullanici',q,args([member('user',9223372036854775807)])); denied('pasif kullanici',q,args([member('user',du)])); denied('pasif grup',q,args([member('group',dg)])); denied('tekrarli uye',q,args([b_member,b_member])); denied('gecmis sure',q,args([member('user',vu,'2020-01-01T00:00:00Z')])); denied('gecersiz sure',q,args([member('user',vu,'nonsense')])); denied('array degil',q,args({'members':[]})); denied('sahte aktor alani',q,args([dict(b_member,granted_by=au)]))
            denied('dogrudan restriction INSERT','INSERT INTO cti.v2_object_restrictions(version_id,changed_by) VALUES(%s,%s)',(v,au))
            rid=replace([a_member,b_member,member('user',nu)]); check('AM RPC tamamlandi',True)
            denied('dogrudan member INSERT',"INSERT INTO cti.v2_authorized_members(version_id,member_kind,member_id,granted_by) VALUES(%s,'user',%s,%s)",(v,wu,au))
            denied('dogrudan restriction UPDATE','UPDATE cti.v2_object_restrictions SET enabled=false WHERE version_id=%s',(v,)); denied('dogrudan member DELETE','DELETE FROM cti.v2_authorized_members WHERE version_id=%s',(v,))
            denied('AM grant bypass','SELECT cti.v2_grant_org_read(%s,%s,%s,%s,%s)',(v,b,None,'Fixture',uuid.uuid4())); denied('AM common bypass','SELECT cti.v2_publish_common(%s,%s,%s,%s,%s)',(v,'source','license','marking',uuid.uuid4()))
            admin(); check('audit aktor ve islem kurumu',scalar("SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_user_id=%s AND organization_id=%s AND action='stix.object.members.replace' AND actor_ref IS NOT NULL AND jsonb_array_length(metadata->'new_members')=3",(rid,au,a)),1)
            as_role(ar); check('A listeli admin okur',read()); as_role(lr2); check('A listede olmayan viewer goremez',read(),False); check('A listede olmayan RLS',direct(),0)
            as_role(vr); check('B listeli kisi okur',read()); check('B listeli RLS',direct(),1); check('B listeli liste',listed()); check('bagli private nesne acilmadi',read(linked),False); check('bagli private RLS',direct(linked),0)
            as_role(wr); check('B listede olmayan kisi goremez',read(),False); as_role(nr); check('listede olsa da RBAC yok',read(),False)
            as_role(ar); denied('gecersiz yeni liste atomik reddedildi',q,args([member('user',wu),member('group',dg)])); as_role(vr); check('eski liste korundu',read()); as_role(wr); check('yarim ekleme olmadi',read(),False)
            as_role(br); review=scalar('SELECT cti.v2_get_group_review(%s)',(g,)); as_role(ar)
            entry=dict(member('group',g),group_revision=review['group_revision'])
            denied('yabanci grup yalniz UUID ile acilmaz',q,args([entry]))
            reqq='SELECT cti.v2_request_foreign_group(%s,%s,%s,%s,%s)'
            decq='SELECT cti.v2_decide_foreign_group(%s,%s,%s,%s,%s)'
            statq='SELECT cti.v2_foreign_group_status(%s)'
            exp=datetime.now(timezone.utc)+timedelta(days=1)
            consent=scalar(reqq,(v,g,exp,'Synthetic invitation',uuid.uuid4()))
            entry['foreign_consent_id']=str(consent)
            check('talep beklemede',scalar(statq,(consent,))['status'],'pending')
            denied('bekleyen onay ile AM acilmaz',q,args([entry]))
            denied('kaynak kendi talebini onaylayamaz',decq,(consent,'approve',review['group_revision'],'review',uuid.uuid4()))
            as_role(vr); denied('viewer onaylayamaz',decq,(consent,'approve',review['group_revision'],'review',uuid.uuid4())); denied('viewer onay kaydi okuyamaz',statq,(consent,)); denied('viewer tablo okuyamaz','SELECT * FROM cti.v2_foreign_group_consents')
            as_role(br); denied('yanlis revision reddi',decq,(consent,'approve',uuid.uuid4(),'review',uuid.uuid4()))
            c.execute(decq,(consent,'approve',review['group_revision'],'review',uuid.uuid4()))
            check('alici onay kaydi',scalar(statq,(consent,))['status'],'approved')
            as_role(ar); denied('onay baska nesne icin kullanilamaz',q,args([entry],other_report)); replace([entry]);
            as_role(vr); check('grup uyesi okur',read()); as_role(wr); check('grup disi goremez',read(),False); as_role(ar); check('yonetici listede degilse okuyamaz',read(),False)
            as_role(br); c.execute(decq,(consent,'revoke',None,'withdraw',uuid.uuid4()))
            as_role(vr); check('alici iptali predicate',read(),False); check('alici iptali RLS',direct(),0); check('alici iptali liste',listed(),False)
            as_role(ar); denied('iptal onayi tekrar kullanilamaz',q,args([entry])); consent2=scalar(reqq,(v,g,exp,'new invitation',uuid.uuid4()))
            as_role(br); c.execute(decq,(consent2,'approve',review['group_revision'],'new review',uuid.uuid4()))
            as_role(vr); check('yeni onay eski AM kaydini canlandirmaz',read(),False)
            as_role(ar); entry['foreign_consent_id']=str(consent2); replace([entry]); as_role(vr); check('yeni AM kaydi erisimi acar',read())
            admin(); c.execute('UPDATE cti.v2_groups SET enabled=false WHERE id=%s',(g,)); as_role(vr); check('pasif grup erisimi kapandi',read(),False)
            admin(); c.execute('UPDATE cti.v2_groups SET enabled=true WHERE id=%s',(g,)); as_role(ar); replace([member('organization',b)]); as_role(vr); check('kurum AM okur',read()); as_role(wr); check('ikinci kurum uyesi okur',read()); as_role(nr); check('kurum AM RBAC yok',read(),False)
            as_role(ar); replace([member('user',vu,(datetime.now(timezone.utc)+timedelta(days=1)).isoformat())]); as_role(vr); check('sureli AM okur',read()); admin(); c.execute("UPDATE cti.v2_authorized_members SET granted_at=now()-interval '2 days',expires_at=now()-interval '1 day' WHERE version_id=%s",(v,)); as_role(vr); check('sure doldu erisim yok',read(),False)
            as_role(ar); rid=replace([]); as_role(vr); check('bos liste B erisim yok',read(),False); check('bos liste RLS yok',direct(),0); check('bos liste liste yok',listed(),False); as_role(ar); check('bos liste A da erisim yok',read(),False)
            admin(); check('restriction etkin kaldi',scalar('SELECT enabled FROM cti.v2_object_restrictions WHERE version_id=%s',(v,))); check('uye listesi bos',scalar('SELECT count(*) FROM cti.v2_authorized_members WHERE version_id=%s',(v,)),0); check('iptal audit',scalar("SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_user_id=%s AND organization_id=%s AND jsonb_array_length(metadata->'new_members')=0",(rid,au,a)),1)
            as_role(ar); replace([a_member]); check('yonetici kontrollu yeniden ekleme',read()); admin()
            print('BASARILI:',count,'kontrol gecti; rollback uygulanacak.')
        finally:
            c.execute('ROLLBACK')
            admin()
        if count != 75:
            raise AssertionError(f"Expected 75 checks, got {count}")
        return []

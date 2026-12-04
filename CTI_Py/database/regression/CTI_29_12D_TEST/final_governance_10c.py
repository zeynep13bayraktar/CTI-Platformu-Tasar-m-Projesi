"""Synthetic-only test of removal of the untracked assignment compatibility path."""
from datetime import datetime, timedelta, timezone
import uuid
import psycopg
from psycopg import sql
import cti_v2_concurrency_test as h


def tests(connect,c,fx):
    a,b,au,ar,au2,ar2,br,col,vs=fx
    passed=0; findings=[]
    def check(label,actual,expected=True):
        nonlocal passed
        if actual==expected:
            passed+=1; print('OK:',label,flush=True)
        else:
            findings.append(label); print('BULGU:',label,'beklenen:',expected,'gelen:',actual,flush=True)
    def role(name): return h.scalar(c,'SELECT id FROM cti.roles WHERE name=%s',('CTI v2 '+name,))
    def has(uid,org,code): return h.scalar(c,'SELECT cti.v2_has_permission(%s,%s,%s)',(uid,org,code))
    def actor(dbrole):
        x=connect(h.DB); x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(dbrole))); return x
    def deny(x,q,args=(),state='42501'):
        try:
            with x.transaction(): x.execute(q,args)
        except psycopg.Error as e: return e.sqlstate==state
        return False
    def user(name,org):
        uid=h.scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(org,name+'@example.invalid','test:2910c:'+name))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,org))
        dbrole='cti_2910c_'+name
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(dbrole)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(dbrole)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(dbrole,uid))
        return uid,dbrole
    def aud(rid): return h.scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(rid,))
    admin=role('Org Administrator'); viewer=role('Viewer')
    bu=h.scalar(c,'SELECT user_id FROM cti.v2_db_actor_bindings WHERE db_role=%s',(br,))
    code='stix.object.members.manage'
    print('=== 29.10C: STRICT BASELINE / SYNTHETIC ONLY ===',flush=True)
    check('viewer initial read',has(bu,b,'stix.object.read'))
    baseline=2
    check('quarantine count for this organization',h.scalar(c,'SELECT count(*) FROM cti.v2_privileged_baseline_quarantine WHERE organization_id=%s',(a,)),baseline)
    check('first old assignment archived',h.scalar(c,'SELECT count(*) FROM cti.v2_privileged_baseline_quarantine WHERE user_id=%s AND organization_id=%s AND role_id=%s',(au,a,admin)),1)
    check('second old assignment archived',h.scalar(c,'SELECT count(*) FROM cti.v2_privileged_baseline_quarantine WHERE user_id=%s AND organization_id=%s AND role_id=%s',(au2,a,admin)),1)
    check('no untracked privileged active rows',h.scalar(c,'SELECT count(*) FROM cti.v2_org_user_roles ur JOIN cti.roles r ON r.id=ur.role_id WHERE ur.v2_privileged_request_id IS NULL AND cti.v2_privileged_expected(r.name) IS NOT NULL'),0)
    check('old first admin denied',has(au,a,code),False)
    check('old second admin denied',has(au2,a,code),False)
    check('viewer unaffected',has(bu,b,'stix.object.read'))
    check('untracked insert rejected even postgres normal DML',deny(c,'INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(%s,%s,%s)',(au,a,admin)))
    check('untracked update from viewer rejected',deny(c,'UPDATE cti.v2_org_user_roles SET role_id=%s WHERE user_id=%s AND organization_id=%s AND role_id=%s',(admin,bu,b,viewer)))
    with actor(ar) as old:
        check('former admin cannot read quarantine',deny(old,'SELECT * FROM cti.v2_privileged_baseline_quarantine'))
        check('former admin cannot write quarantine',deny(old,'DELETE FROM cti.v2_privileged_baseline_quarantine'))
        check('former admin cannot insert assignment',deny(old,'INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(%s,%s,%s)',(au,a,admin)))
    # Explicit fixture only: this is not production operator provisioning.
    with c.transaction():
        req_u,req_r=user('requester',a); app_u,app_r=user('approver',a)
        c.execute("INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke,valid_from,valid_until) VALUES(%s,%s,true,false,false,now(),now()+interval '1 day'),(%s,%s,false,true,true,now(),now()+interval '1 day')",(req_u,a,app_u,a))
    req='SELECT cti.v2_request_privileged_role(%s,%s,%s,%s,%s,%s)'
    dec='SELECT cti.v2_decide_privileged_role(%s,%s,%s,%s)'
    with actor(req_r) as x,actor(app_r) as y:
        rid=uuid.uuid4(); q=h.scalar(x,req,(a,au,admin,datetime.now(timezone.utc)+timedelta(minutes=15),'Synthetic fresh review',rid))
        check('fresh request audit',aud(rid),1)
        check('pending request still denies access',has(au,a,code),False)
        aid=uuid.uuid4(); y.execute(dec,(q,'approve','Synthetic independent approval',aid))
        check('fresh approval audit',aud(aid),1)
        check('fresh approval restores only target',has(au,a,code))
        check('other former admin remains denied',has(au2,a,code),False)
        check('fresh assignment is tracked',h.scalar(c,'SELECT v2_privileged_request_id FROM cti.v2_org_user_roles WHERE user_id=%s AND organization_id=%s AND role_id=%s',(au,a,admin)),q)
        check('old archival evidence remains',h.scalar(c,'SELECT count(*) FROM cti.v2_privileged_baseline_quarantine WHERE organization_id=%s',(a,)),baseline)
        rv=uuid.uuid4(); y.execute(dec,(q,'revoke','Synthetic revoke',rv))
        check('revocation audit',aud(rv),1)
        check('revocation closes new assignment',has(au,a,code),False)
        check('revocation does not restore baseline',h.scalar(c,'SELECT count(*) FROM cti.v2_org_user_roles WHERE user_id=%s AND organization_id=%s AND role_id=%s',(au,a,admin)),0)
    print('29.10C:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: final quarantine checks; original migration transition tested separately in 29.10C.',flush=True)
    return findings


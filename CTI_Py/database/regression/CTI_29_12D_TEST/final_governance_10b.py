"""Defensive synthetic test. No live role provisioning."""
from datetime import datetime, timedelta, timezone
import time, uuid
import psycopg
from psycopg import sql
import cti_v2_concurrency_test as h


def tests(connect,c,fx):
    a,b,au,ar,au2,ar2,br,col,vs=fx
    passed=0; findings=[]
    def check(label,actual,expected=True):
        nonlocal passed
        if actual==expected: passed+=1; print('OK:',label,flush=True)
        else: findings.append(label); print('BULGU:',label,'beklenen:',expected,'gelen:',actual,flush=True)
    def role(name): return h.scalar(c,'SELECT id FROM cti.roles WHERE name=%s',('CTI v2 '+name,))
    def user(name,org):
        uid=h.scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(org,name+'@example.invalid','test:2910b:'+name))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,org))
        dbrole='cti_2910b_'+name
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(dbrole)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(dbrole)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(dbrole,uid))
        return uid,dbrole
    def authority(uid,org,req,app,rev):
        c.execute("INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke,valid_from,valid_until) VALUES(%s,%s,%s,%s,%s,clock_timestamp(),clock_timestamp()+interval '1 day')",(uid,org,req,app,rev))
    def actor(dbrole):
        x=connect(h.DB); x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(dbrole))); return x
    def deny(x,q,args=(),state='42501'):
        try:
            with x.transaction(): x.execute(q,args)
        except psycopg.Error as e: return e.sqlstate==state
        return False
    def has(uid,org,code): return h.scalar(c,'SELECT cti.v2_has_permission(%s,%s,%s)',(uid,org,code))
    def aud(rid): return h.scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(rid,))
    def status(qid): return h.scalar(c,'SELECT status FROM cti.v2_privileged_requests WHERE id=%s',(qid,))
    def request_args(uid=0,rid=0,org=a,seconds=1800): return (org,uid,rid,datetime.now(timezone.utc)+timedelta(seconds=seconds),'Synthetic review',uuid.uuid4())
    req='SELECT cti.v2_request_privileged_role(%s,%s,%s,%s,%s,%s)'
    dec='SELECT cti.v2_decide_privileged_role(%s,%s,%s,%s)'
    def decide_args(qid,action='approve'): return (qid,action,'Synthetic independent decision',uuid.uuid4())
    iam=role('IAM Manager'); group=role('Group Manager'); marking=role('Marking Manager'); viewer=role('Viewer')
    with c.transaction():
        req_u,req_r=user('requester',a); app_u,app_r=user('approver',a); target_u,target_r=user('target',a); foreign_u,foreign_r=user('foreign',b); other_u,other_r=user('other',a)
        authority(req_u,a,True,True,False); authority(app_u,a,False,True,True); authority(target_u,a,True,True,False); authority(foreign_u,b,True,True,True)
        # A second binding for the same human must not count as independent approval.
        alias='cti_2910b_requester_alias'; c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(alias))); c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(alias))); c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(alias,req_u))
    print('=== 29.10B: PRIVILEGED ROLE REQUEST / APPROVAL / REVOCATION ===',flush=True)
    with actor(req_r) as x, actor(app_r) as y, actor(target_r) as z, actor(foreign_r) as f, actor(ar) as admin, actor(alias) as alias_x:
        check('ordinary org admin cannot request',deny(admin,req,request_args(target_u,iam)))
        check('foreign authority cannot request in A',deny(f,req,request_args(target_u,iam)))
        check('requester cannot target self',deny(x,req,request_args(req_u,iam)))
        check('target outside organization denied',deny(x,req,request_args(foreign_u,iam)))
        check('basic role not delegable here',deny(x,req,request_args(target_u,viewer)))
        check('expired request denied',deny(x,req,request_args(target_u,iam,seconds=-10)))
        check('excessive duration denied',deny(x,req,request_args(target_u,iam,seconds=31*86400)))
        check('direct request table read denied',deny(x,'SELECT * FROM cti.v2_privileged_requests'))
        check('direct authority write denied',deny(x,'UPDATE cti.v2_privileged_authorities SET can_revoke=true'))
        check('direct assignment denied',deny(x,'INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) VALUES(%s,%s,%s)',(target_u,a,iam)))
        args=request_args(target_u,iam); q=h.scalar(x,req,args)
        check('request audit',aud(args[-1]),1); check('request pending',status(q),'pending')
        check('pending does not grant',has(target_u,a,'tenant.role.assign.basic'),False)
        check('approver can inspect exact request',h.scalar(y,'SELECT cti.v2_review_privileged_request(%s)',(q,))['target_user'],target_u)
        check('foreign review denied',deny(f,'SELECT cti.v2_review_privileged_request(%s)',(q,)))
        check('ordinary administrator review denied',deny(admin,'SELECT cti.v2_review_privileged_request(%s)',(q,)))
        check('duplicate pending denied',deny(x,req,request_args(target_u,iam)))
        bad=decide_args(q); check('same requester cannot approve',deny(x,dec,bad)); check('rejected self approval no success audit',aud(bad[-1]),0)
        check('same human different DB binding denied',deny(alias_x,dec,decide_args(q)))
        check('target cannot approve',deny(z,dec,decide_args(q)))
        check('other organization cannot approve',deny(f,dec,decide_args(q)))
        good=decide_args(q); y.execute(dec,good)
        check('approval audit',aud(good[-1]),1); check('approved state',status(q),'approved'); check('effective role',has(target_u,a,'tenant.role.assign.basic'))
        check('no unrelated privilege',has(target_u,a,'marking.clearance.manage'),False)
        check('replay approval denied',deny(y,dec,decide_args(q)))
        check('requester lacks revoke authority',deny(x,dec,decide_args(q,'revoke')))
        rv=decide_args(q,'revoke'); y.execute(dec,rv)
        check('revocation audit',aud(rv[-1]),1); check('revocation closes permission',has(target_u,a,'tenant.role.assign.basic'),False); check('revoked request cannot reapprove',deny(y,dec,decide_args(q)))
        # pending identity changes must not be resurrected
        q2=h.scalar(x,req,request_args(target_u,group)); c.execute('UPDATE cti.users SET is_active=false WHERE id=%s',(target_u,)); c.execute('UPDATE cti.users SET is_active=true WHERE id=%s',(target_u,))
        check('identity transition invalidates pending',status(q2),'invalidated'); check('stale identity request denied',deny(y,dec,decide_args(q2)))
        q3=h.scalar(x,req,request_args(target_u,group)); c.execute('DELETE FROM cti.v2_org_memberships WHERE user_id=%s AND organization_id=%s',(target_u,a)); c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(target_u,a))
        check('membership recreation invalidates pending',status(q3),'invalidated'); check('stale membership request denied',deny(y,dec,decide_args(q3)))
        q4=h.scalar(x,req,request_args(target_u,group)); y.execute(dec,decide_args(q4)); check('fresh approval works',has(target_u,a,'tenant.group.manage.basic'))
        perm=h.scalar(c,'SELECT permission_id FROM cti.role_permissions WHERE role_id=%s',(group,)); c.execute('DELETE FROM cti.role_permissions WHERE role_id=%s AND permission_id=%s',(group,perm)); c.execute('INSERT INTO cti.role_permissions(role_id,permission_id) VALUES(%s,%s)',(group,perm))
        check('catalog restoration does not revive approval',has(target_u,a,'tenant.group.manage.basic'),False); check('catalog invalidated active approval',status(q4),'invalidated')
        q5=h.scalar(x,req,request_args(target_u,group)); y.execute(dec,decide_args(q5)); check('fresh approval replaces invalidated assignment',has(target_u,a,'tenant.group.manage.basic'))
        q6=h.scalar(x,req,request_args(other_u,marking,seconds=8)); y.execute(dec,decide_args(q6)); check('short grant initial',has(other_u,a,'marking.clearance.manage')); time.sleep(8.2); check('short grant expires without cleanup',has(other_u,a,'marking.clearance.manage'),False)
        q7=h.scalar(x,req,request_args(other_u,marking)); y.execute(dec,decide_args(q7,'revoke')); check('pending revoke blocks approval',deny(y,dec,decide_args(q7)))
        # Serialize competing privileged decisions with the existing maintenance gate.
        q8=h.scalar(x,req,request_args(other_u,marking)); d=decide_args(q8)
        y.execute('BEGIN'); y.execute(dec,d)
        try:
            with actor(app_r) as y2: check('concurrent approval cannot pass maintenance gate',deny(y2,dec,decide_args(q8)))
        finally: y.execute('ROLLBACK')
        check('rollback approval no audit',aud(d[-1]),0); check('rollback approval pending',status(q8),'pending'); check('rollback approval no role',has(other_u,a,'marking.clearance.manage'),False)
        y.execute(dec,decide_args(q8)); check('retry after rollback works',has(other_u,a,'marking.clearance.manage'))
        y.execute('BEGIN ISOLATION LEVEL REPEATABLE READ')
        try: check('repeatable read mutation denied',deny(y,dec,decide_args(q8,'revoke')))
        finally: y.execute('ROLLBACK')
    # Guard group path even for direct fixture administration.
    gid=h.scalar(c,'INSERT INTO cti.v2_groups(organization_id,name) VALUES(%s,%s) RETURNING id',(a,'2910B guard group'))
    check('privileged group path rejected',deny(c,'INSERT INTO cti.v2_group_roles(group_id,role_id) VALUES(%s,%s)',(gid,iam)))
    check('privileged legacy path rejected',deny(c,'INSERT INTO cti.user_roles(user_id,role_id) VALUES(%s,%s)',(target_u,iam)))
    print('29.10B:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: final privilege governance, synthetic identities.',flush=True)
    return findings


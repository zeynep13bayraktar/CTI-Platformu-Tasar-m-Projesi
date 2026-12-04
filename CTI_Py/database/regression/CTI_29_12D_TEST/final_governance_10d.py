"""Authority validity tests. All provisioning below is synthetic fixture only."""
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
    def deny(x,q,args=(),state='42501'):
        try:
            with x.transaction(): x.execute(q,args)
        except psycopg.Error as e: return e.sqlstate==state
        return False
    def actor(role):
        x=connect(h.DB); x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role))); return x
    def user(name,org):
        u=h.scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(org,'2910d-'+name+'@example.invalid','test:2910d:'+name))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(u,org))
        r='cti_2910d_'+name
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(r)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(r)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(r,u))
        return u,r
    def audit(r): return h.scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(r,))
    def status(q): return h.scalar(c,'SELECT status FROM cti.v2_privileged_requests WHERE id=%s',(q,))
    def has(u): return h.scalar(c,'SELECT cti.v2_has_permission(%s,%s,%s)',(u,a,'stix.object.members.manage'))
    def now(): return datetime.now(timezone.utc)
    def window(u,start,end): c.execute('UPDATE cti.v2_privileged_authorities SET valid_from=%s,valid_until=%s WHERE user_id=%s AND organization_id=%s',(start,end,u,a))
    req='SELECT cti.v2_request_privileged_role(%s,%s,%s,%s,%s,%s)'
    dec='SELECT cti.v2_decide_privileged_role(%s,%s,%s,%s)'
    review='SELECT cti.v2_review_privileged_request(%s)'
    admin=h.scalar(c,"SELECT id FROM cti.roles WHERE name='CTI v2 Org Administrator'")
    def args(target=au): return (a,target,admin,now()+timedelta(minutes=10),'Synthetic review',uuid.uuid4())
    def request(x,target=au): return h.scalar(x,req,args(target))
    def decide(x,q,action):
        r=uuid.uuid4(); x.execute(dec,(q,action,'Synthetic decision',r)); return audit(r)
    print('=== 29.10D: AUTHORITY VALIDITY / SYNTHETIC ONLY ===',flush=True)
    with c.transaction():
        ru,rr=user('requester',a); pu,pr=user('approver',a); vu,vr=user('revoker',a)
        c.execute('INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request,can_approve,can_revoke) VALUES(%s,%s,true,false,false),(%s,%s,false,true,false),(%s,%s,false,false,true)',(ru,a,pu,a,vu,a))
    with actor(rr) as x,actor(pr) as y,actor(vr) as z:
        window(ru,now()-timedelta(minutes=1),now()+timedelta(hours=1))
        old=request(x); check('valid dated requester pending exists',status(old),'pending')
        window(ru,None,None)
        check('removing validity invalidates pending',status(old),'invalidated')
        check('old undated request authority denied',deny(x,req,args()))
        check('old undated review denied',deny(y,review,(old,)))
        check('old undated revoke denied',deny(z,dec,(old,'revoke','Test',uuid.uuid4())))
        t=now(); check('incomplete window rejected',deny(c,'UPDATE cti.v2_privileged_authorities SET valid_from=%s WHERE user_id=%s',(t,ru),'23514'))
        check('overlong window rejected',deny(c,'UPDATE cti.v2_privileged_authorities SET valid_from=%s,valid_until=%s WHERE user_id=%s',(t,t+timedelta(days=91),ru),'23514'))
        check('reverse window rejected',deny(c,'UPDATE cti.v2_privileged_authorities SET valid_from=%s,valid_until=%s WHERE user_id=%s',(t,t-timedelta(seconds=1),ru),'23514'))
        check('infinite window rejected',deny(c,"UPDATE cti.v2_privileged_authorities SET valid_from=now(),valid_until='infinity' WHERE user_id=%s",(ru,),'23514'))
        window(ru,t+timedelta(minutes=2),t+timedelta(hours=1))
        check('future authority denied',deny(x,req,args()))
        window(ru,now()-timedelta(minutes=1),now()+timedelta(hours=1)); window(pu,now()-timedelta(minutes=1),now()+timedelta(hours=1)); window(vu,now()-timedelta(minutes=1),now()+timedelta(hours=1))
        check('tenant cannot set authority window',deny(x,'UPDATE cti.v2_privileged_authorities SET valid_until=now() WHERE user_id=%s',(ru,)))
        q=request(x); check('valid requester creates pending',status(q),'pending')
        check('valid approval audit',decide(y,q,'approve'),1); check('valid grant effective',has(au))
        # Expiry occurs naturally without UPDATE or cleanup. Independent existing grant remains valid.
        end=now()+timedelta(seconds=6)
        for u in (ru,pu,vu): window(u,now()-timedelta(minutes=1),end)
        q2=request(x,au2); check('short authority still valid',status(q2),'pending')
        time.sleep(max(0,(end-now()).total_seconds())+0.4)
        rid=uuid.uuid4(); arga=list(args(au2)); arga[-1]=rid
        check('expired requester denied',deny(x,req,tuple(arga))); check('expired request no audit',audit(rid),0)
        rid=uuid.uuid4(); check('expired approver denied',deny(y,dec,(q2,'approve','Test',rid))); check('expired approval no audit',audit(rid),0)
        check('expired revoker denied',deny(z,dec,(q,'revoke','Test',uuid.uuid4())))
        check('expired authority review denied',deny(y,review,(q2,)))
        check('existing independent approval still effective',has(au))
        window(pu,now()-timedelta(minutes=1),now()+timedelta(hours=1))
        check('valid approver cannot approve expired requester',deny(y,dec,(q2,'approve','Test',uuid.uuid4())))
        window(ru,now()-timedelta(minutes=1),now()+timedelta(hours=1))
        check('requester renewal invalidates old pending',status(q2),'invalidated')
        check('renewal cannot revive old pending',deny(y,dec,(q2,'approve','Test',uuid.uuid4())))
        q3=request(x,au2); check('new independent approval audit',decide(y,q3,'approve'),1); check('fresh grant effective',has(au2))
        window(vu,now()-timedelta(minutes=1),now()+timedelta(hours=1)); check('renewed revoker audit',decide(z,q,'revoke'),1); check('revocation effective',has(au),False); check('other grant unaffected',has(au2))
    print('29.10D:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: final authority checks; historical migration tested separately in 29.10D.',flush=True)
    return findings


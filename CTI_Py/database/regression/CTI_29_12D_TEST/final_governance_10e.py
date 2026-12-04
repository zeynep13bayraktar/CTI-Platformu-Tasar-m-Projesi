"""Local disposable-cluster test. Root custodian rows are synthetic, not production provisioning."""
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
        if actual==expected: passed+=1; print('OK:',label,flush=True)
        else: findings.append(label); print('BULGU:',label,'beklenen:',expected,'gelen:',actual,flush=True)
    def deny(x,q,args=(),state='42501'):
        try:
            with x.transaction(): x.execute(q,args)
        except psycopg.Error as e:
            if e.sqlstate!=state: raise
            return True
        return False
    def actor(role):
        x=connect(h.DB); x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role))); return x
    def user(name,org):
        u=h.scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(org,'2910e-'+name+'@example.invalid','test:2910e:'+name))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(u,org))
        r='cti_2910e_'+name
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(r)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(r)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(r,u))
        return u,r
    def now(): return datetime.now(timezone.utc)
    def custody(u,org,duty):
        c.execute('INSERT INTO cti.v2_authority_custodians(user_id,organization_id,duty,valid_from,valid_until) VALUES(%s,%s,%s,%s,%s)',(u,org,duty,now()-timedelta(minutes=1),now()+timedelta(hours=1)))
    def audit(r): return h.scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(r,))
    def status(q): return h.scalar(c,'SELECT status FROM cti.v2_authority_proposals WHERE id=%s',(q,))
    def flags(u): return c.execute('SELECT can_request,can_approve,can_revoke FROM cti.v2_privileged_authorities WHERE user_id=%s AND organization_id=%s',(u,a)).fetchone()
    def perm(u): return h.scalar(c,'SELECT cti.v2_has_permission(%s,%s,%s)',(u,a,'stix.object.read'))
    req='SELECT cti.v2_request_authority(%s,%s,%s,%s,%s,%s,%s,%s,%s)'
    dec='SELECT cti.v2_decide_authority(%s,%s,%s,%s)'
    rev='SELECT cti.v2_review_authority(%s)'
    role_req='SELECT cti.v2_request_privileged_role(%s,%s,%s,%s,%s,%s)'
    def args(target,action='grant',org=a,flags=(True,False,False),end=None):
        if action=='revoke': flags=(False,False,False); end=None
        elif end is None: end=now()+timedelta(minutes=20)
        return (org,target,action,*flags,end,'Synthetic governance review',uuid.uuid4())
    def request(x,target,action='grant',flags=(True,False,False)):
        z=args(target,action,flags=flags); q=h.scalar(x,req,z); check(action+' request audit',audit(z[-1]),1); return q
    def decide(x,q,action='approve'):
        rid=uuid.uuid4(); x.execute(dec,(q,action,'Synthetic decision',rid)); return audit(rid)
    def reject(x,q,action='approve'):
        rid=uuid.uuid4(); check('denied '+action,deny(x,dec,(q,action,'Synthetic decision',rid))); check('denied decision no audit',audit(rid),0)
    with c.transaction():
        ru,rr=user('cust_request',a); pu,pr=user('cust_approve',a); fu,fr=user('foreign_cust',b)
        tu,tr=user('authority_target',a); vu,vr=user('role_target',a); su,sr=user('second_target',a)
        custody(ru,a,'request'); custody(pu,a,'approve'); custody(fu,b,'approve')
    admin=h.scalar(c,"SELECT id FROM cti.roles WHERE name='CTI v2 Org Administrator'")
    print('=== 29.10E: AUTHORITY GOVERNANCE / SYNTHETIC ROOT CUSTODIANS ===',flush=True)
    with actor(rr) as x,actor(pr) as y,actor(fr) as f,actor(tr) as z,actor(ar) as old,actor(sr) as second:
        check('root custodian no automatic STIX read',perm(ru),False)
        check('ordinary user cannot propose',deny(old,req,args(tu)))
        check('approving custodian cannot propose',deny(y,req,args(tu)))
        check('requester cannot target self',deny(x,req,args(ru)))
        check('outside organization denied',deny(x,req,args(fu)))
        check('requester foreign scope denied',deny(x,req,args(fu,org=b)))
        check('empty authority denied',deny(x,req,args(tu,flags=(False,False,False))))
        check('overlong validity denied',deny(x,req,args(tu,end=now()+timedelta(days=91))))
        check('direct custody table read denied',deny(x,'SELECT * FROM cti.v2_authority_custodians'))
        check('direct authority insertion denied',deny(x,'INSERT INTO cti.v2_privileged_authorities(user_id,organization_id,can_request) VALUES(%s,%s,true)',(tu,a)))
        check('direct proposal read denied',deny(z,'SELECT * FROM cti.v2_authority_proposals'))
        q=request(x,tu); check('pending no authority',flags(tu),None)
        check('duplicate proposal denied',deny(x,req,args(tu)))
        check('approver sees exact target',h.scalar(y,'SELECT (cti.v2_review_authority(%s)->>\'target_user\')::bigint',(q,)),tu)
        check('foreign review denied',deny(f,rev,(q,)))
        check('target review denied',deny(z,rev,(q,)))
        reject(x,q); reject(f,q); reject(z,q)
        check('grant approval audit',decide(y,q),1); check('grant state',status(q),'approved'); check('exact flags',flags(tu),(True,False,False))
        check('ordinary authority no automatic STIX read',perm(tu),False)
        check('granted authority cannot provision',deny(z,req,args(su)))
        reject(y,q)
        roleargs=(a,vu,admin,now()+timedelta(minutes=5),'Synthetic role request',uuid.uuid4())
        pending=h.scalar(z,role_req,roleargs)
        check('granted requester can request role',h.scalar(c,'SELECT status FROM cti.v2_privileged_requests WHERE id=%s',(pending,)),'pending')
        q2=request(x,tu,'revoke'); check('pending revoke preserves authority',flags(tu),(True,False,False))
        check('revoke approval audit',decide(y,q2),1); check('authority removed',flags(tu),None)
        check('old role request invalidated',h.scalar(c,'SELECT status FROM cti.v2_privileged_requests WHERE id=%s',(pending,)),'invalidated')
        check('revoked authority cannot request role',deny(z,role_req,roleargs))
        q3=request(x,tu,flags=(False,True,False)); check('new grant audit',decide(y,q3),1); check('new exact flags',flags(tu),(False,True,False))
        check('old role request remains invalidated',h.scalar(c,'SELECT status FROM cti.v2_privileged_requests WHERE id=%s',(pending,)),'invalidated')
        q4=request(x,su); check('cancel audit',decide(x,q4,'cancel'),1); check('cancel state',status(q4),'cancelled'); reject(y,q4)
        q5=request(x,su); rid=uuid.uuid4()
        with y.transaction(force_rollback=True): y.execute(dec,(q5,'approve','Rollback check',rid))
        check('rollback no audit',audit(rid),0); check('rollback pending',status(q5),'pending'); check('rollback no authority',flags(su),None)
        # A concurrent conflicting maintenance transaction must not let another decision through.
        with c.transaction():
            c.execute('SELECT cti.v2_lifecycle_maintenance_gate()'); reject(y,q5)
        check('retry approval audit',decide(y,q5),1); check('retry grant',flags(su),(True,False,False))
        q6=request(x,su,flags=(False,False,True))
        c.execute('UPDATE cti.users SET is_active=false WHERE id=%s',(su,))
        c.execute('UPDATE cti.users SET is_active=true WHERE id=%s',(su,))
        check('target identity invalidates proposal',status(q6),'invalidated'); reject(y,q6)
        q7=request(x,su,flags=(False,False,True))
        c.execute('UPDATE cti.v2_authority_custodians SET valid_until=%s WHERE user_id=%s AND organization_id=%s',(now()+timedelta(minutes=30),ru,a))
        check('custody renewal invalidates proposal',status(q7),'invalidated'); reject(y,q7)
        q8=request(x,su,flags=(False,False,True)); c.execute('UPDATE cti.users SET is_active=false WHERE id=%s',(ru,)); c.execute('UPDATE cti.users SET is_active=true WHERE id=%s',(ru,))
        check('custody removed on identity transition',h.scalar(c,'SELECT count(*) FROM cti.v2_authority_custodians WHERE user_id=%s',(ru,)),0)
        check('identity invalidates custody proposal',status(q8),'invalidated'); reject(y,q8)
        check('resumed custodian cannot propose',deny(x,req,args(su)))
        # Synthetic reseeding only; real root provisioning and recovery are not tested here.
        custody(ru,a,'request'); q9=request(x,su,flags=(False,False,True))
        check('fresh approval audit',decide(y,q9),1); check('renewed exact flags',flags(su),(False,False,True))
        c.execute('UPDATE cti.v2_authority_custodians SET valid_from=%s,valid_until=%s WHERE user_id=%s AND organization_id=%s',(now()-timedelta(hours=2),now()-timedelta(hours=1),pu,a))
        q10=request(x,tu,'revoke'); reject(y,q10); check('expired approver cannot change existing authority',flags(tu),(False,True,False))
    print('29.10E:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: synthetic custody fixtures; production identity and ceremony not validated.',flush=True)
    return findings


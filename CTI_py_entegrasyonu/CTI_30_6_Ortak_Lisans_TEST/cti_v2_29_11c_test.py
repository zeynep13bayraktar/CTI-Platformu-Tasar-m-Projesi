"""Test-only atomic offline credential provisioning, synthetic SCRAM accounts.
No real identity verification, no production role creation, no external service.
"""
import secrets
import uuid
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_v2_concurrency_test as h

TAIL=('29_10c_strict_baseline_TEST.sql','29_10d_authority_lifetime_TEST.sql',
      '29_10e_authority_governance_TEST.sql','29_10f_root_ledger_TEST.sql',
      '29_10g_legacy_retirement_TEST.sql','29_10h_operator_registry_TEST.sql',
      '29_11a_read_isolation_TEST.sql','29_11b_binding_lifecycle_TEST.sql')

class Denied(Exception): pass

def transition(c, uid, org, subject, action, request_id, evidence, *, force_rollback=False):
    """Offline synthetic DBA transition. A reference is not proof of human identity."""
    role = 'cti_cred_'+uuid.uuid4().hex
    password = secrets.token_urlsafe(40)
    with c.transaction(force_rollback=force_rollback):
        if (h.scalar(c,'SHOW port')!=str(h.PORT) or
            h.scalar(c,'SELECT current_database()')!=h.DB or
            not h.scalar(c,'SELECT current_user=session_user AND rolsuper FROM pg_roles WHERE rolname=session_user')):
            raise Denied('Isolated DBA required')
        c.execute('SELECT cti.v2_lifecycle_maintenance_gate()')
        row=c.execute('SELECT organization_id,auth_subject,is_active,v2_offboarded FROM cti.users WHERE id=%s FOR UPDATE',(uid,)).fetchone()
        if (not row or row!=(org,subject,True,False) or action not in ('issue','rotate','retire') or
            not isinstance(request_id,uuid.UUID) or not isinstance(evidence,uuid.UUID) or
            not h.scalar(c,'SELECT cti.v2_has_membership(%s,%s)',(uid,org))):
            raise Denied('Identity or transition mismatch')
        if h.scalar(c,"SELECT EXISTS(SELECT 1 FROM cti.audit_logs WHERE request_id=%s OR (action LIKE 'iam.binding.%%' AND metadata->>'evidence'=%s))",(request_id,str(evidence))):
            raise Denied('Evidence/request already consumed')
        bindings=c.execute('SELECT db_role,db_role_oid FROM cti.v2_db_actor_bindings WHERE user_id=%s AND enabled FOR UPDATE',(uid,)).fetchall()
        if (action=='issue' and bindings) or (action in ('rotate','retire') and not bindings):
            raise Denied('Binding state mismatch')
        for old,oid in bindings:
            # Do not alter an unrelated role whose name was reused after DROP ROLE.
            if h.scalar(c,'SELECT EXISTS(SELECT 1 FROM pg_roles WHERE oid=%s AND rolname=%s)',(oid,old)):
                c.execute(sql.SQL('ALTER ROLE {} NOLOGIN').format(sql.Identifier(old)))
        c.execute('UPDATE cti.v2_db_actor_bindings SET enabled=false WHERE user_id=%s AND enabled',(uid,))
        if action!='retire':
            c.execute("SET LOCAL password_encryption='scram-sha-256'")
            c.execute(sql.SQL('CREATE ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(password)))
            c.execute(sql.SQL('GRANT cti_tenant_reader TO {} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE').format(sql.Identifier(role)))
            c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(role,uid))
        c.execute("INSERT INTO cti.audit_logs(organization_id,actor_kind,action,target_type,target_id,event_status,request_id,metadata) VALUES(%s,'service',%s,'user',%s,'success',%s,%s)",
                  (org,'iam.binding.'+action,str(uid),request_id,Jsonb({'evidence':str(evidence),'old_roles':[str(r[0]) for r in bindings],'new_role':role if action!='retire' else None,'operator_db_role':h.scalar(c,'SELECT session_user')})))
    return (role,password) if action!='retire' else None


def tests(connect,c,fx):
    a,b,au,ar,au2,ar2,br,col,vs=fx
    with c.transaction():
        for n in TAIL: c.execute((h.BASE/n).read_text(encoding='utf-8'))
        c.execute("INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name='CTI v2 Analyst'",(au,a))
        c.execute("SET LOCAL password_encryption='scram-sha-256'")
        otherpw=secrets.token_urlsafe(40)
        c.execute(sql.SQL('ALTER ROLE {} LOGIN PASSWORD {}').format(sql.Identifier(ar),sql.Literal(otherpw)))
        subject='test:2911c:new'
        uid=h.scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(b,'2911c-new@example.invalid',subject))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(uid,b))
        c.execute("INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name='CTI v2 Viewer'",(uid,b))
    passed=0; findings=[]
    def check(label,actual,expected=True):
        nonlocal passed
        if actual==expected: passed+=1; print('OK:',label,flush=True)
        else: findings.append(label); print('BULGU:',label,flush=True)
    def count(uid=uid): return h.scalar(c,'SELECT count(*) FROM cti.v2_db_actor_bindings WHERE user_id=%s AND enabled',(uid,))
    def audit(r): return h.scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(r,))
    def t(action,org=b,sub=subject,r=None,e=None,rb=False,user=uid):
        return transition(c,user,org,sub,action,r or uuid.uuid4(),e or uuid.uuid4(),force_rollback=rb)
    def denied(*args,**kw):
        try: t(*args,**kw)
        except Denied: return True
        return False
    def login(cred):
        role,pw=cred
        x=psycopg.connect(host=h.HOST,port=h.PORT,dbname=h.DB,user=role,password=pw,autocommit=True,connect_timeout=8)
        try:
            if h.scalar(x,'SHOW port')!=str(h.PORT) or h.scalar(x,'SELECT session_user')!=role or h.scalar(x,'SELECT current_database()')!=h.DB: raise RuntimeError('Isolated login mismatch')
            return x
        except BaseException: x.close(); raise
    def no_login(cred):
        try:
            with login(cred): pass
        except psycopg.OperationalError as e:
            return e.sqlstate in ('28P01','28000') or 'password authentication failed' in str(e).lower() or 'not permitted to log in' in str(e).lower()
        return False
    def read(x): return h.scalar(x,'SELECT cti.v2_can_read_version(%s)',(vs[0],))
    def actor(x): return h.scalar(x,'SELECT cti.v2_actor_id()')
    print('=== 29.11C: OFFLINE CREDENTIAL TRANSITION / SYNTHETIC ONLY ===',flush=True)
    check('new account no binding',count(),0)
    check('wrong home denied',denied('issue',org=a))
    check('wrong subject denied',denied('issue',sub='test:wrong'))
    check('retire without binding denied',denied('retire'))
    r=uuid.uuid4(); rollback=t('issue',r=r,rb=True)
    check('rollback issue no binding',count(),0)
    check('rollback issue no audit',audit(r),0)
    check('rollback issue no role',h.scalar(c,'SELECT NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=%s)',(rollback[0],)))
    r,e=uuid.uuid4(),uuid.uuid4(); old=t('issue',r=r,e=e)
    check('issue one active binding',count(),1)
    check('issue audit',audit(r),1)
    check('duplicate issue denied',denied('issue'))
    check('evidence replay denied',denied('rotate',e=e))
    check('request replay denied',denied('rotate',r=r))
    check('fresh role dedicated',h.scalar(c,"SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication) AND rolcanlogin FROM pg_roles WHERE rolname=%s",(old[0],)))
    with login(old) as x,login((ar,otherpw)) as y:
        check('issued real identity',actor(x),uid)
        check('issued read',read(x))
        try: transition(x,uid,b,subject,'rotate',uuid.uuid4(),uuid.uuid4())
        except Denied: check('tenant cannot provision',True)
        else: check('tenant cannot provision',False)
        r=uuid.uuid4(); rolled=t('rotate',r=r,rb=True)
        check('rollback rotation no audit',audit(r),0)
        check('rollback rotation old read',read(x))
        check('rollback rotation no new role',h.scalar(c,'SELECT NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=%s)',(rolled[0],)))
        r=uuid.uuid4(); fresh=t('rotate',r=r)
        check('rotation audit',audit(r),1)
        check('rotation only one active',count(),1)
        check('rotation old session denied',actor(x),None)
        check('rotation old read denied',read(x),False)
        check('rotation old login denied',no_login(old))
        check('old password on new login denied',no_login((fresh[0],old[1])))
        with login(fresh) as z:
            check('fresh identity',actor(z),uid)
            check('fresh read',read(z))
            r=uuid.uuid4(); t('retire',r=r)
            check('retire audit',audit(r),1)
            check('retire no active binding',count(),0)
            check('retire existing session denied',read(z),False)
        check('retire new login denied',no_login(fresh))
        check('unrelated actor preserved',actor(y),au)
        check('unrelated read preserved',read(y))
    c.execute('UPDATE cti.users SET is_active=false WHERE id=%s',(uid,))
    check('inactive account issuance denied',denied('issue'))
    check('history retained',h.scalar(c,'SELECT count(*) FROM cti.v2_db_actor_bindings WHERE user_id=%s',(uid,)),2)
    print('29.11C:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: Offline synthetic credential flow only. IdP, secret vault, restore reconciliation, HTTP and failure audit/full regression remain open.',flush=True)
    return findings+['Production acceptance not validated']

if __name__=='__main__':
    h.tests=tests
    print('29.11C candidate (shared isolated runner)',flush=True)
    try: raise SystemExit(h.main())
    except Exception as exc:
        print('DURDU:',type(exc).__name__,getattr(exc,'sqlstate',None),'Operation failed; details suppressed to protect credentials.',flush=True)
        raise SystemExit(1)

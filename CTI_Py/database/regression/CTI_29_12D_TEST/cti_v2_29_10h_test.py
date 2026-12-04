"""29.10H: defensive, disposable local PostgreSQL operator registry tests."""
from datetime import datetime, timedelta, timezone
import time, uuid
import psycopg
from psycopg import sql
import cti_v2_concurrency_test as h

def tests(connect,c,fx):
    a,b,*_=fx
    passed=0; findings=[]
    def check(label,actual,expected=True):
        nonlocal passed
        if actual==expected: passed+=1; print('OK:',label,flush=True)
        else: findings.append(label); print('BULGU:',label,actual,expected,flush=True)
    def deny(x,q,args=(),state='42501'):
        try:
            with x.transaction(): x.execute(q,args)
        except psycopg.Error as e:
            if e.sqlstate!=state: raise
            return True
        return False
    def now(): return datetime.now(timezone.utc)
    def actor(role):
        x=connect(h.DB); x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role))); return x
    def mkrole(n,member=True):
        r='cti_2910h_'+n
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(r)))
        if member: c.execute(sql.SQL('GRANT cti_v2_lifecycle_operator TO {}').format(sql.Identifier(r)))
        return r
    with c.transaction():
        for name in ('29_10c_strict_baseline_TEST.sql','29_10d_authority_lifetime_TEST.sql','29_10e_authority_governance_TEST.sql','29_10f_root_ledger_TEST.sql','29_10g_legacy_retirement_TEST.sql','29_10h_operator_registry_TEST.sql'):
            c.execute((h.BASE/name).read_text(encoding='utf-8'))
    print('=== 29.10H: PLATFORM OPERATOR AUTHORIZATION ===',flush=True)
    c.execute('CREATE TEMP TABLE cti_operator_test_marker(id integer)')
    c.execute((h.BASE/'29_10h_offline_operator_TEST.sql').read_text(encoding='utf-8'))
    root='SELECT pg_temp.cti_operator_transition_test(%s,%s,%s,%s,%s,%s,%s)'
    create='SELECT cti.v2_create_account(%s,%s,%s,%s,%s)'
    manage='SELECT cti.v2_manage_account(%s,%s,%s,%s)'
    def issue(role,until=None): return (role,'issue',until or now()+timedelta(hours=1),uuid.uuid4(),uuid.uuid4(),'Synthetic independent evidence references',uuid.uuid4())
    def revoke(role,id): return (role,'revoke',None,uuid.uuid4(),uuid.uuid4(),'Synthetic revocation',id)
    def create_args(org=a):
        r=uuid.uuid4(); return (org,str(r)+'@example.invalid','test:2910h:'+str(r),'Synthetic account',r)
    def audit(r): return h.scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(r,))
    def active(uid): return h.scalar(c,'SELECT is_active FROM cti.users WHERE id=%s',(uid,))
    def registry(id): return h.scalar(c,'SELECT count(*) FROM cti.v2_operator_authorizations WHERE id=%s',(id,))
    op=mkrole('dedicated'); other=mkrole('other'); mixed=mkrole('mixed'); no=mkrole('no',False)
    c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(mixed)))
    with actor(op) as x,actor(no) as y:
        z=create_args(); check('membership alone denied',deny(x,create,z)); check('denied no success audit',audit(z[-1]),0)
        check('nonmember denied',deny(y,create,create_args()))
        check('operator registry read denied',deny(x,'SELECT * FROM cti.v2_operator_authorizations'))
        check('operator registry write denied',deny(x,'DELETE FROM cti.v2_operator_authorizations'))
        check('operator cannot read users',deny(x,'SELECT id FROM cti.users'))
        check('operator cannot directly update users',deny(x,'UPDATE cti.users SET is_active=false WHERE false'))
    check('mixed tenant role denied',deny(c,root,issue(mixed)))
    check('nonmember issue denied',deny(c,root,issue(no)))
    check('overlong authorization denied',deny(c,root,issue(op,now()+timedelta(hours=25))))
    first=issue(op)
    with c.transaction(force_rollback=True): c.execute(root,first)
    check('rollback issue no registry',registry(first[-1]),0)
    c.execute(root,first); check('issue ledger',registry(first[-1]),1)
    check('duplicate active issue denied',deny(c,root,issue(op)))
    with actor(op) as x:
        z=create_args(); uid=h.scalar(x,create,z)
        check('authorized account create',active(uid))
        check('create audit binds authorization',h.scalar(c,"SELECT metadata->>'operator_authorization_id' FROM cti.audit_logs WHERE request_id=%s",(z[-1],)),str(first[-1]))
        r=uuid.uuid4(); x.execute(manage,(uid,'suspend','Synthetic suspend',r)); check('authorized suspend',active(uid),False)
        check('suspend audit binds authorization',h.scalar(c,"SELECT metadata->>'operator_authorization_id' FROM cti.audit_logs WHERE request_id=%s",(r,)),str(first[-1]))
        x.execute(manage,(uid,'resume','Synthetic resume',uuid.uuid4())); check('authorized resume',active(uid))
        z=create_args(b); bid=h.scalar(x,create,z); check('explicit platform scope second tenant',active(bid))
    with actor(other) as x: check('other member not authorized',deny(x,manage,(uid,'suspend','Synthetic',uuid.uuid4())))
    c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(op)))
    with actor(op) as x: check('mixed membership after issuance denied',deny(x,create,create_args()))
    c.execute(sql.SQL('REVOKE cti_tenant_reader FROM {}').format(sql.Identifier(op)))
    rev=revoke(op,first[-1]); c.execute(root,rev)
    check('revocation ledger',h.scalar(c,'SELECT revoked_at IS NOT NULL FROM cti.v2_operator_authorizations WHERE id=%s',(first[-1],)))
    with actor(op) as x:
        r=uuid.uuid4(); check('revoked suspend denied',deny(x,manage,(uid,'suspend','Synthetic',r))); check('denied audit absent',audit(r),0)
    check('revocation preserves existing account',active(uid))
    replay=list(issue(op)); replay[3]=rev[4]; check('cross-column evidence replay denied',deny(c,root,tuple(replay)))
    short=issue(op,now()+timedelta(seconds=3)); c.execute(root,short)
    with actor(op) as x:
        z=create_args(); h.scalar(x,create,z); check('short authorization initially valid',audit(z[-1]),1)
        time.sleep(3.2)
        z=create_args(); check('real expiry in existing connection denied',deny(x,create,z)); check('expired no audit',audit(z[-1]),0)
    c.execute(root,revoke(op,short[-1])); renewed=issue(op); c.execute(root,renewed)
    with actor(op) as x:
        r=uuid.uuid4(); x.execute(manage,(uid,'offboard','Synthetic offboard',r)); check('renewed authorization offboard',h.scalar(c,'SELECT v2_offboarded FROM cti.users WHERE id=%s',(uid,)))
        check('new audit binds renewed authorization',h.scalar(c,"SELECT metadata->>'operator_authorization_id' FROM cti.audit_logs WHERE request_id=%s",(r,)),str(renewed[-1]))
        with x.transaction(force_rollback=True):
            x.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ'); check('repeatable read mutation denied',deny(x,create,create_args()))
    # Role name is also part of the binding: renaming a principal fails closed.
    c.execute(sql.SQL('ALTER ROLE {} RENAME TO {}').format(sql.Identifier(op),sql.Identifier(op+'_renamed')))
    with actor(op+'_renamed') as x: check('renamed role not authorized',deny(x,create,create_args()))
    check('no durable online provisioning procedure',h.scalar(c,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND p.proname='cti_operator_transition_test'"),0)
    print('29.10H:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: Synthetic evidence only; real operator identity and membership administration, production runbook, API snapshot and full regression remain open.',flush=True)
    return findings+['Production identity/ceremony and API snapshot not validated']

if __name__=='__main__':
    h.tests=tests
    try: raise SystemExit(h.main())
    except Exception as exc:
        print('DURDU:',type(exc).__name__,str(exc),flush=True); raise SystemExit(1)

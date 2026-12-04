"""Legacy assignment retirement and existing root regression, disposable cluster only."""
from datetime import datetime, timedelta, timezone
import uuid
import psycopg
from psycopg import sql
import cti_v2_concurrency_test as h


def tests(connect, c, fx):
    a,b,*_=fx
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
    def now(): return datetime.now(timezone.utc)
    def actor(role):
        x=connect(h.DB); x.execute(sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(role))); return x
    def user(n,org):
        u=h.scalar(c,'INSERT INTO cti.users(organization_id,email,auth_subject) VALUES(%s,%s,%s) RETURNING id',(org,'2910f-'+n+'@example.invalid','test:2910f:'+n))
        c.execute('INSERT INTO cti.v2_org_memberships(user_id,organization_id) VALUES(%s,%s)',(u,org))
        r='cti_2910f_'+n
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN INHERIT').format(sql.Identifier(r)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(r)))
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(r,u)); return u,r
    def ids(users): return [u for u,_ in users]
    root='SELECT pg_temp.cti_root_transition_test(%s,%s,%s::bigint[],%s::bigint[],%s,%s,%s,%s,%s)'
    def arg(org,action,users,end=None): return (org,action,ids(users[:2]),ids(users[2:]),end or now()+timedelta(hours=1),uuid.uuid4(),uuid.uuid4(),'Synthetic external review references only',uuid.uuid4())
    def audit(r): return h.scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE request_id=%s',(r,))
    def ledger(org): return h.scalar(c,'SELECT count(*) FROM cti.v2_root_transition_events WHERE organization_id=%s',(org,))
    def custody(org): return c.execute('SELECT user_id,duty FROM cti.v2_authority_custodians WHERE organization_id=%s ORDER BY user_id',(org,)).fetchall()
    def expected(users): return sorted([(u,'request' if i<2 else 'approve') for i,(u,_) in enumerate(users)])
    def permission(u,org=a,code='stix.object.read'): return h.scalar(c,'SELECT cti.v2_has_permission(%s,%s,%s)',(u,org,code))
    req='SELECT cti.v2_request_authority(%s,%s,%s,%s,%s,%s,%s,%s,%s)'
    dec='SELECT cti.v2_decide_authority(%s,%s,%s,%s)'
    def proposal(x,org,target,flags): return h.scalar(x,req,(org,target,'grant',*flags,now()+timedelta(minutes=10),'Synthetic authority request',uuid.uuid4()))
    def approve(y,q):
        r=uuid.uuid4(); y.execute(dec,(q,'approve','Synthetic authority approval',r)); return audit(r)
    def status(q): return h.scalar(c,'SELECT status FROM cti.v2_authority_proposals WHERE id=%s',(q,))
    def authority_count(org): return h.scalar(c,'SELECT count(*) FROM cti.v2_privileged_authorities WHERE organization_id=%s',(org,))
    with c.transaction():
        initial=[user('first'+str(i),a) for i in range(4)]
        replacement=[user('rotate'+str(i),a) for i in range(4)]
        recovered=[user('recover'+str(i),a) for i in range(4)]
        other=[user('other'+str(i),b) for i in range(4)]
        auth1,auth2,target=[user(n,a) for n in ('authority1','authority2','target')]
        btarget=user('btarget',b)
    c.execute('CREATE TEMP TABLE cti_root_test_session_marker (id integer)')
    c.execute((h.BASE/'29_10f_offline_procedure_TEST.sql').read_text(encoding='utf-8'))
    print('=== 29.10F: OFFLINE ROOT BOOTSTRAP / ROTATION / RECOVERY ===',flush=True)
    z=arg(a,'bootstrap',initial)
    check('no initial root roster',custody(a),[])
    check('no initial ledger',ledger(a),0)
    dup=list(z); dup[3]=dup[2]; check('duplicate root identities denied',deny(c,root,tuple(dup)))
    invalid=list(z); invalid[3]=ids(other[2:]); check('cross tenant root candidates denied',deny(c,root,tuple(invalid)))
    same=list(z); same[6]=same[5]; check('same evidence reference denied',deny(c,root,tuple(same)))
    check('overlong validity denied',deny(c,root,arg(a,'bootstrap',initial,now()+timedelta(days=91))))
    check('recovery before bootstrap denied',deny(c,root,arg(a,'recover',initial)))
    with actor(initial[0][1]) as x:
        check('tenant cannot read root ledger',deny(x,'SELECT * FROM cti.v2_root_transition_events'))
        check('tenant cannot insert root ledger',deny(x,'INSERT INTO cti.v2_root_transition_events(id) VALUES(gen_random_uuid())'))
        check('tenant cannot write custodians',deny(x,'INSERT INTO cti.v2_authority_custodians(user_id,organization_id,duty,valid_from,valid_until) VALUES(%s,%s,\'request\',now(),now()+interval \'1 day\')',(initial[0][0],a)))
        check('no durable online root function',h.scalar(x,"SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND p.proname='cti_root_transition_test'"),0)
    with c.transaction(force_rollback=True): c.execute(root,z)
    check('rollback ledger absent',ledger(a),0); check('rollback roster absent',custody(a),[]); check('rollback audit absent',audit(z[-1]),0)
    c.execute(root,z)
    check('bootstrap ledger',ledger(a),1); check('bootstrap roster',custody(a),expected(initial)); check('bootstrap audit',audit(z[-1]),1)
    check('bootstrap repeated denied',deny(c,root,arg(a,'bootstrap',initial)))
    check('healthy recovery denied',deny(c,root,arg(a,'recover',replacement)))
    check('root no automatic STIX permission',permission(initial[0][0]),False)
    bz=arg(b,'bootstrap',other); c.execute(root,bz); check('other tenant bootstrap',custody(b),expected(other))
    with actor(other[0][1]) as x,actor(other[2][1]) as y:
        q=proposal(x,b,btarget[0],(True,False,False)); check('other tenant authority audit',approve(y,q),1)
    # Losing one requester and one approver must leave the alternate pair usable.
    c.execute('UPDATE cti.users SET is_active=false WHERE id IN (%s,%s)',(initial[0][0],initial[2][0]))
    with actor(initial[1][1]) as x,actor(initial[3][1]) as y:
        q=proposal(x,a,auth1[0],(True,False,False)); check('backup pair approval audit',approve(y,q),1)
        pending=proposal(x,a,auth2[0],(False,True,True)); check('backup pair pending',status(pending),'pending')
    check('one surviving pair still healthy',deny(c,root,arg(a,'recover',replacement)))
    rotation=arg(a,'rotate',replacement); c.execute(root,rotation)
    check('rotation audit',audit(rotation[-1]),1); check('rotation roster',custody(a),expected(replacement)); check('rotation invalidates old proposal',status(pending),'invalidated')
    check('rotation preserves independent authority',authority_count(a),1)
    with actor(initial[1][1]) as x:
        check('old custodian denied after rotation',deny(x,req,(a,auth2[0],'grant',False,True,True,now()+timedelta(minutes=5),'Synthetic old',uuid.uuid4())))
    with actor(replacement[0][1]) as x,actor(replacement[2][1]) as y:
        q=proposal(x,a,auth2[0],(False,True,True)); check('new pair approval audit',approve(y,q),1)
        pending=proposal(x,a,target[0],(True,False,False))
    role=h.scalar(c,"SELECT id FROM cti.roles WHERE name='CTI v2 Org Administrator'")
    role_req='SELECT cti.v2_request_privileged_role(%s,%s,%s,%s,%s,%s)'
    with actor(auth1[1]) as x,actor(auth2[1]) as y:
        rq=h.scalar(x,role_req,(a,target[0],role,now()+timedelta(minutes=10),'Synthetic role',uuid.uuid4())); rid=uuid.uuid4()
        y.execute('SELECT cti.v2_decide_privileged_role(%s,%s,%s,%s)',(rq,'approve','Synthetic approval',rid)); check('downstream role approval audit',audit(rid),1)
    check('downstream privileged role effective',permission(target[0]))
    # Synthetic expiry / loss of both requesters, not a real account or actual IdP failure.
    c.execute('UPDATE cti.v2_authority_custodians SET valid_from=%s,valid_until=%s WHERE organization_id=%s AND duty=\'request\'',(now()-timedelta(hours=2),now()-timedelta(hours=1),a))
    check('lost quorum rotation denied',deny(c,root,arg(a,'rotate',recovered)))
    recover=arg(a,'recover',recovered)
    reused=list(recover); reused[5]=z[6]; check('cross-column evidence replay denied',deny(c,root,tuple(reused)))
    with c.transaction(force_rollback=True): c.execute(root,recover)
    check('rollback recovery keeps role',permission(target[0])); check('rollback recovery no audit',audit(recover[-1]),0)
    c.execute(root,recover)
    check('recovery audit',audit(recover[-1]),1); check('recovery ledger',ledger(a),3); check('recovery roster',custody(a),expected(recovered))
    check('recovery removes authority',authority_count(a),0); check('recovery invalidates old privileged approval',h.scalar(c,'SELECT status FROM cti.v2_privileged_requests WHERE id=%s',(rq,)),'invalidated')
    check('recovery closes old privileged permission',permission(target[0]),False)
    check('recovery removes old tracked assignment',h.scalar(c,'SELECT count(*) FROM cti.v2_org_user_roles WHERE v2_privileged_request_id=%s',(rq,)),0)
    check('old pending governance proposal stays invalidated',status(pending),'invalidated')
    check('other tenant roster unchanged',custody(b),expected(other)); check('other tenant authority unchanged',authority_count(b),1)
    with actor(recovered[0][1]) as x,actor(recovered[2][1]) as y:
        q=proposal(x,a,auth1[0],(True,False,False)); check('recovered pair fresh approval audit',approve(y,q),1)
    check('new authority exists',authority_count(a),1)
    check('fresh authority does not revive old role',permission(target[0]),False)
    check('replay recovery denied',deny(c,root,recover))
    c.execute('DROP FUNCTION pg_temp.cti_root_transition_test(bigint,text,bigint[],bigint[],timestamptz,uuid,uuid,text,uuid)')
    print('29.10F final schema:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: External approvals are synthetic references. Production root runbook, real authentication/session, legacy source reconciliation at deployment, full regression and API snapshot remain open.',flush=True)
    return findings+['Real identity and offline production ceremony not validated; API snapshot remains open']


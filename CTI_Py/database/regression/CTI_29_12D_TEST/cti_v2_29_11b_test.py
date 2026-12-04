"""Disposable real-login binding lifecycle regression. No real credentials."""
import secrets
import psycopg
from psycopg import sql
import cti_v2_concurrency_test as h


def tests(connect,c,fx):
    a,b,au,ar,au2,ar2,br,col,vs=fx
    uid=h.scalar(c,'SELECT user_id FROM cti.v2_db_actor_bindings WHERE db_role=%s',(br,))
    passed=0; findings=[]
    def check(label,actual,expected=True):
        nonlocal passed
        if actual==expected:
            passed+=1; print('OK:',label,flush=True)
        else:
            findings.append(label); print('BULGU:',label,flush=True)
    def scalar(x,q,args=()): return h.scalar(x,q,args)
    def denied(x,q,args=(),state='42501'):
        try:
            with x.transaction(): x.execute(q,args)
        except psycopg.Error as e:
            if e.sqlstate!=state: raise
            return True
        return False
    def actor(x): return scalar(x,'SELECT cti.v2_actor_id()')
    def read(x): return scalar(x,'SELECT cti.v2_can_read_version(%s)',(vs[0],))
    def login(role,pw):
        x=psycopg.connect(host=h.HOST,port=h.PORT,dbname=h.DB,user=role,password=pw,autocommit=True,connect_timeout=8)
        try:
            if scalar(x,'SHOW port')!=str(h.PORT) or scalar(x,'SELECT current_database()')!=h.DB or scalar(x,'SELECT session_user')!=role: raise RuntimeError('Isolated login mismatch')
            return x
        except BaseException: x.close(); raise
    def login_denied(role,pw):
        try:
            with login(role,pw): pass
        except psycopg.OperationalError as e:
            return e.sqlstate in ('28P01','28000') or 'password authentication failed' in str(e).lower() or 'not permitted to log in' in str(e).lower()
        return False
    def activate(role,pw):
        c.execute(sql.SQL('ALTER ROLE {} LOGIN PASSWORD {}').format(sql.Identifier(role),sql.Literal(pw)))
    def create(role,pw):
        c.execute(sql.SQL('CREATE ROLE {} LOGIN INHERIT PASSWORD {}').format(sql.Identifier(role),sql.Literal(pw)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(role)))
    oldpw,newpw,otherpw,reusepw=[secrets.token_urlsafe(40) for _ in range(4)]
    fresh='cti_2911b_fresh'; reuse='cti_2911b_reuse'
    with c.transaction():
        for n in ('29_10c_strict_baseline_TEST.sql','29_10d_authority_lifetime_TEST.sql','29_10e_authority_governance_TEST.sql','29_10f_root_ledger_TEST.sql','29_10g_legacy_retirement_TEST.sql','29_10h_operator_registry_TEST.sql','29_11a_read_isolation_TEST.sql'):
            c.execute((h.BASE/n).read_text(encoding='utf-8'))
        c.execute("INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name='CTI v2 Analyst'",(au,a))
        c.execute("SET LOCAL password_encryption='scram-sha-256'")
        activate(br,oldpw); activate(ar,otherpw)
        c.execute((h.BASE/'29_11b_binding_lifecycle_TEST.sql').read_text(encoding='utf-8'))
    print('=== 29.11B: BINDING LIFECYCLE / REAL LOCAL LOGIN ===',flush=True)
    check('binding OID backfilled',scalar(c,'SELECT b.db_role_oid=r.oid FROM cti.v2_db_actor_bindings b JOIN pg_roles r ON r.rolname=b.db_role WHERE b.db_role=%s',(br,)))
    with login(br,oldpw) as x,login(ar,otherpw) as other:
        check('old actor initial',actor(x),uid)
        check('old read initial',read(x))
        check('unrelated actor initial',actor(other),au)
        check('tenant cannot edit binding',denied(x,'UPDATE cti.v2_db_actor_bindings SET enabled=false'))
        check('binding user immutable',denied(c,'UPDATE cti.v2_db_actor_bindings SET user_id=%s WHERE db_role=%s',(au,br)))
        check('binding role immutable',denied(c,'UPDATE cti.v2_db_actor_bindings SET db_role=%s WHERE db_role=%s',('cti_changed',br)))
        check('binding OID immutable',denied(c,'UPDATE cti.v2_db_actor_bindings SET db_role_oid=0 WHERE db_role=%s',(br,)))
        check('binding history cannot delete',denied(c,'DELETE FROM cti.v2_db_actor_bindings WHERE db_role=%s',(br,)))
        # BEFORE TRUNCATE may be preceded by FK validation; use statement trigger metadata instead.
        check('truncate guard always enabled',scalar(c,"SELECT tgenabled='A' FROM pg_trigger WHERE tgrelid='cti.v2_db_actor_bindings'::regclass AND tgname='v2_binding_no_truncate'"))
        with c.transaction(force_rollback=True):
            c.execute('UPDATE cti.v2_db_actor_bindings SET enabled=false WHERE db_role=%s',(br,))
        check('rollback retirement preserves read',read(x))
        with c.transaction():
            c.execute('UPDATE cti.v2_db_actor_bindings SET enabled=false WHERE db_role=%s',(br,))
            c.execute(sql.SQL('ALTER ROLE {} NOLOGIN').format(sql.Identifier(br)))
            create(fresh,newpw)
            c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(fresh,uid))
        check('old session actor denied',actor(x),None)
        check('old session read denied',read(x),False)
        check('old password new login denied',login_denied(br,oldpw))
        check('retired binding cannot reenable',denied(c,'UPDATE cti.v2_db_actor_bindings SET enabled=true WHERE db_role=%s',(br,)))
        check('retired binding history remains',scalar(c,'SELECT NOT enabled FROM cti.v2_db_actor_bindings WHERE db_role=%s',(br,)))
        with login(fresh,newpw) as y:
            check('fresh actor same verified account',actor(y),uid)
            check('fresh read restored',read(y))
            check('old password on fresh role denied',login_denied(fresh,oldpw))
            c.execute('UPDATE cti.users SET auth_subject=auth_subject||%s WHERE id=%s',(':changed',uid))
            check('identity change retires fresh binding',scalar(c,'SELECT NOT enabled FROM cti.v2_db_actor_bindings WHERE db_role=%s',(fresh,)))
            check('fresh existing session actor denied after identity change',actor(y),None)
            check('fresh existing session read denied after identity change',read(y),False)
            check('changed identity cannot revive old binding',denied(c,'UPDATE cti.v2_db_actor_bindings SET enabled=true WHERE db_role=%s',(fresh,)))
        check('unrelated user unaffected',actor(other),au)
        check('unrelated user read preserved',read(other))
    with c.transaction():
        create(reuse,reusepw)
        c.execute('INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled) VALUES(%s,%s,true)',(reuse,uid))
    with login(reuse,reusepw) as x: check('new role before recreation',actor(x),uid)
    # Simulate DBA role-name reuse: do not change or delete historical binding.
    with c.transaction():
        c.execute(sql.SQL('DROP ROLE {}').format(sql.Identifier(reuse)))
        create(reuse,reusepw)
    with login(reuse,reusepw) as x:
        check('recreated role has different OID',scalar(c,'SELECT b.db_role_oid<>r.oid FROM cti.v2_db_actor_bindings b JOIN pg_roles r ON r.rolname=b.db_role WHERE b.db_role=%s',(reuse,)))
        check('recreated role actor denied',actor(x),None)
        check('recreated role read denied',read(x),False)
    print('29.11B:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: Human identity/IdP, controlled offline credential provisioning, restore OID reconciliation, HTTP sessions and failure audit/full regression remain open.',flush=True)
    return findings+['Production acceptance not validated']

if __name__=='__main__':
    h.tests=tests
    print('29.11B candidate (shared 29.11A runner)',flush=True)
    try: raise SystemExit(h.main())
    except Exception as exc:
        print('DURDU:',type(exc).__name__,getattr(exc,'sqlstate',None),'PostgreSQL operation failed' if isinstance(exc,psycopg.Error) else str(exc).splitlines()[0][:300],flush=True)
        raise SystemExit(1)

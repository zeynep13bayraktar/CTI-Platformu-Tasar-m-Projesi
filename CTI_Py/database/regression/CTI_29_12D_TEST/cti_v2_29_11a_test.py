"""Actual local SCRAM connections and snapshot gate. Synthetic data only."""
import secrets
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
            findings.append(label); print('BULGU:',label,'expected:',expected,'actual:',actual,flush=True)
    def scalar(x,q,args=()): return h.scalar(x,q,args)
    def denied(x,q,args=(),state='42501'):
        try:
            with x.transaction(): x.execute(q,args)
        except psycopg.Error as e:
            if e.sqlstate!=state: raise
            return True
        return False
    def read(x,v):
        return (scalar(x,'SELECT cti.v2_can_read_version(%s)',(v,)),
                scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.stix_object_versions WHERE version_id=%s)',(v,)),
                scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.list_tenant_stix_versions(false,100) WHERE version_id=%s)',(v,)))
    yes=(True,True,True); no=(False,False,False)
    uid_b=scalar(c,'SELECT user_id FROM cti.v2_db_actor_bindings WHERE db_role=%s',(br,))
    source=scalar(c,'SELECT id FROM cti.data_sources WHERE owner_organization_id=%s',(a,))
    with c.transaction():
        for name in ('29_10c_strict_baseline_TEST.sql','29_10d_authority_lifetime_TEST.sql',
          '29_10e_authority_governance_TEST.sql','29_10f_root_ledger_TEST.sql',
          '29_10g_legacy_retirement_TEST.sql','29_10h_operator_registry_TEST.sql',
          '29_11a_read_isolation_TEST.sql'):
            c.execute((h.BASE/name).read_text(encoding='utf-8'))
        # Strict migration retired the original synthetic admin assignments.
        # Trusted fixture grants only the basic Analyst role, not a privileged role.
        c.execute("INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name='CTI v2 Analyst'",(au,a))
        c.execute("SET LOCAL password_encryption='scram-sha-256'")
        passwords={r:secrets.token_urlsafe(40) for r in (ar,br)}
        for role,pw in passwords.items():
            c.execute(sql.SQL('ALTER ROLE {} LOGIN PASSWORD {}').format(sql.Identifier(role),sql.Literal(pw)))
        # No external account, no real password, no persistent cluster.
    def login(role,pw=None):
        x=psycopg.connect(host=h.HOST,port=h.PORT,dbname=h.DB,user=role,
            password=passwords[role] if pw is None else pw,autocommit=True,connect_timeout=8)
        try:
            if scalar(x,'SHOW port')!=str(h.PORT) or scalar(x,'SELECT current_database()')!=h.DB or scalar(x,'SELECT session_user')!=role:
                raise RuntimeError('Isolated login identity mismatch')
            return x
        except BaseException:
            x.close(); raise
    def request_read(role,v):
        # One fresh connection, one short read-only transaction, one fixed query.
        # This is a test adapter, NOT an HTTP authentication implementation.
        with login(role) as x:
            with x.transaction():
                x.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY')
                return scalar(x,'SELECT cti.v2_can_read_version(%s)',(v,))
    def source_read(x):
        return (scalar(x,'SELECT cti.v2_can_read_source(%s)',(source,)),
                scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.data_sources WHERE id=%s)',(source,)),
                scalar(x,'SELECT EXISTS(SELECT 1 FROM cti.raw_documents WHERE source_id=%s)',(source,)))
    print('=== 29.11A: REAL LOCAL DB LOGIN / READ SNAPSHOT GATE ===',flush=True)
    check('SCRAM verifier stored (no secret output)',scalar(c,"SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword LIKE 'SCRAM-SHA-256$%%'",(list(passwords),)),2)
    try:
        with login(br,secrets.token_urlsafe(40)): pass
    except psycopg.OperationalError as exc:
        # libpq can omit SQLSTATE for failed authentication; check the server diagnostic.
        check('incorrect password refused', 'password authentication failed' in str(exc).lower() or exc.sqlstate=='28P01')
    else: check('incorrect password refused',False)
    with login(ar) as x,login(br) as y:
        check('A real session actor',scalar(x,'SELECT cti.v2_actor_id()'),au)
        check('B real session actor',scalar(y,'SELECT cti.v2_actor_id()'),uid_b)
        check('A real session organization',scalar(x,'SELECT cti.current_tenant_org()'),a)
        check('B real session organization',scalar(y,'SELECT cti.current_tenant_org()'),b)
        check('B not superuser or bypass RLS',scalar(y,'SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication) FROM pg_roles WHERE rolname=session_user'))
        check('B cannot become A session',denied(y,sql.SQL('SET SESSION AUTHORIZATION {}').format(sql.Identifier(ar))))
        check('B cannot assume A role',denied(y,sql.SQL('SET ROLE {}').format(sql.Identifier(ar))))
        y.execute("SELECT set_config('app.user_id',%s,false),set_config('app.organization_id',%s,false)",(str(au),str(a)))
        check('client settings do not change actor',scalar(y,'SELECT cti.v2_actor_id()'),uid_b)
        y.execute('SET ROLE cti_tenant_reader')
        check('SET ROLE does not change actor',scalar(y,'SELECT cti.v2_actor_id()'),uid_b)
        y.execute('RESET ROLE')
        check('A reads own source surfaces',source_read(x),yes)
        check('B shared STIX does not reveal source',source_read(y),no)
        check('A collection permitted',scalar(x,'SELECT cti.can_tenant_read_collection(%s)',(col,)))
        check('B collection denied without permission',scalar(y,'SELECT cti.can_tenant_read_collection(%s)',(col,)),False)
        check('B normal shared read',read(y,vs[0]),yes)
        for isolation in ('REPEATABLE READ','SERIALIZABLE','READ UNCOMMITTED'):
            with y.transaction():
                y.execute('SET TRANSACTION ISOLATION LEVEL '+isolation)
                check(isolation+' actor denied',scalar(y,'SELECT cti.v2_actor_id()'),None)
                check(isolation+' predicate RLS list denied',read(y,vs[0]),no)
            with x.transaction():
                x.execute('SET TRANSACTION ISOLATION LEVEL '+isolation)
                check(isolation+' source surfaces denied',source_read(x),no)
                check(isolation+' collection denied',scalar(x,'SELECT cti.can_tenant_read_collection(%s)',(col,)),False)
        check('read committed restored after transaction',read(y,vs[0]),yes)
        # Deliberate trusted fixture revocation in separate connection.
        # This isolates the snapshot check from privileged-role provisioning.
        with y.transaction():
            y.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            check('RC before revocation',read(y,vs[2]),yes)
            c.execute('DELETE FROM cti.organization_object_grants WHERE version_id=%s AND organization_id=%s',(vs[2],b))
            check('RC next query after commit denies',read(y,vs[2]),no)
        with y.transaction():
            y.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            check('RR first read denied even before revocation',read(y,vs[3]),no)
            c.execute('DELETE FROM cti.organization_object_grants WHERE version_id=%s AND organization_id=%s',(vs[3],b))
            check('RR old snapshot still denies',read(y,vs[3]),no)
        check('fresh RC sees revocation',read(y,vs[3]),no)
        check('fresh request allows unrelated grant',request_read(br,vs[1]))
        check('fresh request denies revoked grant',request_read(br,vs[2]),False)
        c.execute('UPDATE cti.v2_db_actor_bindings SET enabled=false WHERE db_role=%s',(br,))
        check('existing login after binding disabled',scalar(y,'SELECT cti.v2_actor_id()'),None)
        check('existing login cannot read after disable',read(y,vs[1]),no)
        check('fresh request after disable denied',request_read(br,vs[1]),False)
        check('other login unaffected',scalar(x,'SELECT cti.v2_actor_id()'),au)
    with c.transaction():
        c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
        check('explicit actor permission helper RR denied',scalar(c,"SELECT cti.v2_has_permission(%s,%s,'stix.object.read')",(au,a)),False)
    check('explicit actor permission helper RC preserved',scalar(c,"SELECT cti.v2_has_permission(%s,%s,'stix.object.read')",(au,a)))
    print('29.11A:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: Actual SCRAM DB login is not human/IdP authentication. HTTP request authentication, credential and binding lifecycle, cursor/materialized results, in-flight reads, TAXII service end-to-end and full regression remain open.',flush=True)
    return findings+['Production auth/API and full regression not validated']


if __name__=='__main__':
    h.tests=tests
    try: raise SystemExit(h.main())
    except Exception as exc:
        # Never print connection strings, SQL containing credentials, or raw secrets.
        print('DURDU:',type(exc).__name__,getattr(exc,'sqlstate',None),str(exc).splitlines()[0][:500] if not isinstance(exc,psycopg.Error) else 'PostgreSQL operation failed; SQLSTATE above.',flush=True)
        raise SystemExit(1)

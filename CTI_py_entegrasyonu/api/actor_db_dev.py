"""4.5.A: read-only actor-bound connections. No HTTP routing or DB writes."""
from contextlib import contextmanager
import os
from api.auth_users_dev import HOST, PORT, DB, validate_records
from api.auth_verify_dev import Principal, load_records, authenticate, AuthenticationUnavailable
from api.auth_sessions_dev import InvalidSession

IDENTITY_SQL = """SELECT current_database(),current_setting('port'),session_user,current_user,
    cti.v2_actor_id(),current_setting('transaction_read_only'),current_setting('transaction_isolation'),
    r.oid,r.rolcanlogin,r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolreplication,
    pg_has_role(r.oid,'cti_tenant_reader'::regrole,'USAGE'),p.user_id,p.organization_id,p.email,
    row_security_active('cti.stix_object_versions'::regclass),inet_server_addr()::text
    FROM pg_catalog.pg_roles r LEFT JOIN LATERAL cti.v2_auth_self_profile_dev() p ON true
    WHERE r.rolname=session_user"""
OPTIONS = (r'-c default_transaction_read_only=on -c statement_timeout=30000 '
           r'-c lock_timeout=3000 -c default_transaction_isolation=read\ committed '
           r'-c row_security=on -c search_path=pg_catalog,cti,pg_temp')


def _connect(**kwargs):
    import psycopg
    return psycopg.connect(**kwargs)


def _assert_identity(conn, principal):
    expected = (DB,str(PORT),principal.db_role,principal.db_role,principal.user_id,'on','read committed',
                principal.db_role_oid,True,False,False,False,False,False,True,
                principal.user_id,principal.organization_id,principal.email,True,HOST+'/32')
    row = conn.execute(IDENTITY_SQL).fetchone()
    # inet::text may include the host mask; both forms identify exactly IPv4 loopback.
    if row is None or tuple(row[:-1]) != expected[:-1] or row[-1] not in (HOST,HOST+'/32'):
        raise InvalidSession('Invalid database identity')


@contextmanager
def actor_connection(principal, *, loader=load_records, connector=_connect):
    """Only trusted, already authenticated principals. No request-supplied role.

    Fresh TCP connection per operation. Caller must not mutate the connection state
    or issue arbitrary SQL. Do not stream results before the context exits.
    """
    if type(principal) is not Principal:
        raise InvalidSession('Invalid session')
    try:
        records = validate_records(list(loader()))
        matches = [r for r in records if r.user_id == principal.user_id]
        if len(matches) != 1:
            raise InvalidSession('Invalid session')
        r = matches[0]
        if Principal(r.user_id,r.organization_id,r.email,r.db_role,r.db_role_oid) != principal:
            raise InvalidSession('Invalid session')
        if any(k.upper().startswith('PG') for k in os.environ):
            raise AuthenticationUnavailable('Database service unavailable')
        with connector(host=HOST,hostaddr=HOST,port=PORT,dbname=DB,user=r.db_role,
                       password=r.db_password,connect_timeout=8,application_name='cti_actor_db_dev',
                       options=OPTIONS) as conn:
            _assert_identity(conn, principal)
            yield conn
            # READ COMMITTED obtains a new snapshot for this final identity check.
            _assert_identity(conn, principal)
    except (InvalidSession, AuthenticationUnavailable):
        raise
    except Exception:
        raise AuthenticationUnavailable('Database service unavailable') from None


def main():
    import getpass
    import warnings
    warnings.simplefilter('error',getpass.GetPassWarning)
    users = ((1,'demo@example.invalid'),(900000000441,'analyst@example.invalid'),
             (900000000442,'foreign@example.invalid'))
    principals = []
    for uid,email in users:
        password = getpass.getpass(f'APPLICATION password for {email}: ')
        try:
            p = authenticate(email,password)
        finally:
            del password
        if p.user_id != uid:
            raise RuntimeError('unexpected_actor')
        principals.append(p)
    sample = None
    for p in principals:
        with actor_connection(p) as conn:
            count = conn.execute('SELECT count(*) FROM cti.stix_object_versions').fetchone()[0]
            rows = conn.execute('SELECT version_id FROM cti.list_tenant_stix_versions(%s,%s)',(False,100)).fetchall()
            if p.user_id == 1:
                if count != 31796 or len(rows) != 100:
                    print(f'A02 baseline mismatch: visible={count}; check MITRE review before retrying')
                    raise RuntimeError('baseline_mismatch')
                sample = rows[0][0]
            expected = 0 if p.user_id == 900000000442 else 31796
            if count != expected or len(rows) != min(expected,100):
                raise RuntimeError('visibility_mismatch')
            detail = conn.execute('SELECT version_id FROM cti.stix_object_versions WHERE version_id=%s',(sample,)).fetchone()
            if (detail is None) != (expected == 0):
                raise RuntimeError('detail_isolation_mismatch')
            denied = conn.execute('SELECT count(*) FROM cti.stix_object_versions WHERE version_id IN (4,5,6)').fetchone()[0]
            if denied != 0:
                raise RuntimeError('restricted_visible')
        print(f'A01-A03 PASS - user={p.user_id} actor/OID/profile/RLS verified; visible={count}; list={len(rows)}; sample_visible={detail is not None}')
    # Alternating connections show no actor state is retained between users.
    for p in (principals[2],principals[0],principals[1],principals[2]):
        with actor_connection(p) as conn:
            if conn.execute('SELECT cti.v2_actor_id()').fetchone()[0] != p.user_id:
                raise RuntimeError('actor_leak')
    print('A04 PASS - alternating independent database connections')
    print('4.5.A ACTOR CONNECTION VERIFIED - HTTP STIX UNCHANGED')


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print('FAIL:', type(exc).__name__)
        raise SystemExit(1) from None

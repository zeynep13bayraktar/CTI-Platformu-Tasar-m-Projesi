"""4.4.H live loopback lifecycle regression; development fixtures only."""
import getpass
import os
import warnings
from api.verify_auth_http_hardened_dev import request, require, TITLE
from api.auth_users_dev import HOST, PORT, DB

UID = 900000000441
EMAIL = 'analyst@example.invalid'
ME = '/api/v1/auth/me'
LOGIN = '/api/v1/auth/login'
LOGOUT = '/api/v1/auth/logout'


def assert_server():
    status, schema, _ = request('GET', '/openapi.json')
    require(status == 200 and schema['info']['title'] == TITLE and set(schema['paths']) == {
        LOGIN, ME, LOGOUT}, 'wrong_test_server')


def login(email, password, uid):
    status, body, _ = request('POST', LOGIN, {'email': email, 'password': password})
    require(status == 200 and body.get('expires_in') == 1800, f'login_failed_{uid}_{status}')
    token = body['access_token']
    check_me(token, uid)
    return token


def check_me(token, uid):
    status, body, _ = request('GET', ME, token=token)
    require(status == 200 and body.get('user_id') == uid, f'profile_failed_{uid}_{status}')


def guard(conn):
    require(conn.execute("""SELECT current_database(),current_setting('port'),session_user,current_user,
        host(inet_server_addr()),current_setting('transaction_isolation')""").fetchone()
        == (DB, str(PORT), 'postgres', 'postgres', '127.0.0.1', 'read committed'), 'wrong_database')
    require(conn.execute("""SELECT u.email,u.auth_subject,u.organization_id,u.is_active,u.v2_offboarded,
        b.db_role::text,b.enabled,b.db_role_oid=r.oid FROM cti.users u
        JOIN cti.v2_db_actor_bindings b ON b.user_id=u.id JOIN pg_roles r ON r.rolname=b.db_role
        WHERE u.id=%s""", (UID,)).fetchone() ==
        (EMAIL, 'cti-4.4-dev-analyst', 1, True, False, 'cti_api_analyst_dev', True, True), 'wrong_fixture')


def membership(conn, expected, new):
    with conn.transaction():
        guard(conn)
        # Lock the exact evidence tables while checking that this fixture has no
        # governance state that the membership triggers could destroy.
        conn.execute('''LOCK TABLE cti.v2_org_memberships,cti.v2_authority_custodians,
            cti.v2_authority_proposals,cti.v2_privileged_requests IN SHARE ROW EXCLUSIVE MODE''')
        require(conn.execute('''SELECT organization_id,enabled,expires_at FROM cti.v2_org_memberships
            WHERE user_id=%s''', (UID,)).fetchall() == [(1, expected, None)], 'unexpected_membership_state')
        if not new:
            require(conn.execute('''SELECT
              (SELECT count(*) FROM cti.v2_authority_custodians WHERE user_id=%s),
              (SELECT count(*) FROM cti.v2_authority_proposals WHERE target_user=%s OR requested_by=%s),
              (SELECT count(*) FROM cti.v2_privileged_requests WHERE target_user=%s OR requested_by=%s)''',
                (UID, UID, UID, UID, UID)).fetchone() == (0,0,0), 'fixture_governance_state_stop')
        row = conn.execute('''UPDATE cti.v2_org_memberships SET enabled=%s
            WHERE user_id=%s AND organization_id=1 AND enabled=%s AND expires_at IS NULL
            RETURNING enabled''', (new, UID, expected)).fetchall()
        require(row == [(new,)], 'membership_update_failed')


def main():
    import psycopg
    require(os.name == 'nt' and not any(k.upper().startswith('PG') for k in os.environ), 'unexpected_environment')
    warnings.simplefilter('error', getpass.GetPassWarning)
    assert_server()
    admin = getpass.getpass('Test PostgreSQL postgres password: ')
    analyst = getpass.getpass('APPLICATION password for analyst@example.invalid: ')
    demo = getpass.getpass('APPLICATION password for demo@example.invalid: ')
    tokens = []
    try:
        with psycopg.connect(host=HOST, hostaddr=HOST, port=PORT, dbname=DB, user='postgres',
                            password=admin, autocommit=True, connect_timeout=8,
                            application_name='cti_auth_lifecycle_test_dev',
                            options=r'-c default_transaction_isolation=read\ committed -c statement_timeout=10000 -c lock_timeout=3000') as conn:
            admin = None
            guard(conn)
            a = login(EMAIL, analyst, UID); tokens.append(a)
            d = login('demo@example.invalid', demo, 1); tokens.append(d)
            print('H01 PASS - analyst and demo sessions valid')
            restore = False
            try:
                membership(conn, True, False)
                restore = True
                print('H02 - analyst membership disabled and committed')
                require(request('GET', ME, token=a)[0] == 401, 'disabled_member_token_not_rejected')
                check_me(d, 1)
                print('H02 PASS - revoked membership denies token; demo unaffected')
                require(request('POST', LOGIN, {'email':EMAIL,'password':analyst})[0] == 401,
                        'disabled_member_login_not_rejected')
                print('H03 PASS - correct password cannot bypass disabled membership')
            finally:
                if restore:
                    try:
                        membership(conn, False, True)
                        print('H04 - analyst membership restored and committed')
                    except BaseException:
                        print('STOP: membership restoration failed; use documented recovery after checking state')
                        raise
            require(request('GET', ME, token=a)[0] == 401, 'revoked_token_resurrected')
            a2 = login(EMAIL, analyst, UID); tokens.append(a2)
            check_me(d, 1)
            print('H04 PASS - old token stays invalid; fresh analyst login works')
        # The real server is external; user restarts it in its own terminal.
        input('In server terminal: Ctrl+C, restart the SAME 8002 hardened app; then press Enter here: ')
        assert_server()
        for t in (a2, d):
            require(request('GET', ME, token=t)[0] == 401, 'old_token_accepted_after_restart')
        print('H05 PASS - pre-restart sessions rejected')
        a3 = login(EMAIL, analyst, UID); tokens.append(a3)
        require(request('POST', LOGOUT, token=a3)[0] == 200, 'logout_failed')
        require(request('GET', ME, token=a3)[0] == 401, 'logout_token_accepted')
        print('H06 PASS - new login and logout after restart')
        print('4.4.H LIVE AUTH LIFECYCLE VERIFIED - STIX NOT ENABLED')
    finally:
        admin = analyst = demo = None
        for t in tokens:
            try: request('POST', LOGOUT, token=t)
            except Exception: pass


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print('FAIL:', type(exc).__name__, str(exc) if type(exc) is RuntimeError else '')
        print('Check Analyst membership state before retrying; see README_4_4_H.md.')
        raise SystemExit(1) from None

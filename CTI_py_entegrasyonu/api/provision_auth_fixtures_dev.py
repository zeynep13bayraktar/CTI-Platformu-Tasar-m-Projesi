"""Offline development account enrollment. No changes to HTTP authentication."""
import base64
import getpass
import hashlib
import hmac
import os
import secrets
import warnings
from api.auth_users_dev import (Credential, actual_store, check_actor, require,
                               HOST, PORT, DB, ITERATIONS)

FIXTURES = (
    (900000000441, 1, 'analyst@example.invalid', 'cti_api_analyst_dev', 'cti-4.4-dev-analyst',
     ['source.document.read', 'stix.object.read', 'taxii.collection.read']),
    (900000000442, 900000000441, 'foreign@example.invalid', 'cti_api_foreign_dev', 'cti-4.4-dev-foreign',
     ['stix.object.read']),
)


def scram_verifier(password):
    # Generated database passwords are ASCII; SASLprep does not alter them.
    salt = secrets.token_bytes(16)
    count = 4096
    salted = hashlib.pbkdf2_hmac('sha256', password.encode('ascii'), salt, count)
    client = hmac.digest(salted, b'Client Key', 'sha256')
    stored = hashlib.sha256(client).digest()
    server = hmac.digest(salted, b'Server Key', 'sha256')
    b64 = lambda v: base64.b64encode(v).decode('ascii')
    return f'SCRAM-SHA-256${count}:{b64(salt)}${b64(stored)}:{b64(server)}'


def app_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, ITERATIONS).hex()


def prompt_password(email, records):
    password = getpass.getpass(f'New APPLICATION password for {email} (12-128 chars): ')
    again = getpass.getpass('Repeat APPLICATION password: ')
    require(12 <= len(password) <= 128 and password == again, 'password_length_or_confirmation')
    require(not any(hmac.compare_digest(app_hash(password, bytes.fromhex(r.salt)), r.password_hash)
                    for r in records), 'password_reuse_between_test_accounts')
    salt = secrets.token_bytes(32)
    return salt.hex(), app_hash(password, salt)


def connect(role, password, readonly):
    import psycopg
    return psycopg.connect(host=HOST, hostaddr=HOST, port=PORT, dbname=DB, user=role,
                           password=password, connect_timeout=8,
                           application_name='cti_auth_fixture_provision_dev',
                           options=f'-c default_transaction_read_only={"on" if readonly else "off"} '
                                   '-c default_transaction_isolation=read\\ committed '
                                   '-c statement_timeout=60000 -c lock_timeout=5000')


def verify_fixture(conn, fixture):
    uid, org, email, role, subject, perms = fixture
    row = conn.execute('''SELECT r.oid,r.rolcanlogin,r.rolinherit,r.rolsuper,r.rolbypassrls,
        r.rolcreaterole,r.rolcreatedb,r.rolreplication,b.enabled,b.db_role_oid=r.oid,
        u.organization_id,u.email,u.auth_subject,u.is_active,u.v2_offboarded,o.is_active,
        o.v2_platform_owner
        FROM pg_roles r JOIN cti.v2_db_actor_bindings b ON b.db_role=r.rolname
        JOIN cti.users u ON u.id=b.user_id JOIN cti.organizations o ON o.id=u.organization_id
        WHERE r.rolname=%s AND u.id=%s''', (role, uid)).fetchone()
    require(row is not None and row[2:] == (True,False,False,False,False,False,True,True,
                                           org,email,subject,True,False,True,org==1), 'fixture_identity_mismatch')
    grants = conn.execute('''SELECT p.rolname,m.admin_option,m.inherit_option,m.set_option
        FROM pg_auth_members m JOIN pg_roles p ON p.oid=m.roleid
        WHERE m.member=%s::oid''', (row[0],)).fetchall()
    require(grants == [('cti_tenant_reader',False,True,True)], 'fixture_role_grants_mismatch')
    members = conn.execute('''SELECT organization_id,enabled,expires_at FROM cti.v2_org_memberships
        WHERE user_id=%s''', (uid,)).fetchall()
    require(members == [(org,True,None)], 'fixture_membership_mismatch')
    actual = conn.execute('''SELECT code FROM cti.permissions WHERE cti.v2_has_permission(%s,%s,code)
        ORDER BY code COLLATE "C"''', (uid,org)).fetchall()
    require([r[0] for r in actual] == perms, 'fixture_permissions_mismatch')
    return row[0], row[1]


def verify_reads(record):
    with connect(record.db_role, record.db_password, True) as conn:
        row = conn.execute('''SELECT session_user,current_user,cti.v2_actor_id(),
            row_security_active('cti.stix_object_versions'::regclass),
            current_setting('transaction_read_only'),current_setting('transaction_isolation')''').fetchone()
        require(row == (record.db_role,record.db_role,record.user_id,True,'on','read committed'), 'read_identity_mismatch')
        return conn.execute('SELECT count(*) FROM cti.stix_object_versions').fetchone()[0]


def main():
    import psycopg
    from psycopg import sql
    require(os.name == 'nt', 'Windows_required')
    require(not any(k.upper().startswith('PG') for k in os.environ), 'unexpected_pg_environment')
    warnings.simplefilter('error', getpass.GetPassWarning)
    store = actual_store()
    records = store.load_all()
    require({r.user_id for r in records}.issubset({1,900000000441,900000000442}), 'unexpected_vault_users')
    demo = next((r for r in records if r.user_id == 1), None)
    require(demo is not None and (demo.organization_id,demo.email,demo.db_role)==(1,'demo@example.invalid','cti_api_demo_login'), 'demo_missing')
    check_actor(demo.db_role,demo.db_password,demo.user_id,demo.db_role_oid)
    admin_password = getpass.getpass('Test PostgreSQL postgres password: ')
    with connect('postgres', admin_password, False) as conn:
        admin_password = None
        require(conn.execute('''SELECT current_database(),current_setting('port'),session_user,current_user,
            host(inet_server_addr()),current_setting('transaction_isolation')''').fetchone()
            == (DB,str(PORT),'postgres','postgres','127.0.0.1','read committed'), 'admin_context_mismatch')
        require(conn.execute("SELECT current_setting('listen_addresses')").fetchone()[0]
                in ('127.0.0.1','localhost'), 'nonlocal_server_listen_stop')
        hba = conn.execute("SELECT type,auth_method,error FROM pg_hba_file_rules").fetchall()
        require(bool(hba) and all(err is None for _,_,err in hba), 'hba_parse_error')
        host_methods = [method for kind,method,_ in hba if kind and kind.startswith('host')]
        require('scram-sha-256' in host_methods and all(m in ('scram-sha-256','reject') for m in host_methods),
                'hba_requires_scram_review')
        # Confirm exact account catalog before touching PostgreSQL passwords.
        require(conn.execute('SELECT count(*) FROM cti.users').fetchone()[0] == 3, 'unexpected_db_users')
        states = [verify_fixture(conn,f) for f in FIXTURES]
        print('C2.1 PASS - expected identity, membership, permissions and OID')
        # Publish encrypted credentials first. If transaction is interrupted, NOLOGIN
        # roles can resume with the same record; never replace a live password.
        for fixture,(oid,canlogin) in zip(FIXTURES,states):
            uid,org,email,role,_,_ = fixture
            record = next((r for r in records if r.user_id == uid),None)
            if record is None:
                require(not canlogin,'login_role_without_vault_record_stop')
                salt,digest = prompt_password(email,records)
                record = Credential(uid,org,email,role,oid,salt,digest,secrets.token_urlsafe(36))
                store.add(record)
                records = store.load_all()
            require((record.organization_id,record.email,record.db_role,record.db_role_oid)==(org,email,role,oid), 'stored_fixture_identity_mismatch')
            require(record in store.load_all(), 'fixture_roundtrip_mismatch')
            if not canlogin:
                # Only a SCRAM verifier is sent in SQL, never the raw DB password.
                conn.execute(sql.SQL('ALTER ROLE {} WITH LOGIN PASSWORD {}').format(
                    sql.Identifier(role),sql.Literal(scram_verifier(record.db_password))))
        print('C2.2 PASS - three DPAPI records; login activation ready')
    print('C2.3 PASS - role activation committed')
    records = store.load_all()
    require(len(records)==3,'unexpected_vault_count')
    counts = {}
    for record in records:
        check_actor(record.db_role,record.db_password,record.user_id,record.db_role_oid)
        counts[record.user_id] = verify_reads(record)
        print(f'C2.4 PASS - user={record.user_id} role={record.db_role} RLS=on visible={counts[record.user_id]}')
    require(counts[1] in (1,31796) and counts[900000000441]==counts[1] and counts[900000000442]==0, 'unexpected_visibility')
    # Confirm new roles actually require authentication (no trust rule).
    for record in records:
        if record.user_id==1:
            continue
        try:
            with connect(record.db_role,secrets.token_urlsafe(36),True):
                pass
        except psycopg.OperationalError:
            # Valid login must still work; reject general outages as evidence.
            check_actor(record.db_role,record.db_password,record.user_id,record.db_role_oid)
        else:
            raise RuntimeError('incorrect_password_accepted_stop')
    print('C2.5 PASS - incorrect DB passwords rejected; valid connections rechecked')
    print('4.4.C DEV FIXTURES VERIFIED - HTTP AUTH UNCHANGED')


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',type(exc).__name__,'SQLSTATE:',getattr(exc,'sqlstate',None))
        print('Stop. Do not delete vault records, rerun C1, or rotate roles manually.')
        raise SystemExit(1) from None

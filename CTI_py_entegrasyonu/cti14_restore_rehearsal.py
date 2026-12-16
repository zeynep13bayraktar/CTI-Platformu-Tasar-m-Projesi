"""Stage 14: local backup/restore rehearsal only. No migration or live DB writes."""
from __future__ import annotations
import getpass
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import warnings

HOST = '127.0.0.1'
DB = 'cti_platformu_vt'
SOURCE_PORT = 5432
REHEARSAL_PORT = 55433
BIN = Path(r'C:\Program Files\PostgreSQL\18\bin')
BOOTSTRAP_ROLE = 'postgres'
BOOTSTRAP_OID = 10


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def binary(name):
    p = BIN / (name + '.exe')
    require(p.is_file(), 'Missing PostgreSQL binary: ' + name)
    return str(p)


def run(name, args, password=None):
    env = os.environ.copy()
    if password is not None:
        env['PGPASSWORD'] = password  # child process only; never a command argument or file
    result = subprocess.run([binary(name), *map(str, args)], env=env, check=False)
    require(result.returncode == 0, f'{name} failed, exit={result.returncode}')


def connect_args(port, user, db):
    require(port in (SOURCE_PORT, REHEARSAL_PORT), 'Unexpected port')
    return ['-h', HOST, '-p', str(port), '-U', user, '-d', db, '-w']


def digest(rows):
    return hashlib.sha256(json.dumps(rows, default=str, ensure_ascii=False,
        separators=(',', ':')).encode('utf-8')).hexdigest()


QUERIES = {
    'relations': """SELECT c.relname,c.relkind,pg_get_userbyid(c.relowner),c.relrowsecurity,c.relforcerowsecurity,
      ARRAY(SELECT a::text FROM unnest(c.relacl) a ORDER BY a::text),c.reloptions
      FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' ORDER BY c.relname""",
    'columns': """SELECT c.relname,a.attnum,a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,
      a.attidentity,a.attgenerated,pg_get_expr(d.adbin,d.adrelid),
      ARRAY(SELECT x::text FROM unnest(a.attacl) x ORDER BY x::text)
      FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
      LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
      WHERE n.nspname='cti' AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum""",
    'constraints': """SELECT c.relname,k.conname,pg_get_constraintdef(k.oid),k.convalidated
      FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='cti' ORDER BY c.relname,k.conname""",
    'functions': """SELECT p.oid::regprocedure::text,pg_get_userbyid(p.proowner),pg_get_functiondef(p.oid),
      ARRAY(SELECT a::text FROM unnest(p.proacl) a ORDER BY a::text)
      FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti'
      ORDER BY p.oid::regprocedure::text""",
    'policies': """SELECT tablename,policyname,permissive,ARRAY(SELECT r::text FROM unnest(roles) r ORDER BY r::text),cmd,qual,with_check
      FROM pg_policies WHERE schemaname='cti' ORDER BY tablename,policyname""",
    'indexes': "SELECT tablename,indexname,indexdef FROM pg_indexes WHERE schemaname='cti' ORDER BY tablename,indexname",
    'views': "SELECT viewname,definition FROM pg_views WHERE schemaname='cti' ORDER BY viewname",
    'triggers': """SELECT c.relname,t.tgname,t.tgenabled,pg_get_triggerdef(t.oid) FROM pg_trigger t
      JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='cti' AND NOT t.tgisinternal ORDER BY c.relname,t.tgname""",
    'schema_acl': """SELECT pg_get_userbyid(nspowner),ARRAY(SELECT a::text FROM unnest(nspacl) a ORDER BY a::text)
      FROM pg_namespace WHERE nspname='cti'""",
    'sequence_definitions': """SELECT sequencename,data_type::text,start_value,min_value,max_value,increment_by,cycle,cache_size
      FROM pg_sequences WHERE schemaname='cti' ORDER BY sequencename""",
}


def prepare_role_restore(original, destination):
    """Preserve dump bytes and grantors; omit only the already-created bootstrap role."""
    require(original != destination and not destination.exists(), 'Role restore copy must be new')
    lines = original.read_bytes().splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines) if line.rstrip(b'\r\n') in
               (b'CREATE ROLE postgres;', b'CREATE ROLE "postgres";')]
    require(len(matches) == 1, 'Expected exactly one standalone CREATE ROLE postgres in role dump')
    del lines[matches[0]]
    with destination.open('xb') as out:
        out.write(b''.join(lines))


def check_bootstrap(connection):
    row = connection.execute("SELECT oid::int,rolsuper,rolcanlogin FROM pg_roles WHERE rolname='postgres'").fetchone()
    require(row == (BOOTSTRAP_OID,True,True), 'postgres must be the original bootstrap superuser (OID 10)')


def snapshot(port, user, password, bootstrap, cluster=None):
    import psycopg
    from psycopg import sql
    with psycopg.connect(host=HOST,hostaddr=HOST,port=port,dbname=DB,user=user,password=password,
        connect_timeout=10,options=r'-c default_transaction_read_only=on -c default_transaction_isolation=repeatable\ read -c statement_timeout=180000 -c lock_timeout=5000') as c:
        guard = c.execute("""SELECT current_database(),current_setting('port'),session_user,current_user,
          inet_server_addr()::text,current_setting('transaction_read_only'),current_setting('transaction_isolation'),
          current_setting('data_directory'),current_setting('server_version_num')::int""").fetchone()
        require(guard[:4] == (DB,str(port),user,user) and guard[4] in (HOST,HOST+'/32')
                and guard[5:7] == ('on','repeatable read') and 180000 <= guard[8] < 190000, 'Snapshot guard failed')
        if port == REHEARSAL_PORT:
            require(cluster is not None and Path(guard[7]).resolve() == cluster.resolve(), 'Wrong rehearsal cluster')
        else:
            require(port == SOURCE_PORT and user == 'postgres', 'Wrong source')
            require(not c.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend')").fetchone()[0], 'Close other main DB connections before rehearsal')
        require(bootstrap == BOOTSTRAP_ROLE, 'Unexpected bootstrap role')
        check_bootstrap(c)
        c.execute("SET LOCAL search_path=pg_catalog,cti,pg_temp")
        c.execute("SET LOCAL timezone='UTC'")
        c.execute("SET LOCAL DateStyle='ISO, YMD'")
        c.execute("SET LOCAL bytea_output='hex'")
        c.execute("SET LOCAL extra_float_digits=3")
        require(not c.execute("""SELECT EXISTS(SELECT 1 FROM pg_database d JOIN pg_tablespace s ON s.oid=d.dattablespace
          WHERE d.datname=current_database() AND s.spcname<>'pg_default') OR EXISTS(SELECT 1 FROM pg_class x
          JOIN pg_namespace n ON n.oid=x.relnamespace JOIN pg_tablespace s ON s.oid=x.reltablespace
          WHERE n.nspname='cti' AND s.spcname<>'pg_default')""").fetchone()[0], 'Custom tablespace needs separate plan')
        tables = [r[0] for r in c.execute("""SELECT relname FROM pg_class x JOIN pg_namespace n ON n.oid=x.relnamespace
          WHERE n.nspname='cti' AND relkind IN ('r','p') ORDER BY relname""")]
        require(len(tables)==56, 'Source/restore catalog differs from T140 (56 tables)')
        catalog = {k:digest(c.execute(q).fetchall()) for k,q in QUERIES.items()}
        data = {}
        for t in tables:
            q = sql.SQL("SELECT count(*),md5(coalesce(string_agg(h,'' ORDER BY h COLLATE \"C\"),'')) FROM (SELECT md5(to_jsonb(t)::text) h FROM {} t) x").format(sql.Identifier('cti',t))
            data[t] = list(c.execute(q).fetchone())
        require(data['users'][0]==0 and data['v2_db_actor_bindings'][0]==0, 'User/binding baseline changed')
        seq = {}
        for (s,) in c.execute("SELECT sequencename FROM pg_sequences WHERE schemaname='cti' ORDER BY sequencename"):
            seq[s] = list(c.execute(sql.SQL('SELECT last_value,is_called FROM {}').format(sql.Identifier('cti',s))).fetchone())
        roles = c.execute("""SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,
          rolconnlimit,rolvaliduntil::text,rolbypassrls,rolconfig FROM pg_roles ORDER BY rolname""").fetchall()
        memberships = c.execute("""SELECT r.rolname,u.rolname,g.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m
          JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles u ON u.oid=m.member
          JOIN pg_roles g ON g.oid=m.grantor ORDER BY 1,2,3,4,5,6""").fetchall()
        return {'catalog':catalog,'data':data,'sequences':seq,'roles':digest(roles),'memberships':digest(memberships)}


def compare(a,b,label):
    diffs=[]
    for section in ('catalog','data','sequences'):
        diffs.extend(section+':'+k for k in sorted(set(a[section])|set(b[section])) if a[section].get(k)!=b[section].get(k))
    diffs.extend(k for k in ('roles','memberships') if a[k]!=b[k])
    require(not diffs, label+' mismatch: '+', '.join(diffs))


def main():
    require(os.name=='nt','Windows rehearsal only')
    require(not any(k.upper().startswith('PG') for k in os.environ),'Unset PG* environment variables before running')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        require(probe.connect_ex((HOST,REHEARSAL_PORT))!=0,'Port 55433 is already in use; do not stop an unknown server')
    for name in ('pg_dump','pg_dumpall','pg_restore','psql','initdb','pg_ctl'):
        binary(name)
    print('Source: 127.0.0.1:5432/cti_platformu_vt (read only)')
    print('New isolated cluster: 127.0.0.1:55433; no changes to 55432')
    print('Stop API, UI, collectors, other writers. Keep backup/roles files private.')
    require(input('Type REHEARSE-14 to continue: ').strip()=='REHEARSE-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    source_password=getpass.getpass('MAIN postgres password: ')
    suffix=secrets.token_hex(8)
    bootstrap=BOOTSTRAP_ROLE
    root=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'/suffix
    root.mkdir(parents=True,exist_ok=False)
    cluster=root/'cluster'
    dump=root/'main_before_14.dump'
    roles=root/'roles_without_passwords.sql'
    restore_roles=root/'roles_restore_bootstrap.sql'
    print('Private rehearsal directory:',root,flush=True)
    before=snapshot(SOURCE_PORT,'postgres',source_password,bootstrap)
    print('T146 PASS - main read-only snapshot; 56 CTI tables; zero users/bindings',flush=True)
    run('pg_dump',[*connect_args(SOURCE_PORT,'postgres',DB),'-Fc','--create','-f',dump],source_password)
    # Role catalog only, not password verifiers. No cluster tablespace definitions.
    run('pg_dumpall',['-h',HOST,'-p',str(SOURCE_PORT),'-U','postgres','-l','postgres','-w','--roles-only','--no-role-passwords','-f',roles],source_password)
    require(dump.stat().st_size>0 and roles.stat().st_size>0,'Empty backup file')
    prepare_role_restore(roles,restore_roles)
    run('pg_restore',['-l','-f',root/'backup_catalog.txt',dump])
    print('T147 PASS - backup and role definitions written; archive catalog readable',flush=True)
    # initdb creates a new cluster only; no password file. Use a NEW local password.
    print('Choose a NEW rehearsal-only admin password at initdb prompts; remember it for next prompt.',flush=True)
    run('initdb',['-D',cluster,'--locale=C','--encoding=UTF8','--auth=scram-sha-256','-U',bootstrap,'-W'])
    rehearsal_password=getpass.getpass('Repeat the NEW rehearsal admin password: ')
    started=False
    try:
        run('pg_ctl',['-D',cluster,'-l',root/'server.log','-o',f'-p {REHEARSAL_PORT} -h {HOST}','-w','start'])
        started=True
        import psycopg
        with psycopg.connect(host=HOST,hostaddr=HOST,port=REHEARSAL_PORT,dbname='postgres',user=bootstrap,password=rehearsal_password,connect_timeout=10) as c:
            g=c.execute("SELECT current_setting('data_directory'),current_setting('port'),session_user,inet_server_addr()::text").fetchone()
            require(Path(g[0]).resolve()==cluster.resolve() and g[1:3]==(str(REHEARSAL_PORT),bootstrap) and g[3] in (HOST,HOST+'/32'),'Wrong target cluster')
            check_bootstrap(c)
        print('T148 PASS - fresh isolated cluster identity and bootstrap postgres verified',flush=True)
        run('psql',['-X',*connect_args(REHEARSAL_PORT,bootstrap,'postgres'),'-v','ON_ERROR_STOP=1','-f',restore_roles],rehearsal_password)
        print('T148A PASS - role SQL replayed with original grantors; bootstrap CREATE omitted only',flush=True)
        run('pg_restore',[*connect_args(REHEARSAL_PORT,bootstrap,'postgres'),'--exit-on-error','--create',dump],rehearsal_password)
        restored=snapshot(REHEARSAL_PORT,bootstrap,rehearsal_password,bootstrap,cluster)
        compare(before,restored,'Restored CTI snapshot')
        print('T149 PASS - all CTI table fingerprints, sequences and selected schema/ACL and role checks match',flush=True)
        after=snapshot(SOURCE_PORT,'postgres',source_password,bootstrap)
        compare(before,after,'Source before/after')
        print('T150 PASS - checked main snapshot unchanged',flush=True)
        (root/'verified.json').write_text(json.dumps({'source_db':DB,'source_port':SOURCE_PORT,'rehearsal_port':REHEARSAL_PORT,'bootstrap_role':bootstrap,'cluster':str(cluster),'backup':str(dump),'checks':'T146-T150 including T148A and grantor comparison'},indent=2),encoding='utf-8')
    finally:
        if started:
            run('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
    print('T151 PASS - isolated cluster stopped; backup and rehearsal retained locally',flush=True)
    print('Rehearsal admin role:',bootstrap,flush=True)
    print('STAGE 14 BACKUP RESTORE REHEARSAL VERIFIED - NO MIGRATION APPLIED',flush=True)


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        # psycopg or subprocess errors can contain sensitive connection details; no traceback.
        print('FAIL:',str(exc) if type(exc) is RuntimeError else type(exc).__name__)
        print('Do not retry blindly or delete any database. Private rehearsal directory is retained if created.')
        raise SystemExit(1) from None

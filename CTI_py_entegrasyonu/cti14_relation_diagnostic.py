"""Inspect the retained second rehearsal. No restore, DDL/DML, or acceptance marker."""
from __future__ import annotations
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import warnings

from cti14_restore_rehearsal import (
    HOST, DB, SOURCE_PORT, REHEARSAL_PORT, BOOTSTRAP_ROLE, QUERIES,
    check_bootstrap, require, snapshot, run, binary, compare, digest,
)

RUN_ID = '80c8d1a405b4d64f'  # Exact retained second attempt, never the first failed restore.
FIELDS = ('name', 'kind', 'owner', 'rls', 'force_rls', 'acl', 'reloptions')


def safe_role(value):
    if re.fullmatch(r'(?:postgres|cti_[a-zA-Z0-9_]+|pg_[a-zA-Z0-9_]+)', value or ''):
        return value
    return 'role#' + hashlib.sha256(str(value).encode()).hexdigest()[:12]


def safe_acl(value):
    # ACL item format: grantee=privileges/grantor. Unknown names/format are hashed.
    if isinstance(value, str):
        m = re.fullmatch(r'([a-zA-Z0-9_]*?)=([a-zA-Z*]*)/([a-zA-Z0-9_]+)', value)
        if m:
            grantee, privileges, grantor = m.groups()
            return f'{safe_role(grantee) if grantee else "PUBLIC"}={privileges}/{safe_role(grantor)}'
    return 'acl#' + digest(value)[:12]


def safe_option(value):
    if isinstance(value, str) and re.fullmatch(r'[a-zA-Z0-9_.]+=(?:true|false|on|off|-?\d+(?:\.\d+)?)', value):
        return value
    return 'option#' + digest(value)[:12]


def field_value(field, value):
    if field == 'acl':
        return [safe_acl(v) for v in value] if value is not None else None
    if field == 'reloptions':
        return [safe_option(v) for v in value] if value is not None else None
    if field == 'owner':
        return safe_role(value)
    return value


def relation_differences(left, right):
    a = {r[0]: r for r in left}; b = {r[0]: r for r in right}
    require(len(a) == len(left) and len(b) == len(right), 'Duplicate relation names')
    output = []
    for name in sorted(a.keys() | b.keys()):
        if name not in a or name not in b:
            output.append({'relation':name,'field':'presence','main':name in a,'rehearsal':name in b})
            continue
        require(len(a[name]) == len(b[name]) == len(FIELDS), 'Unexpected relation projection')
        for i, field in enumerate(FIELDS[1:],1):
            if a[name][i] != b[name][i]:
                output.append({'relation':name,'field':field,'main':field_value(field,a[name][i]),
                               'rehearsal':field_value(field,b[name][i])})
    if not output and left != right:
        output.append({'field':'row_order_only','main_count':len(left),'rehearsal_count':len(right)})
    return output


def read_relations(port, password, cluster):
    import psycopg
    with psycopg.connect(host=HOST,hostaddr=HOST,port=port,dbname=DB,user=BOOTSTRAP_ROLE,password=password,
            connect_timeout=10,options=r'-c default_transaction_read_only=on -c default_transaction_isolation=repeatable\ read -c statement_timeout=180000 -c lock_timeout=5000') as c:
        g = c.execute("""SELECT current_database(),current_setting('port'),session_user,current_user,
            inet_server_addr()::text,current_setting('transaction_read_only'),current_setting('transaction_isolation'),
            current_setting('data_directory'),current_setting('server_version_num')::int""").fetchone()
        require(g[:4] == (DB,str(port),BOOTSTRAP_ROLE,BOOTSTRAP_ROLE) and g[4] in (HOST,HOST+'/32')
                and g[5:7] == ('on','repeatable read') and 180000 <= g[8] < 190000, 'Relation diagnostic guard failed')
        if port == REHEARSAL_PORT:
            require(Path(g[7]).resolve() == cluster.resolve(), 'Wrong rehearsal data directory')
        else:
            require(port == SOURCE_PORT and Path(g[7]).resolve() != cluster.resolve(), 'Wrong main cluster')
        check_bootstrap(c)
        c.execute('SET LOCAL search_path=pg_catalog,cti,pg_temp')
        c.execute("SET LOCAL timezone='UTC'")
        c.execute("SET LOCAL DateStyle='ISO, YMD'")
        c.execute("SET LOCAL bytea_output='hex'")
        c.execute('SET LOCAL extra_float_digits=3')
        return c.execute(QUERIES['relations']).fetchall()


def mismatch_keys(a,b):
    diffs=[]
    for section in ('catalog','data','sequences'):
        diffs.extend(section+':'+k for k in sorted(a[section].keys() | b[section].keys())
                     if a[section].get(k) != b[section].get(k))
    diffs.extend(k for k in ('roles','memberships') if a[k] != b[k])
    return diffs


def main():
    require(os.name=='nt','Windows diagnostic only')
    require(not any(k.upper().startswith('PG') for k in os.environ),'Unset PG* environment variables')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'
    root=base/RUN_ID
    cluster=root/'cluster'
    require(root.resolve().parent == base.resolve() and cluster.resolve().parent == root.resolve(), 'Unexpected rehearsal path')
    require((cluster/'PG_VERSION').is_file() and (cluster/'PG_VERSION').read_text().strip()=='18'
            and (root/'main_before_14.dump').is_file() and (root/'roles_restore_bootstrap.sql').is_file(), 'Retained rehearsal files missing')
    require(not (root/'verified.json').exists(), 'Unexpected accepted rehearsal marker')
    binary('pg_ctl')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        require(probe.connect_ex((HOST,REHEARSAL_PORT))!=0,'Port 55433 in use; do not stop unknown server')
    require(not (cluster/'postmaster.pid').exists(),'Existing postmaster.pid; inspect manually, do not remove')
    print('Read-only diagnostic: main 5432 and retained rehearsal 55433/'+RUN_ID,flush=True)
    print('Stop other main DB clients/writers; do not restore or delete any database.',flush=True)
    require(input('Type DIAGNOSE-14: ').strip()=='DIAGNOSE-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    main_password=getpass.getpass('MAIN postgres password: ')
    clone_password=getpass.getpass('SECOND rehearsal postgres password (80c8...): ')
    before=snapshot(SOURCE_PORT,BOOTSTRAP_ROLE,main_password,BOOTSTRAP_ROLE)
    source_rows=read_relations(SOURCE_PORT,main_password,cluster)
    require(digest(source_rows)==before['catalog']['relations'],'Source relation snapshot changed before diagnostic')
    print('T149D0 PASS - current main read-only baseline',flush=True)
    started=False
    try:
        run('pg_ctl',['-D',cluster,'-l',root/'diagnostic_server.log','-o',f'-p {REHEARSAL_PORT} -h {HOST}','-w','start'])
        started=True
        restored=snapshot(REHEARSAL_PORT,BOOTSTRAP_ROLE,clone_password,BOOTSTRAP_ROLE,cluster)
        restored_rows=read_relations(REHEARSAL_PORT,clone_password,cluster)
        require(digest(restored_rows)==restored['catalog']['relations'],'Rehearsal relation snapshot changed before diagnostic')
        print('T149D1 relation counts: main='+str(len(source_rows))+' rehearsal='+str(len(restored_rows)),flush=True)
        diffs=mismatch_keys(before,restored)
        print('T149D2 mismatches: '+(', '.join(diffs) if diffs else 'none'),flush=True)
        details=relation_differences(source_rows,restored_rows)
        print('T149D3 relation field differences: '+str(len(details)),flush=True)
        for difference in details:
            print(json.dumps(difference,ensure_ascii=True,sort_keys=True),flush=True)
    finally:
        if started:
            run('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
    after=snapshot(SOURCE_PORT,BOOTSTRAP_ROLE,main_password,BOOTSTRAP_ROLE)
    compare(before,after,'Current main diagnostic before/after')
    print('T149D4 PASS - current main unchanged across this diagnostic; rehearsal stopped',flush=True)
    print('STAGE 14 RELATION DIAGNOSTIC COMPLETE - NOT RESTORE ACCEPTANCE',flush=True)


if __name__=='__main__':
    try:
        main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',str(exc) if type(exc) is RuntimeError else type(exc).__name__)
        print('Do not retry blindly, restore, or delete any database.')
        raise SystemExit(1) from None

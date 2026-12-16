"""Read-only revalidation of the retained second stage-14 restore, not migration."""
from __future__ import annotations
import getpass
import json
import os
from pathlib import Path
import socket
import warnings
from cti14_restore_rehearsal import (HOST, DB, SOURCE_PORT, REHEARSAL_PORT,
    BOOTSTRAP_ROLE, QUERIES, check_bootstrap, require, snapshot, run, binary,
    compare, digest)
from cti14_relation_diagnostic import RUN_ID

TABLES = frozenset('audit_logs retention_policies taxii_sync_state v2_cve_source_observations v2_cve_source_snapshots v2_ingest_service_events v2_privileged_baseline_quarantine v2_root_transition_events'.split())
SEQUENCES = frozenset('data_sources_id_seq organizations_id_seq permissions_id_seq retention_policies_id_seq taxii_api_roots_id_seq taxii_collection_objects_id_seq taxii_peers_id_seq taxii_sync_state_id_seq'.split())
EXPECTED = TABLES | SEQUENCES
# Separate raw NULL flag from a genuinely empty array; do not coalesce empty ACL.
ACL_QUERY = """SELECT c.relname,c.relkind,pg_get_userbyid(c.relowner),c.relacl IS NULL,
 ARRAY(SELECT a::text FROM unnest(c.relacl) a ORDER BY a::text),
 ARRAY(SELECT a::text FROM unnest(CASE WHEN c.relkind IN ('r','p','v','m','f','S')
 THEN coalesce(c.relacl,acldefault(CASE WHEN c.relkind='S' THEN 's'::\"char\" ELSE 'r'::\"char\" END,c.relowner))
 ELSE c.relacl END) a ORDER BY a::text)
 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' ORDER BY c.relname"""
# Also distinguish NULL vs empty for previously compared column/function/schema ACLs.
EXTRA = {
 'column_acl_nulls': """SELECT c.relname,a.attnum,a.attacl IS NULL FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='cti' AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum""",
 'function_acl_nulls': """SELECT p.oid::regprocedure::text,p.proacl IS NULL FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' ORDER BY p.oid::regprocedure::text""",
 'schema_acl_nulls': "SELECT nspacl IS NULL FROM pg_namespace WHERE nspname='cti'",
 'default_acl': """SELECT pg_get_userbyid(d.defaclrole),coalesce(n.nspname,''),d.defaclobjtype,ARRAY(SELECT x::text FROM unnest(d.defaclacl) x ORDER BY x::text) FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid=d.defaclnamespace ORDER BY 1,2,3""",
}

def indexed(rows, label):
    out={row[0]:row for row in rows}
    require(len(out)==len(rows), 'Duplicate '+label)
    return out


def verify_acl(raw_a, raw_b, acl_a, acl_b):
    a,b=indexed(raw_a,'main relation'),indexed(raw_b,'clone relation')
    x,y=indexed(acl_a,'main ACL'),indexed(acl_b,'clone ACL')
    require(a.keys()==b.keys()==x.keys()==y.keys() and len(a)==225,'Relation inventory changed')
    differences=set()
    for name in a:
        l,r,la,ra=a[name],b[name],x[name],y[name]
        require(len(l)==len(r)==7 and len(la)==len(ra)==6,'Unexpected catalog projection')
        require(l[:3]==la[:3] and r[:3]==ra[:3] and l[5]==la[4] and r[5]==ra[4],'ACL query mismatch: '+name)
        require(l[:5]==r[:5] and l[6:]==r[6:],'Non-ACL difference: '+name)
        require(la[5]==ra[5],'Resolved ACL differs: '+name)
        if l[5]!=r[5] or la[3]!=ra[3]:
            require(name in EXPECTED,'Unexpected raw ACL difference: '+name)
            expected_kind='S' if name in SEQUENCES else 'r'
            expected_acl=['postgres=rwU/postgres' if name in SEQUENCES else 'postgres=arwdDxtm/postgres']
            require(l[1]==expected_kind and l[2]=='postgres','Unexpected kind or owner: '+name)
            require(la[3] is False and ra[3] is True and la[4]==expected_acl and ra[4]==[]
                and la[5]==ra[5]==expected_acl,'Not explicit-owner-default vs SQL NULL: '+name)
            differences.add(name)
    require(differences==EXPECTED,'Expected exact 16 reported ACL representation differences')
    return sorted(differences)


def read_extended(port,password,cluster):
    import psycopg
    with psycopg.connect(host=HOST,hostaddr=HOST,port=port,dbname=DB,user=BOOTSTRAP_ROLE,password=password,
            connect_timeout=10,options=r'-c default_transaction_read_only=on -c default_transaction_isolation=repeatable\ read -c statement_timeout=180000 -c lock_timeout=5000') as c:
        g=c.execute("""SELECT current_database(),current_setting('port'),session_user,current_user,inet_server_addr()::text,
        current_setting('transaction_read_only'),current_setting('transaction_isolation'),current_setting('data_directory'),current_setting('server_version_num')::int""").fetchone()
        require(g[:4]==(DB,str(port),BOOTSTRAP_ROLE,BOOTSTRAP_ROLE) and g[4] in (HOST,HOST+'/32') and g[5:7]==('on','repeatable read') and 180000<=g[8]<190000,'ACL read guard failed')
        if port==REHEARSAL_PORT:
            require(Path(g[7]).resolve()==cluster.resolve(),'Wrong rehearsal cluster')
        else:
            require(port==SOURCE_PORT and Path(g[7]).resolve()!=cluster.resolve(),'Wrong source cluster')
        check_bootstrap(c)
        c.execute('SET LOCAL search_path=pg_catalog,cti,pg_temp')
        c.execute("SET LOCAL timezone='UTC'")
        c.execute("SET LOCAL DateStyle='ISO, YMD'")
        c.execute("SET LOCAL bytea_output='hex'")
        c.execute('SET LOCAL extra_float_digits=3')
        raw=c.execute(QUERIES['relations']).fetchall()
        acl=c.execute(ACL_QUERY).fetchall()
        extra={k:digest(c.execute(q).fetchall()) for k,q in EXTRA.items()}
        return raw,acl,extra


def collect(port,password,cluster):
    snap=snapshot(port,BOOTSTRAP_ROLE,password,BOOTSTRAP_ROLE,cluster if port==REHEARSAL_PORT else None)
    raw,acl,extra=read_extended(port,password,cluster)
    require(digest(raw)==snap['catalog']['relations'],'Raw relation snapshot changed during recheck')
    return snap,raw,acl,extra


def check_pair(source,clone):
    a,raw_a,acl_a,extra_a=source
    b,raw_b,acl_b,extra_b=clone
    names=verify_acl(raw_a,raw_b,acl_a,acl_b)
    require(extra_a==extra_b,'Additional ACL NULL/default ACL catalog mismatch')
    # Only substitute the raw relation hash AFTER every row and expected difference has been checked.
    comparable={**b,'catalog':{**b['catalog'],'relations':a['catalog']['relations']}}
    compare(a,comparable,'Current source vs retained rehearsal')
    return names


def main():
    require(os.name=='nt','Windows recheck only')
    require(not any(k.upper().startswith('PG') for k in os.environ),'Unset PG* environment variables')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'
    root=base/RUN_ID; cluster=root/'cluster'; marker=root/'verified_acl_recheck.json'
    require(root.resolve().parent==base.resolve() and cluster.resolve().parent==root.resolve(),'Unexpected rehearsal path')
    require((cluster/'PG_VERSION').is_file() and (cluster/'PG_VERSION').read_text().strip()=='18' and (root/'main_before_14.dump').is_file() and (root/'roles_restore_bootstrap.sql').is_file(),'Retained rehearsal missing')
    require(not marker.exists() and not (root/'verified.json').exists(),'Acceptance marker exists; do not rerun blindly')
    for name in ('pg_ctl','pg_restore'): binary(name)
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        require(probe.connect_ex((HOST,REHEARSAL_PORT))!=0,'Port 55433 in use')
    require(not (cluster/'postmaster.pid').exists(),'Existing postmaster.pid; inspect manually')
    print('Read-only recheck: main 5432 and retained second rehearsal 55433/'+RUN_ID,flush=True)
    require(input('Type VERIFY-ACL-14: ').strip()=='VERIFY-ACL-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    main_password=getpass.getpass('MAIN postgres password: ')
    clone_password=getpass.getpass('SECOND rehearsal postgres password (80c8...): ')
    source=collect(SOURCE_PORT,main_password,cluster)
    print('T149V0 PASS - current main baseline',flush=True)
    run('pg_restore',['-l','-f',os.devnull,root/'main_before_14.dump'])
    started=False
    try:
        run('pg_ctl',['-D',cluster,'-l',root/'acl_recheck_server.log','-o',f'-p {REHEARSAL_PORT} -h {HOST}','-w','start'])
        started=True
        clone=collect(REHEARSAL_PORT,clone_password,cluster)
        names=check_pair(source,clone)
        print('T149V1 PASS - exact 16 explicit owner-default vs NULL ACLs; all resolved ACLs and remaining relation fields match',flush=True)
        print('T149V2 PASS - 56 table fingerprints, sequences, remaining catalog, roles/memberships, extra ACL checks match current main',flush=True)
        require(clone==collect(REHEARSAL_PORT,clone_password,cluster),'Rehearsal changed during recheck')
    finally:
        if started: run('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
    require(source==collect(SOURCE_PORT,main_password,cluster),'Main changed during recheck')
    print('T150V PASS - current main before/after checked state unchanged',flush=True)
    print('T151V PASS - retained rehearsal stopped',flush=True)
    record={'source_db':DB,'source_port':SOURCE_PORT,'rehearsal_port':REHEARSAL_PORT,'bootstrap_role':BOOTSTRAP_ROLE,
        'run_id':RUN_ID,'cluster':str(cluster),'backup':str(root/'main_before_14.dump'),
        'checks':'current-state recheck only; exact 16 owner-default ACL representation differences; original T150 not recovered',
        'source_snapshot':source[0],'source_extra_acl_hashes':source[3], 'source_extended_acl_hash':digest(source[2]),
        'rehearsal_snapshot':clone[0],'rehearsal_extra_acl_hashes':clone[3], 'rehearsal_extended_acl_hash':digest(clone[2]), 'acl_representation_differences':names}
    with marker.open('x',encoding='utf-8') as f: json.dump(record,f,indent=2)
    print('STAGE 14 RETAINED RESTORE RECHECK VERIFIED - NO MIGRATION APPLIED',flush=True)


if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as exc:
        print('FAIL:',str(exc) if type(exc) is RuntimeError else type(exc).__name__)
        print('Do not retry blindly, restore, or delete any database.')
        raise SystemExit(1) from None

"""Clone-only MITRE local-read policy candidate. No real approval or persistent migration."""
from __future__ import annotations
import getpass, hashlib, json, os, re, secrets, socket, warnings
from pathlib import Path
from cti14_restore_rehearsal import HOST, DB, SOURCE_PORT, REHEARSAL_PORT, require, run
from cti14_acl_acceptance import collect
from cti14_relation_diagnostic import RUN_ID
from cti14_app_actor_proof import marker_check, guard, connect, actor, one, profile, ORG2, REQ, A, B

ROOT=Path(__file__).resolve().parent
PREFIX='cti14mr_'
GATE='cti.v2_mitre_review_gate_app'
MANIFEST='cti.v2_mitre_local_read_app'
EVENTS='cti.v2_mitre_review_events_app'
MARKING='marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168'
SQL_HASHES={
 '02_mitre_evidence_policy_clone.sql':'2163841044b84e6534843dcef234c3fc1e3f629d17f0e43b50eb2ad5ad316255',
 '03_mitre_local_read_candidate_clone.sql':'0314df988bd3e887e17f8075f51af4c201bfbc2c1db05a0e35b5099d7f40e64c',
}
TRIGGER_TABLES={'data_sources','raw_documents','object_sources','stix_ingestion_items','stix_object_versions','stix_version_conflicts','marking_share_rules','object_markings','object_access_policies','v2_object_restrictions','organizations','v2_common_intel_approvals'}

def clone_name(name): return bool(re.fullmatch(PREFIX+r'[0-9a-f]{16}',name))

def verified_sql(name,text):
    require(name in SQL_HASHES and hashlib.sha256(text.encode('utf-8')).hexdigest()==SQL_HASHES[name],'Candidate SQL differs from packaged text')
    return text

def check_evidence(counts):
    require(tuple(counts)==(4,5,0,31795,32097,32097,31795),'MITRE evidence changed; do not activate candidate')

def check_visibility(rows,expected):
    require(rows==[(expected,)],'Unexpected actor STIX visibility')

def proof(c,cluster,name):
    from psycopg import sql
    guard(c,cluster,name); require(clone_name(name),'Wrong disposable DB name')
    c.execute("SET LOCAL search_path=pg_catalog,cti,pg_temp")
    c.execute("SET LOCAL row_security=on")
    c.execute("SET LOCAL statement_timeout='10min'")
    require(c.execute('SELECT count(*) FROM cti.users').fetchone()==(0,),'Unexpected actor baseline')
    require(c.execute('SELECT id FROM cti.organizations WHERE is_active AND v2_platform_owner').fetchall()==[(1,)],'Unexpected owner')
    for fname in SQL_HASHES:
        # Verify both files before executing either.
        verified_sql(fname,(ROOT/fname).read_text(encoding='utf-8'))
    c.execute(verified_sql('02_mitre_evidence_policy_clone.sql',(ROOT/'02_mitre_evidence_policy_clone.sql').read_text(encoding='utf-8')),prepare=False)
    counts=c.execute('''SELECT (SELECT count(*) FROM pg_temp.pilot_source), (SELECT count(*) FROM pg_temp.pilot_docs), (SELECT count(*) FROM pg_temp.pilot_docs WHERE NOT valid), (SELECT count(*) FROM pg_temp.pilot_target), (SELECT count(*) FROM pg_temp.pilot_links), (SELECT count(*) FROM pg_temp.pilot_verified_links), (SELECT count(*) FROM pg_temp.pilot_eligible)''').fetchone()
    check_evidence(counts)
    require(c.execute('SELECT count(*) FROM pg_temp.pilot_eligible e JOIN cti.object_markings m ON m.version_id=e.version_id WHERE m.marking_ref=%s',(MARKING,)).fetchone()==(31795,),'Marking index mismatch')
    require(c.execute('SELECT count(*) FROM pg_temp.pilot_eligible e JOIN cti.object_markings m ON m.version_id=e.version_id WHERE m.marking_ref<>%s',(MARKING,)).fetchone()==(0,),'Additional marking index entry')
    c.execute(verified_sql('03_mitre_local_read_candidate_clone.sql',(ROOT/'03_mitre_local_read_candidate_clone.sql').read_text(encoding='utf-8')),prepare=False)
    require(c.execute('SELECT active FROM '+GATE+' WHERE singleton').fetchone()==(False,),'Candidate not inactive')
    require(c.execute('SELECT count(*) FROM '+MANIFEST).fetchone()==(31795,),'Wrong manifest')
    require(c.execute("SELECT count(*) FROM pg_class WHERE oid IN (%s::regclass,%s::regclass,%s::regclass) AND relrowsecurity AND relforcerowsecurity",(GATE,MANIFEST,EVENTS)).fetchone()==(3,),'RLS flags missing')
    triggers=c.execute("SELECT c.relname,t.tgenabled,t.tgtype FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE t.tgfoid='cti.v2_mitre_invalidate_app()'::regprocedure AND NOT t.tgisinternal").fetchall()
    require(len(triggers)==12 and set(triggers)=={(t,'A',62) for t in TRIGGER_TABLES},'Invalidation coverage mismatch')
    sample=c.execute('SELECT min(version_id) FROM '+MANIFEST).fetchone()[0]
    roles={uid:name+'_'+suffix for uid,suffix in ((REQ,'r'),(A,'a'),(B,'b'))}
    for role in roles.values():
        c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD NULL INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role)))
        c.execute(sql.SQL('GRANT cti_tenant_reader TO {}').format(sql.Identifier(role)))
    one(c,"INSERT INTO cti.organizations(id,name,is_active,v2_platform_owner) OVERRIDING SYSTEM VALUE VALUES (%s,'CTI14 MITRE candidate proof only',true,false)",(ORG2,))
    for uid,org in ((REQ,1),(A,1),(B,ORG2)):
        one(c,'INSERT INTO cti.users(id,organization_id,email,auth_subject,is_active) OVERRIDING SYSTEM VALUE VALUES (%s,%s,%s,%s,true)',(uid,org,f'actor{uid}@example.invalid',f'cti14-mitre-{uid}'))
        one(c,'INSERT INTO cti.v2_db_actor_bindings(db_role,user_id,enabled,db_role_oid) SELECT rolname,%s,true,oid FROM pg_roles WHERE rolname=%s',(uid,roles[uid]))
        one(c,'INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled) VALUES (%s,%s,true)',(uid,org))
        if uid!=REQ:
            one(c,"INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name='CTI v2 Viewer'",(uid,org))
        require(profile(c,roles,uid,org)==({'stix.object.read'} if uid!=REQ else set()),'Unexpected baseline permission')
        require(actor(c,roles,uid,"SELECT NOT EXISTS(SELECT 1 FROM unnest(%s::text[]) n(t) WHERE has_table_privilege(session_user,n.t,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(session_user,n.t,'SELECT,INSERT,UPDATE'))",([GATE,MANIFEST,EVENTS],))==[(True,)],'Direct candidate ACL exposed')
    def count(uid): return actor(c,roles,uid,'SELECT count(*) FROM cti.stix_object_versions')
    def allowed(uid): return actor(c,roles,uid,'SELECT cti.v2_can_read_version(%s)',(sample,))
    def activate():
        # SYNTHETIC in this transaction only, not an approval workflow or migration.
        one(c,'UPDATE '+GATE+" SET active=true,reviewed_at=statement_timestamp(),valid_until=statement_timestamp()+interval '10 minutes',invalidated_at=NULL,invalidation_reason=NULL WHERE singleton")
    def deny_all():
        for uid in roles: require(allowed(uid)==[(False,)],'Candidate denied state failed')
    check_visibility(count(A),1); check_visibility(count(B),0); check_visibility(count(REQ),0); deny_all()
    print('T156B PASS - evidence exact; inactive candidate; RLS and direct ACL denial',flush=True)
    activate()
    check_visibility(count(A),31796); check_visibility(count(B),0); check_visibility(count(REQ),0)
    require(allowed(A)==[(True,)] and allowed(B)==[(False,)] and allowed(REQ)==[(False,)],'Wrong actor scope')
    require(actor(c,roles,A,'SELECT count(*) FROM cti.stix_object_versions WHERE version_id IN (4,5,6)')==[(0,)],'Policyless version leaked')
    require(actor(c,roles,A,'SELECT count(*) FROM cti.list_tenant_stix_versions(false,100)')==[(100,)],'List path failed')
    require(c.execute('SELECT cti.v2_marking_allowed(%s,%s,1,false),cti.v2_marking_allowed(%s,%s,1,true)',(sample,A,sample,A)).fetchone()==(False,False),'General marking widened')
    one(c,'INSERT INTO cti.v2_org_memberships(user_id,organization_id,enabled) VALUES (%s,1,true)',(B,))
    one(c,"INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,1,id FROM cti.roles WHERE name='CTI v2 Viewer'",(B,))
    require(allowed(B)==[(False,)],'Foreign primary actor with secondary membership gained candidate access')
    print('T156C PASS - synthetic gate only; owner 31796, foreign and no-read denied; secondary membership and ordinary marking checked',flush=True)
    one(c,'UPDATE '+GATE+" SET reviewed_at=statement_timestamp()-interval '2 hours',valid_until=statement_timestamp()-interval '1 hour' WHERE singleton")
    deny_all(); check_visibility(count(A),1)
    activate(); require(allowed(A)==[(True,)],'Synthetic test gate failed to reactivate')
    # Zero-row write: deliberately conservative statement invalidation; no original records changed.
    c.execute('UPDATE cti.data_sources SET enabled=enabled WHERE false')
    require(c.execute('SELECT active,invalidation_reason FROM '+GATE+' WHERE singleton').fetchone()==(False,'cti.data_sources:UPDATE'),'Source invalidation failed')
    deny_all()
    activate(); require(allowed(A)==[(True,)],'Synthetic test gate failed to reactivate')
    c.execute('DELETE FROM cti.object_markings WHERE false')
    require(c.execute('SELECT active,invalidation_reason FROM '+GATE+' WHERE singleton').fetchone()==(False,'cti.object_markings:DELETE'),'Marking index invalidation failed')
    deny_all(); check_visibility(count(A),1)
    require(c.execute('SELECT count(*) FROM '+EVENTS+' WHERE active=false AND invalidation_reason IS NOT NULL').fetchone()[0]>=3,'Review event missing')
    print('T156D PASS - expiry and two statement invalidation cases; gate inactive; event records verified',flush=True)


def main():
    from psycopg import sql
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG environment variables')
    base=Path(os.environ['LOCALAPPDATA'])/'ELS_CTI_stage14_rehearsal'; root=base/RUN_ID; cluster=root/'cluster'; marker=root/'pipeline_install_rehearsal.json'; done=root/'mitre_policy_candidate_proof.json'
    require(root.resolve().parent==base.resolve() and cluster.resolve().parent==root.resolve() and marker.is_file() and (cluster/'PG_VERSION').read_text().strip()=='18','Accepted rehearsal required')
    require(not done.exists() and not (cluster/'postmaster.pid').exists(),'Prior acceptance or running cluster; inspect')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.settimeout(1); require(s.connect_ex((HOST,REHEARSAL_PORT))!=0,'Port occupied')
    require(input('Type PROVE-MITRE-POLICY-14: ').strip()=='PROVE-MITRE-POLICY-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    mainpw=getpass.getpass('MAIN postgres password (read only): '); pw=getpass.getpass('SECOND rehearsal postgres password: ')
    source=collect(SOURCE_PORT,mainpw,cluster); record=json.loads(marker.read_text(encoding='utf-8')); started=False
    name=PREFIX+secrets.token_hex(8); require(clone_name(name),'Invalid clone name'); oid=None
    try:
        run('pg_ctl',['-D',cluster,'-l',root/'mitre_policy_candidate_server.log','-o',f'-p {REHEARSAL_PORT} -h {HOST}','-w','start']); started=True
        before=collect(REHEARSAL_PORT,pw,cluster); marker_check(record,source,before)
        with connect(pw,'postgres',True) as admin:
            guard(admin,cluster,'postgres')
            require(not admin.execute('SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=%s AND backend_type=\'client backend\')',(DB,)).fetchone()[0],'Rehearsal clients present')
            require(not admin.execute('SELECT EXISTS(SELECT 1 FROM pg_database WHERE left(datname,%s)=%s)',(len(PREFIX),PREFIX)).fetchone()[0],'Previous proof clone present; inspect')
            print('Creating disposable rehearsal clone:',name,flush=True)
            admin.execute(sql.SQL('CREATE DATABASE {} TEMPLATE {} ALLOW_CONNECTIONS false').format(sql.Identifier(name),sql.Identifier(DB)))
            oid=admin.execute('SELECT oid FROM pg_database WHERE datname=%s',(name,)).fetchone()[0]
            try:
                admin.execute(sql.SQL('COMMENT ON DATABASE {} IS {}').format(sql.Identifier(name),sql.Literal('CTI14 MITRE policy candidate '+name)))
                admin.execute(sql.SQL('REVOKE CONNECT ON DATABASE {} FROM PUBLIC').format(sql.Identifier(name)))
                admin.execute(sql.SQL('ALTER DATABASE {} ALLOW_CONNECTIONS true').format(sql.Identifier(name)))
                print('T156A PASS - accepted pipeline installation revalidated; disposable clone created',flush=True)
                with connect(pw,name) as c:
                    try: proof(c,cluster,name)
                    finally: c.rollback()  # all temporary roles and fixture DML rolled back, clone sequences discarded below
            finally:
                guard(admin,cluster,'postgres')
                require(admin.execute("SELECT oid,shobj_description(oid,'pg_database') FROM pg_database WHERE datname=%s",(name,)).fetchone()==(oid,'CTI14 MITRE policy candidate '+name),'Clone identity mismatch; manual inspection required')
                admin.execute(sql.SQL('DROP DATABASE {}').format(sql.Identifier(name)))
                print('T156E PASS - disposable clone removed; temporary roles rolled back',flush=True)
        require(before==collect(REHEARSAL_PORT,pw,cluster),'Retained rehearsal changed')
    finally:
        if started: run('pg_ctl',['-D',cluster,'-m','fast','-w','stop'])
        require(source==collect(SOURCE_PORT,mainpw,cluster),'Main changed during proof')
        print('T156F PASS - checked main state unchanged; rehearsal stopped',flush=True)
    with done.open('x',encoding='utf-8') as f: json.dump({'run_id':RUN_ID,'source_snapshot':source[0],'rehearsal_snapshot':before[0],'scope':'MITRE local-read candidate clone-only; synthetic gate test; no persistent migration or approval'},f,indent=2)
    print('STAGE 14 MITRE LOCAL READ CANDIDATE VERIFIED - CLONE REMOVED; NO APPROVAL OR MIGRATION',flush=True)

if __name__=='__main__':
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if isinstance(e,RuntimeError) else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not retry blindly. Send error and clone name; never delete main/rehearsal or share passwords.')
        raise SystemExit(1) from None

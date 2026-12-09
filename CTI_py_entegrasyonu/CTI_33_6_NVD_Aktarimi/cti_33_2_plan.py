"""CISA KEV matching preflight: read only, no STIX creation, no network."""
import getpass, json, re, sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import kev_snapshot as kev

BASE = Path(__file__).resolve().parent
SNAPSHOT = BASE.parent / 'CTI_33_1_CISA_KEV' / 'state' / 'snapshots' / '20261203T121234711356Z_cba9bd5ebbcd'
COMMIT = 'cba9bd5ebbcdf6e914d9398f08009795aca87dec'
NEED = kev.need
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}')

# Every match is a candidate, not authorization to merge or publish.
def classify(records, hits):
    by_cve = defaultdict(dict)
    for cve, vid, oid, typ, owner, vis, redist, method, namespace in hits:
        if cve not in records: continue
        key = (vid, oid, typ, owner, vis, redist)
        by_cve[cve].setdefault(key, set()).add((method, namespace or ''))
    result = []
    for cve, raw in sorted(records.items()):
        matches = by_cve[cve]
        vuln = [k for k in matches if k[2] == 'vulnerability']
        eligible = [k for k in vuln if k[3:] == (1, 'private', False)]
        ids = {k[1] for k in vuln}
        if any(k[3:] != (1, 'private', False) for k in vuln): status = 'ownership_review'
        elif len(ids) > 1: status = 'multiple_vulnerability_ids_review'
        elif eligible: status = 'existing_private_vulnerability_candidate'
        elif matches: status = 'context_only_no_vulnerability'
        else: status = 'no_existing_cve_match'
        result.append({'cve_id':cve,'record_sha256':kev.digest(kev.canonical(raw)), 'status':status,
            'matches':[{'version_id':k[0], 'stix_id':k[1], 'object_type':k[2], 'owner_organization_id':k[3], 'visibility':k[4], 'redistribution_allowed':k[5], 'evidence':[{'method':m,'source_name':n} for m,n in sorted(v)]} for k,v in sorted(matches.items(), key=lambda item:item[0][0])],
            'record':raw})
    return result

def snapshot():
    manifest, index = kev.checked_snapshot(SNAPSHOT)
    NEED(manifest['commit']==COMMIT and manifest['count']==1810 and manifest['catalogVersion']=='2026.11.30' and manifest['status']=='cisa_kev_snapshot_verified_not_applied' and manifest['publication_allowed'] is False and manifest['postgresql_writes'] is False, 'Unexpected snapshot identity')
    catalog = kev.parse((SNAPSHOT/kev.FILES[0]).read_bytes())
    records = {row['cveID']:row for row in catalog['vulnerabilities']}
    NEED(len(records)==len(index)==1810 and catalog['catalogVersion']==manifest['catalogVersion'] and catalog['dateReleased']==manifest['dateReleased'], 'Manifest/catalog mismatch')
    NEED(kev.parse((SNAPSHOT/'commit_response.json').read_bytes())['sha']==COMMIT,'Commit response mismatch')
    NEED(all(kev.digest(kev.canonical(r))==index[k] for k,r in records.items()),'Record hash mismatch')
    return manifest, records

def dbcheck(records):
    import psycopg
    pwd = getpass.getpass('PostgreSQL sifresi (postgres, salt okunur): ')
    with psycopg.connect(host='127.0.0.1',port=5432,dbname='cti_platformu_vt',user='postgres',password=pwd,connect_timeout=8,options='-c default_transaction_read_only=on -c statement_timeout=120000 -c lock_timeout=5000') as c:
        c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        NEED(c.execute("SELECT current_database(),current_setting('port'),current_setting('transaction_read_only'),current_setting('server_version_num')::int/10000,current_user,session_user").fetchone()==('cti_platformu_vt','5432','on',18,'postgres','postgres'),'Unexpected database identity')
        print('OK: local database read-only snapshot',flush=True)
        tables = c.execute("SELECT tablename FROM pg_tables WHERE schemaname='cti' ORDER BY 1").fetchall()
        NEED(len(tables)==54,'Expected 54 CTI tables')
        NEED(c.execute('SELECT id,name,is_active,v2_platform_owner FROM cti.organizations ORDER BY id').fetchall()==[(1,'els',True,True)],'Unexpected platform organization')
        sources=c.execute('SELECT id,name,source_type,owner_organization_id,enabled,redistribution_allowed FROM cti.data_sources ORDER BY id').fetchall()
        NEED(len(sources)==4 and all(row[3:]==(1,False,False) for row in sources),'Unexpected source inventory')
        counts=c.execute("SELECT count(*),count(*) FILTER (WHERE p.owner_organization_id=1 AND p.visibility='private' AND NOT p.redistribution_allowed),count(*) FILTER (WHERE p.version_id IS NULL) FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies p USING(version_id)").fetchone()
        NEED(counts==(31799,31796,3),'Unexpected STIX baseline')
        for t in ('v2_ingest_work_leases','v2_common_source_reviews','v2_common_intel_approvals','organization_object_grants','taxii_release_decisions'):
            NEED(c.execute('SELECT count(*) FROM cti.'+t).fetchone()[0]==0,'Unexpected nonempty '+t)
        # Match exact IDs only; no keyword/substring inference. All versions retained.
        ids=sorted(records)
        hits=c.execute("""SELECT upper(btrim(e.external_id)),v.version_id,v.stix_id,v.object_type,p.owner_organization_id,p.visibility,p.redistribution_allowed,'external_id',e.source_name
            FROM cti.external_references e JOIN cti.stix_object_versions v USING(version_id) LEFT JOIN cti.object_access_policies p USING(version_id)
            WHERE upper(btrim(e.external_id))=ANY(%s::text[])
            UNION ALL
            SELECT upper(btrim(v.payload->>'name')),v.version_id,v.stix_id,v.object_type,p.owner_organization_id,p.visibility,p.redistribution_allowed,'vulnerability_name',NULL::text
            FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies p USING(version_id)
            WHERE v.object_type='vulnerability' AND upper(btrim(v.payload->>'name'))=ANY(%s::text[])""",(ids,ids)).fetchall()
        # Record schema shape for future source-specific normalized observations.
        shape=c.execute("""SELECT table_name,column_name,data_type,is_nullable FROM information_schema.columns WHERE table_schema='cti' AND table_name=ANY(%s::text[]) ORDER BY table_name,ordinal_position""",(['data_sources','raw_documents','collection_runs','stix_object_versions','external_references','object_sources','object_access_policies'],)).fetchall()
        NEED(len({r[0] for r in shape})==7,'Missing required source tables')
        constraints=c.execute("""SELECT cl.relname,con.conname,pg_get_constraintdef(con.oid) FROM pg_constraint con JOIN pg_class cl ON cl.oid=con.conrelid JOIN pg_namespace ns ON ns.oid=cl.relnamespace WHERE ns.nspname='cti' AND cl.relname=ANY(%s::text[]) ORDER BY 1,2""",(['data_sources','raw_documents','collection_runs','stix_object_versions','external_references','object_sources','object_access_policies'],)).fetchall()
        return hits, {'tables':len(tables),'versions':counts[0],'private_els':counts[1],'orphans':counts[2],'sources':sources,'columns':shape,'constraints':constraints}

def main():
    print('CTI 33.2 | CISA CVE MAPPING PREFLIGHT | NO DB WRITES',flush=True)
    manifest,records=snapshot(); print('OK: 1810 original KEV records and snapshot hashes',flush=True)
    hits, db=dbcheck(records)
    details=classify(records,hits)
    stats=dict(sorted(Counter(r['status'] for r in details).items()))
    NEED(sum(stats.values())==1810,'Incomplete classification')
    summary={'status':'cisa_kev_mapping_preflight_verified','commit':COMMIT,'catalog_version':manifest['catalogVersion'],'records':len(records),'comparison':stats,'existing_cve_matches':sum(bool(r['matches']) for r in details),'existing_vulnerability_candidates':sum(any(m['object_type']=='vulnerability' for m in r['matches']) for r in details),'postgresql_writes':False,'publication_allowed':False}
    output=BASE/'reports'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'); output.mkdir(parents=True,exist_ok=False)
    kev.write_json(output/'plan.json',{'summary':summary,'database':db,'snapshot_sha256':manifest['sha256'],'records':details,'proposed_model':{'key':'cveID','source_evidence':'preserve entire raw KEV catalog and original rows','source_specific_observations':'separate from STIX payload; review schema and RLS before creating','stix_link':'optional reviewed link, no automatic identity merge','removed':'review, not deletion'}})
    kev.write_json(output/'summary.json',summary)
    print('SUMMARY:',json.dumps(summary,ensure_ascii=False),flush=True)
    print('DURUM: cisa_kev_mapping_preflight_verified | REPORT:',output/'plan.json',flush=True)
    print('LIMIT: exact CVE ID matching only; candidate links, no STIX synthesis, new schema, source registration, writes, scheduling or publication.',flush=True)

if __name__=='__main__':
    try: main()
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate','') or '', str(e)[:200] if isinstance(e,ValueError) else '',flush=True)
        print('DURUM: incomplete_no_db_writes',flush=True); sys.exit(1)

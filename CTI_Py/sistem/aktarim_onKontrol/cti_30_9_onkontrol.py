"""Read-only, local bundle/DB comparison. No network or PostgreSQL writes."""
import argparse, getpass, json, sqlite3, tempfile, re, importlib.metadata
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
import bundle_reference as b
import taxii_reference as t

ROOT=Path(__file__).resolve().parent
COMMIT='a8db2f52eb933c9c99060c123e088b3326d3a607'
DOMAINS=b.DOMAINS
EXPECTED=(26699,2706,2570)
need=t.need

def read(p): return b.parse(p.read_bytes())

def load_bundles(folder):
    need(not (folder/'running.lock').exists(),'Bundle collector lock present; stop concurrent activity')
    m=read(folder/'download_manifest.json'); s=read(folder/'summary.json')
    need(read(folder/'run_status.json')['status']=='comparison_complete_not_imported','Incomplete comparison')
    need(m['release']=='20.1' and m['repository']==b.REPO and m['commit']==COMMIT and m['publication_allowed'] is False and m['license_review']=='pending','Unexpected manifest')
    need(s['release']=='20.1' and s['commit']==COMMIT and s['status']=='comparison_complete_not_imported' and s['publication_allowed'] is False,'Unexpected summary')
    need(s['validator_version']=='3.3.2'==importlib.metadata.version('stix2-validator'),'Validator version differs; do not reuse cache')
    cr=(folder/'commit_response.json').read_bytes()
    need(t.sha(cr)==m['commit_response']['sha256'] and b.parse(cr)['sha']==COMMIT and m['commit_response']['url']==b.API,'Commit evidence mismatch')
    paths={'LICENSE.txt':'LICENSE.txt',**{d+'.json':f'{d}/{d}-20.1.json' for d in DOMAINS}}
    need(set(m['files'])==set(paths),'Unexpected manifest file list')
    records={}; origins=defaultdict(list)
    for name,rel in paths.items():
        meta=m['files'][name]; raw=(folder/name).read_bytes()
        need(meta['url']==f'https://raw.githubusercontent.com/{b.REPO}/{COMMIT}/{rel}' and meta['bytes']==len(raw) and meta['sha256']==t.sha(raw),'Source/hash mismatch: '+name)
        if name=='LICENSE.txt': b.check_license(raw,meta); continue
        domain=name[:-5]; env,objs=b.bundle_objects(raw)
        need(len(objs)==EXPECTED[DOMAINS.index(domain)] and s['domains'][domain]['bundle_id']==env['id'],'Unexpected bundle count/identity')
        for i,o in enumerate(objs):
            h=t.sha(t.canon(o)); records[h]=o; origins[h].append((domain,i))
        print('BUNDLE VERIFIED:',domain,len(objs),flush=True)
    need(len(records)==31796 and sum(map(len,origins.values()))==31975,'Bundle unique/occurrence count mismatch')
    with closing(sqlite3.connect((folder/'validation_cache.sqlite3').resolve().as_uri()+'?mode=ro',uri=True)) as c:
        c.execute('PRAGMA query_only=ON'); c.execute('BEGIN')
        need(c.execute('PRAGMA quick_check').fetchone()==('ok',),'Validation cache integrity failure')
        cached={h:(valid,err,warn) for h,valid,err,warn in c.execute('SELECT hash,valid,errors,warnings FROM validation WHERE validator_version=?',('3.3.2',))}
        need(all(h in cached and cached[h][0]==1 and json.loads(cached[h][1])==[] and json.loads(cached[h][2])==[] for h in records),'Missing or failed cached validation')
    need(s['bundle_unique']==s['bundle_valid_unique']==31796 and s['bundle_invalid_unique']==s['bundle_warning_unique']==s['version_conflict_candidate_keys']==0,'Unexpected summary results')
    print('OK: 31796 content hashes; prior validator 3.3.2 results verified (not fresh validation)',flush=True)
    return records,origins,m

def index(records):
    keys={}; ids=set()
    for h,o in records.items():
        oid=o.get('id'); typ=o.get('type'); need(isinstance(oid,str) and isinstance(typ,str) and oid.startswith(typ+'--'),'Invalid STIX ID/type')
        key=(oid,t.version_key(o)); need(key not in keys or keys[key]==h,'Bundle version conflict')
        keys[key]=h; ids.add(oid)
    return keys,ids

def graph(records,ids):
    relationships=[o for o in records.values() if o['type']=='relationship']
    missing=Counter(); bad=0
    for o in relationships:
        refs=(o.get('source_ref'),o.get('target_ref'))
        absent=[r for r in refs if r not in ids]
        if absent: bad+=1; missing.update(absent)
    marking=Counter(); missing_marking=Counter()
    marking_ids={o['id'] for o in records.values() if o['type']=='marking-definition'}
    for o in records.values():
        for ref in o.get('object_marking_refs',[]):
            marking[ref]+=1
            if ref not in marking_ids: missing_marking[ref]+=1
    return {'relationships':len(relationships),'relationships_missing_endpoint':bad,'missing_endpoint_ids':len(missing),'missing_endpoint_ref_occurrences':sum(missing.values()),'missing_endpoint_refs':dict(missing),'marking_ref_counts':dict(marking),'missing_marking_refs':dict(missing_marking),'granular_marking_objects':sum(bool(o.get('granular_markings')) for o in records.values())}

def plan(records,existing,equal):
    # Existing tuples: version_id, STIX ID, payload, owner, visibility, redistribution.
    keys=defaultdict(list); ids=set()
    for row in existing:
        vid,oid,p,*_=row; keys[oid,t.version_key(p)].append(row); ids.add(oid)
    stats=Counter(); details=[]
    for h,o in records.items():
        oid=o['id']; v=t.version_key(o); matches=keys[oid,v]
        if matches:
            need(len(matches)==1,'Ambiguous DB key')
            row=matches[0]
            status='same_version_conflict' if not equal(row,o) else 'exact_existing_private_els' if tuple(row[3:])==(1,'private',False) else 'exact_existing_other_or_orphan'
            vid=row[0]
        else:
            status='other_version_existing_id' if oid in ids else 'new_id'; vid=None
        stats[status]+=1; details.append({'sha256':h,'stix_id':oid,'version_key':v,'status':status,'existing_version_id':vid})
    return dict(stats),details

def dbcheck(records):
    import psycopg
    from psycopg.types.json import Jsonb
    user=input('PostgreSQL kullanicisi [postgres]: ').strip() or 'postgres'
    need(user=='postgres','Expected local administrator for read-only inventory')
    pwd=getpass.getpass('PostgreSQL sifresi: ')
    with psycopg.connect(host='localhost',port=5432,dbname='cti_platformu_vt',user=user,password=pwd,connect_timeout=8,options='-c default_transaction_read_only=on -c statement_timeout=120000 -c lock_timeout=5000') as c:
        c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        need(c.execute("SELECT current_database(),current_setting('port'),current_setting('transaction_read_only'),current_setting('server_version_num')::int/10000,current_user,session_user").fetchone()==('cti_platformu_vt','5432','on',18,'postgres','postgres'),'Unexpected DB identity')
        need(c.execute("SELECT count(*) FROM pg_tables WHERE schemaname='cti'").fetchone()[0]==52,'Expected 52 tables')
        need(c.execute('SELECT id,name,is_active,v2_platform_owner FROM cti.organizations ORDER BY id').fetchall()==[(1,'els',True,True)],'Platform identity changed')
        sources=c.execute('SELECT id,name,source_type,base_url,owner_organization_id,enabled,redistribution_allowed FROM cti.data_sources ORDER BY id').fetchall()
        need(len(sources)==1 and sources[0][0]==1 and sources[0][2]=='taxii' and sources[0][4:]==(1,False,False),'Unexpected source state')
        for table in ('users','v2_db_actor_bindings','v2_org_user_roles','v2_common_source_reviews','v2_common_intel_approvals','organization_object_grants','taxii_release_decisions'):
            # Only these fixed table names are used.
            need(c.execute('SELECT count(*) FROM cti.'+table).fetchone()[0]==0,'Unexpected nonempty '+table)
        for sig,e in read(ROOT/'expected_functions.json').items():
            r=c.execute("""SELECT pg_get_functiondef(p.oid),pg_get_userbyid(p.proowner),p.prosecdef,
            EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE'),
            has_function_privilege('cti_ingest_service',p.oid,'EXECUTE'),has_function_privilege('cti_tenant_reader',p.oid,'EXECUTE'),has_function_privilege('cti_stix_validator_service',p.oid,'EXECUTE') FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",('cti.'+sig,)).fetchone()
            need(r and t.sha(r[0].replace('\r\n','\n').strip().encode())==e['sha256'] and r[1]==e['owner'] and r[2]==e['definer'] and not any(r[3:6]) and r[6]==sig.startswith('submit_'),'Import function/ACL changed: '+sig)
        rows=c.execute('''SELECT v.version_id,v.stix_id,v.payload,p.owner_organization_id,p.visibility,p.redistribution_allowed
          FROM cti.stix_object_versions v LEFT JOIN cti.object_access_policies p ON p.version_id=v.version_id ORDER BY v.version_id''').fetchall()
        need(len(rows)==28 and sum(tuple(r[3:])==(1,'private',False) for r in rows)==25 and sum(r[3] is None for r in rows)==3,'Unexpected existing version/access state')
        need(all(r[1]==r[2].get('id') for r in rows),'Existing STIX ID/payload mismatch')
        stats,details=plan(records,rows,lambda row,o:c.execute('SELECT payload=%s FROM cti.stix_object_versions WHERE version_id=%s',(Jsonb(o),row[0])).fetchone()[0])
        db_ids={r[1] for r in rows}; bundle_ids={o['id'] for o in records.values()}
        db_only=[r[0] for r in rows if r[1] not in bundle_ids]
        print('OK: 52 tables / 28 versions / 25 private els / 3 unowned / no approval / read only',flush=True)
        print('DB COMPARISON:',json.dumps(stats,sort_keys=True),flush=True)
        return {'tables':52,'versions':len(rows),'comparison':stats,'existing_ids_not_in_bundle':len(db_ids-bundle_ids),'existing_version_ids_with_id_not_in_bundle':db_only,'sources':[list(x) for x in sources]},details

def main():
    print('CTI 30.9 | IMPORT PREFLIGHT | NO NETWORK / NO POSTGRESQL WRITES',flush=True)
    folder=ROOT.parent/'CTI_30_8_MITRE_Bundle'/'evidence'/'attack-20.1'
    records,origins,m=load_bundles(folder); keys,ids=index(records)
    old,state=b.old_records(ROOT.parent/'CTI_30_7_MITRE_Toplayici'/'spool'/'enterprise_initial.sqlite3')
    need(state=={'pages':256,'received':25600,'unique':25600,'complete':False} and set(old)<=set(records),'TAXII state differs from completed comparison')
    need(all(tuple(old[h][:3])==(records[h]['id'],t.version_key(records[h]),records[h]['type']) for h in old),'TAXII identity mismatch')
    print('OK: 25600 TAXII hashes included in bundles',flush=True)
    g=graph(records,ids)
    print('GRAPH:',json.dumps({k:v for k,v in g.items() if k not in ('missing_endpoint_refs','marking_ref_counts','missing_marking_refs')},sort_keys=True),flush=True)
    db,details=dbcheck(records)
    summary={'status':'read_only_preflight_complete_not_imported','release':'20.1','commit':COMMIT,'bundle_unique_content':len(records),'bundle_unique_ids':len(ids),'bundle_unique_version_keys':len(keys),'bundle_occurrences':sum(map(len,origins.values())),'taxii':state,'graph':g,'database':db,'source_files_sha256':{k:v['sha256'] for k,v in m['files'].items()},'publication_allowed':False,'limitations':['Prior validation cache, not fresh validation','Relationship endpoints checked by ID, not semantic truth or access','No proof of all unscanned TAXII contents','Bundle sources not yet registered','Existing publication review restricted to TAXII; do not reuse as bundle approval','No actual import/rehearsal yet']}
    report=ROOT/'reports'; report.mkdir(exist_ok=True)
    b.save(report/'plan.json',{'summary':summary,'items':details})
    concise=dict(summary); concise['graph']={k:v for k,v in g.items() if k!='missing_endpoint_refs'}
    print('SUMMARY:',json.dumps(concise,ensure_ascii=False),flush=True)
    print('DONE: read-only comparison; no source, role, policy or data changes. REPORT:',report/'plan.json',flush=True)

def selftest():
    def obj(i,typ='malware',modified='2026-01-01T00:00:00.000Z',**kw): return dict(id=typ+'--'+i,type=typ,modified=modified,**kw)
    a=obj('a'); bb=obj('b'); cc=obj('c'); d=obj('d'); f=obj('f',modified='2026-02-01T00:00:00Z'); r=obj('r','relationship',source_ref=a['id'],target_ref='malware--missing')
    rec={t.sha(t.canon(o)):o for o in (a,bb,cc,d,f,r)}
    _,ids=index(rec); g=graph(rec,ids); need(g['relationships_missing_endpoint']==1 and g['missing_endpoint_ids']==1,'Graph test')
    existing=[(1,a['id'],a,1,'private',False),(2,bb['id'],bb,None,None,None),(3,cc['id'],dict(cc,name='changed'),1,'private',False),(4,f['id'],dict(f,modified='2026-01-01T00:00:00Z'),1,'private',False)]
    s,_=plan(rec,existing,lambda row,o:row[2]==o)
    need(s=={'exact_existing_private_els':1,'exact_existing_other_or_orphan':1,'same_version_conflict':1,'new_id':2,'other_version_existing_id':1},'Comparison test')
    try: index({'a':a,'b':dict(a,name='x')})
    except ValueError: pass
    else: raise AssertionError('Conflict not detected')
    print('SELF TEST PASSED: five DB categories / missing relationship endpoint / conflict guard')

if __name__=='__main__':
    try:
        ap=argparse.ArgumentParser(); ap.add_argument('--self-test',action='store_true'); args=ap.parse_args()
        selftest() if args.self_test else main()
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate','') or '',str(e)[:400]); raise SystemExit(1)

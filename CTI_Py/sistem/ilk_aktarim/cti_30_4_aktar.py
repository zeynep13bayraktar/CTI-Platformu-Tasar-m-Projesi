"""One-time LOCAL offline import. Not a service or publication path."""
import argparse
from collections import Counter
from datetime import datetime
import getpass
import hashlib
import json
from pathlib import Path
import tempfile
import uuid

ROOT = Path(__file__).resolve().parent
DB = 'cti_platformu_vt'
API = 'https://attack-taxii.mitre.org/api/v21/'
URL = API + 'collections/x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/objects/?limit=25'
SOURCE = 'MITRE ATT&CK TAXII'
SNAPSHOT = ROOT.parent / 'CTI_30_2_Ilk_MITRE_Toplama' / 'snapshots' / 'mitre_20261203T024345Z_f7hj74_3'


def need(condition, message):
    if not condition:
        raise RuntimeError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def unique_keys(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, 'Duplicate JSON key')
        out[key] = value
    return out


def load_snapshot(folder, validator):
    raw = (folder / 'raw_taxii.json').read_bytes()
    need(len(raw) <= 10*1024*1024, 'Raw page too large')
    manifest = json.loads((folder / 'manifest.json').read_text(encoding='utf-8'), object_pairs_hook=unique_keys)
    need(manifest['raw_sha256'] == digest(raw) == (folder / 'COMPLETE').read_text(encoding='ascii').strip(), 'Raw snapshot hash mismatch')
    need(manifest['source'] == SOURCE and manifest['url'] == URL and manifest['count'] == manifest['valid'] == 25 and manifest['redistribution_allowed'] is False, 'Unexpected snapshot metadata')
    fetched = datetime.fromisoformat(manifest['retrieved_at'])
    need(fetched.tzinfo is not None, 'Missing retrieval timezone')
    envelope = json.loads(raw.decode('utf-8-sig'), object_pairs_hook=unique_keys)
    objects = envelope['objects']
    need(isinstance(objects,list) and len(objects)==len(manifest['results'])==25 and envelope.get('more') is True, 'Expected first bounded TAXII page')
    need(all(isinstance(o,dict) and isinstance(o.get('id'),str) and o.get('spec_version')=='2.1' for o in objects), 'Unexpected object format')
    need(Counter(o['type'] for o in objects)=={'course-of-action':24,'campaign':1}, 'Unexpected sample composition')
    need(len({o['id'] for o in objects})==25, 'Repeated STIX ID in first page; review separately')
    issues=[]
    with tempfile.TemporaryDirectory(prefix='cti_validate_') as tmp:
        for i,(obj,entry) in enumerate(zip(objects,manifest['results'])):
            name=f'object_{i:03d}.json'
            data=canonical(obj)
            need(entry['file']==name and entry['id']==obj['id'] and entry['type']==obj['type'] and entry['valid'] is True and entry['sha256']==digest(data)==digest((folder/name).read_bytes()), 'Object/manifest mismatch: '+name)
            path=Path(tmp)/name
            path.write_bytes(data)
            result=validator(str(path))
            need(result.is_valid, 'STIX revalidation failed: '+name)
            issues.append([{'severity':'warning','message':str(w)} for w in (getattr(result,'warnings',None) or [])])
    return raw,envelope,objects,issues,fetched


def scalar(c,q,p=None):
    return c.execute(q,p).fetchone()[0]


def check_functions(c):
    expected=json.loads((ROOT/'expected_functions.json').read_text(encoding='utf-8'))
    for sig,e in expected.items():
        r=c.execute('''SELECT pg_get_functiondef(p.oid),pg_get_userbyid(p.proowner),p.prosecdef,
          EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE'),
          has_function_privilege('cti_ingest_service',p.oid,'EXECUTE'),has_function_privilege('cti_tenant_reader',p.oid,'EXECUTE'),has_function_privilege('cti_stix_validator_service',p.oid,'EXECUTE')
          FROM pg_proc p WHERE p.oid=to_regprocedure(%s)''',('cti.'+sig,)).fetchone()
        need(r and digest(r[0].replace('\r\n','\n').strip().encode())==e['sha256'] and r[1]==e['owner'] and r[2]==e['definer'] and not any(r[3:6]) and r[6]==sig.startswith('submit_'), 'Function definition or ACL changed: '+sig)


def guard(c):
    r=c.execute('''SELECT current_database(),current_setting('server_version_num')::int,
      (SELECT rolsuper FROM pg_roles WHERE rolname=session_user),
      (SELECT count(*) FROM pg_tables WHERE schemaname='cti')''').fetchone()
    need(r[0]==DB and r[1]//10000==18 and r[2] and r[3]==51,'Expected local v2 administrator and 51 tables')
    check_functions(c)
    need(c.execute('SELECT id,name,is_active FROM cti.organizations ORDER BY id').fetchall()==[(1,'els',True)],'Expected only els organization')
    for table in ('users','v2_db_actor_bindings','v2_common_intel_approvals','v2_org_user_roles','organization_object_grants','taxii_release_decisions'):
        need(scalar(c,'SELECT count(*) FROM cti.'+table)==0,'Unexpected existing identities/grants/approvals: '+table)
    s=c.execute('''SELECT id,owner_organization_id,enabled,redistribution_allowed,config->>'cti_management_scope',config->>'license_review_status'
      FROM cti.data_sources WHERE name=%s AND base_url=%s AND source_type='taxii' ''',(SOURCE,API)).fetchall()
    need(s==[(1,1,False,False,'platform_managed','pending')],'MITRE owner or safety flags changed')


def initial(c,objects):
    guard(c)
    need(scalar(c,'SELECT count(*) FROM cti.collection_runs WHERE source_id=1')==0 and scalar(c,'SELECT count(*) FROM cti.raw_documents WHERE source_id=1')==0,'Source already has history; do not rerun first import')
    old=c.execute('SELECT version_id,payload FROM cti.stix_object_versions ORDER BY version_id').fetchall()
    need(len(old)==3 and scalar(c,'SELECT count(*) FROM cti.object_access_policies')==0,'Expected three untouched orphan versions')
    need(scalar(c,'SELECT count(*) FROM cti.stix_objects WHERE stix_id=ANY(%s)',([o['id'] for o in objects],))==0,'Sample overlaps legacy STIX IDs; stop without changing ownership')
    return old


def verify(c,old,raw,objects,run,doc,items,versions,audit,request):
    guard(c)
    need(c.execute('SELECT version_id,payload FROM cti.stix_object_versions WHERE version_id=ANY(%s) ORDER BY version_id',([x[0] for x in old],)).fetchall()==old,'Legacy version changed')
    need(scalar(c,'SELECT count(*) FROM cti.stix_object_versions')==28,'Expected 28 versions')
    need(scalar(c,'SELECT count(*) FROM cti.stix_object_versions v WHERE NOT EXISTS(SELECT 1 FROM cti.object_access_policies p WHERE p.version_id=v.version_id)')==3,'Old orphan count changed')
    need(scalar(c,'SELECT count(*) FROM cti.object_access_policies')==25,'Unexpected access policy count')
    need(c.execute('SELECT status,fetched_count,processed_count FROM cti.collection_runs WHERE id=%s AND source_id=1',(run,)).fetchone()==('completed',25,25),'Run not complete')
    r=c.execute('SELECT raw_payload,raw_text,content_hash FROM cti.raw_documents WHERE id=%s AND source_id=1 AND run_id=%s',(doc,run)).fetchone()
    need(r and r[0]==json.loads(raw.decode('utf-8-sig')) and r[1]==raw.decode('utf-8') and r[2]==digest(raw),'Raw document mismatch')
    for i,(item,version,obj) in enumerate(zip(items,versions,objects)):
        r=c.execute('''SELECT i.status,i.imported_version_id,i.candidate_payload,v.payload,p.owner_organization_id,p.visibility,p.redistribution_allowed,
            EXISTS(SELECT 1 FROM cti.object_sources s WHERE s.version_id=v.version_id AND s.document_id=i.document_id)
            FROM cti.stix_ingestion_items i JOIN cti.stix_object_versions v ON v.version_id=i.imported_version_id JOIN cti.object_access_policies p ON p.version_id=v.version_id
            WHERE i.id=%s AND i.document_id=%s AND i.item_index=%s''',(item,doc,i)).fetchone()
        need(r==('imported',version,obj,obj,1,'private',False,True),'Imported object / owner / source verification failed')
    need(scalar(c,'SELECT count(*) FROM cti.audit_logs WHERE id=%s AND request_id=%s',(audit,request))==1,'Missing audit event')


def main():
    import psycopg
    from psycopg import sql
    from psycopg.types.json import Jsonb
    from stix2validator import validate_file, ValidationOptions
    parser=argparse.ArgumentParser()
    parser.add_argument('--snapshot',type=Path,default=SNAPSHOT)
    args=parser.parse_args()
    print('CTI 30.4 | BOUNDED OFFLINE LOCAL IMPORT | NO GRANTS OR PUBLICATION')
    raw,envelope,objects,issues,fetched=load_snapshot(args.snapshot,lambda p:validate_file(p,ValidationOptions(version='2.1')))
    print('OK: 25 snapshot hashes and fresh STIX validation; warnings:',sum(map(len,issues)))
    user=input('PostgreSQL kullanicisi [postgres]: ').strip() or 'postgres'
    pwd=getpass.getpass('PostgreSQL sifresi: ')
    kwargs=dict(host='localhost',port=5432,dbname=DB,user=user,password=pwd,connect_timeout=10)
    with psycopg.connect(**kwargs) as c:
        c.execute('SET TRANSACTION READ ONLY')
        old=initial(c,objects)
    print('OK: els / disabled source / no existing sample IDs / 3 legacy orphan versions')
    print('One-time maintenance import using administrator; no permanent role grant. Source stays disabled.')
    if input('25 PRIVATE nesne icin ELS 25 AKTAR yaz: ').strip()!='ELS 25 AKTAR':
        print('IPTAL: no database writes');return
    request=uuid.uuid4()
    with psycopg.connect(**kwargs) as c:
        c.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ WRITE')
        c.execute("SET LOCAL lock_timeout='5s'")
        c.execute("SET LOCAL statement_timeout='60s'")
        # Only local maintenance: lock all CTI tables against competing writes.
        tables=c.execute("SELECT tablename FROM pg_tables WHERE schemaname='cti' ORDER BY tablename").fetchall()
        need(len(tables)==51,'Table inventory changed')
        c.execute(sql.SQL('LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE').format(sql.SQL(',').join(sql.Identifier('cti',t[0]) for t in tables)))
        need(initial(c,objects)==old,'Database changed after preview')
        run=scalar(c,"INSERT INTO cti.collection_runs(source_id,status) VALUES(1,'running') RETURNING id")
        doc=scalar(c,'''INSERT INTO cti.raw_documents(source_id,run_id,external_key,original_url,title,fetched_at,raw_payload,raw_text,content_hash)
          VALUES(1,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id''',(run,digest(raw),URL,'MITRE TAXII first page (25 objects)',fetched,Jsonb(envelope),raw.decode('utf-8'),digest(raw)))
        items=[]; versions=[]
        for i,obj in enumerate(objects):
            item=scalar(c,"INSERT INTO cti.stix_ingestion_items(document_id,item_index,candidate_payload,status) VALUES(%s,%s,%s,'queued') RETURNING id",(doc,i,Jsonb(obj)))
            validated=scalar(c,'SELECT cti.submit_stix_validation(%s,%s,true,%s)',(item,Jsonb(obj),Jsonb(issues[i])))
            need(validated['status']=='validated','Unexpected validation result')
            result=scalar(c,'SELECT cti.import_validated_stix_item(%s)',(item,))
            need(result['status']=='imported','Unexpected duplicate/conflict: rollback all')
            items.append(item); versions.append(result['version_id'])
            print(f'IMPORT {i+1}/25: {obj["type"]} | PRIVATE')
        c.execute("UPDATE cti.collection_runs SET status='completed',finished_at=GREATEST(clock_timestamp(),started_at),fetched_count=25,processed_count=25 WHERE id=%s",(run,))
        audit=scalar(c,'''INSERT INTO cti.audit_logs(organization_id,action,target_type,target_id,actor_kind,event_status,request_id,metadata)
          VALUES(1,'platform.local_snapshot.import','collection_run',%s,'system','success',%s,%s) RETURNING id''',(str(run),request,Jsonb({'source_id':1,'document_id':doc,'count':25,'sha256':digest(raw),'db_session_role':user,'scope':'one_time_local_offline','publication_granted':False})))
        verify(c,old,raw,objects,run,doc,items,versions,audit,request)
        print('OK: pre-commit verification / 25 private / 3 original orphans / no publication')
        print('COMMIT')
    with psycopg.connect(**kwargs) as c:
        c.execute('SET TRANSACTION READ ONLY')
        verify(c,old,raw,objects,run,doc,items,versions,audit,request)
    print('DONE: local import committed and read-only verified')
    print('RUN:',run,'DOCUMENT:',doc,'AUDIT:',audit,'IMPORTED:',len(versions),'TOTAL VERSIONS: 28')
    print('LIMIT: no automated collector, no new grants, source disabled, no publication or production onboarding.')

if __name__=='__main__':
    try: main()
    except Exception as exc:
        print('DURDU:',type(exc).__name__,getattr(exc,'sqlstate',None) or '')
        if isinstance(exc,(RuntimeError,ValueError,OSError,ImportError)): print(str(exc))
        print('Do not rerun blindly: before COMMIT writes roll back (sequence gaps possible); after COMMIT inspect state.')
        raise SystemExit(1)

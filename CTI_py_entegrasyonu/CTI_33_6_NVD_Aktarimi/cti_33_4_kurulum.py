"""Install rehearsed CVE tables + exact CISA snapshot, in one local transaction."""
import getpass, hashlib, json, traceback
from collections import Counter
from datetime import datetime
from pathlib import Path
import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
import cti_33_3_prova as q
from cti_33_3_prova import p, h, S, SOURCE, need, file_hash, baseline, check_access, TABLES
from cti_31_8_prova import data_fingerprints, sequences, table_columns
from cti_31_9_kurulum import acl_extra, identity, quiet, adapt
from inventory_queries import QUERIES
BASE=Path(__file__).resolve().parent
PRIOR=BASE.parent/'CTI_33_3_CVE_Model_Provasi'/'reports'/'20261203_152845'/'report.json'
NEW=set(TABLES)
MEMBERS={('cti_ingest_service','cti_collector_login',False,True,False),('cti_stix_validator_service','cti_validator_login',False,True,False),('cti_v2_import_service','cti_importer_login',False,True,False)}

def rolecheck(c):
    roles=c.execute("SELECT rolname,rolinherit,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication,rolcanlogin FROM pg_roles WHERE left(rolname,4)='cti_' ORDER BY 1").fetchall()
    names=[r[0] for r in roles]
    need(len(roles)==29 and set(h.ROLES)<=set(names) and not any(any(r[2:7]) for r in roles) and {r[0] for r in roles if r[-1]}=={r[1] for r in MEMBERS},'29 expected non-elevated CTI roles')
    memberships=c.execute('SELECT a.rolname,b.rolname,m.admin_option,m.inherit_option,m.set_option FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member WHERE a.rolname=ANY(%s) OR b.rolname=ANY(%s) ORDER BY 1,2',(names,names)).fetchall()
    need(set(memberships)==MEMBERS,'exact three service memberships')
    return roles,memberships

def old_schema(c):
    # Compare all original inventory rows, excluding only the two new relations.
    fields={'tablolar':'tablo','sutunlar':'table_name','kisitlamalar':'tablo','rls_politikalari':'tablename','triggerlar':'tablo','indeksler':'tablename','tablo_yetkileri':'table_name'}
    out={}
    with c.cursor(row_factory=dict_row) as cur:
        for k in ('tablolar','sutunlar','kisitlamalar','rls_politikalari','fonksiyonlar','viewlar','triggerlar','indeksler','roller','rol_uyelikleri','tablo_yetkileri','fonksiyon_yetkileri'):
            rows=cur.execute(QUERIES[k]).fetchall()
            out[k]=[r for r in rows if k not in fields or str(r[fields[k]]).split('.')[-1] not in NEW]
    return out

def old_acl(c):
    return {k:[r for r in rows if k not in ('column_acl','relation_acl','relation_owners') or r[0] not in NEW] for k,rows in acl_extra(c).items()}

def new_access(c,names):
    check_access(c,names)
    acl=acl_extra(c)
    need(all(r[1]=='postgres' and r[2]=='postgres' for r in acl['relation_acl'] if r[0] in NEW),'new relation ACLs only postgres')
    need(all(r[2]=='postgres' and r[3]=='postgres' for r in acl['column_acl'] if r[0] in NEW),'new column ACLs only postgres')
    need({(r[0],r[2]) for r in acl['relation_owners'] if r[0] in NEW}=={(t,'postgres') for t in NEW},'new tables owned by postgres')

def delta_row(c,table,cols,row_id):
    query=sql.SQL('SELECT to_jsonb(r)::text FROM (SELECT {} FROM cti.{} WHERE id=%s) r').format(sql.SQL(',').join(map(sql.Identifier,cols)),sql.Identifier(table))
    rows=c.execute(query,(row_id,)).fetchall()
    need(len(rows)==1,'one inserted '+table+' row')
    return Counter(hashlib.sha256(row[0].encode()).hexdigest() for row in rows)

def verify_new(c,source,doc,manifest,records,raw,sch,lic,names):
    need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==56,'56 CTI tables')
    need(c.execute('SELECT name,source_type,owner_organization_id,enabled,redistribution_allowed,base_url FROM cti.data_sources WHERE id=%s',(source,)).fetchone()==('CISA KEV','cisa_kev',1,False,False,'https://github.com/cisagov/kev-data'),'new disabled CISA source')
    need(S(c,'SELECT count(*) FROM cti.data_sources')==5 and S(c,'SELECT count(*) FROM cti.data_sources WHERE enabled OR redistribution_allowed')==0,'five disabled nonredistributable sources')
    sha=p.kev.digest(raw)
    need(c.execute('SELECT source_id,external_key,raw_text,content_hash FROM cti.raw_documents WHERE id=%s',(doc,)).fetchone()==(source,'cisa.kev.commit.'+p.COMMIT,raw.decode('utf-8'),sha),'exact original raw document')
    got=c.execute('SELECT provider,source_revision,catalog_version,record_count,catalog_sha256,schema_bytes,schema_sha256,license_bytes,license_sha256,evidence_manifest FROM cti.v2_cve_source_snapshots WHERE document_id=%s',(doc,)).fetchone()
    need(got==('cisa_kev',p.COMMIT,manifest['catalogVersion'],1810,sha,sch,p.kev.digest(sch),lic,p.kev.digest(lic),manifest),'snapshot and exact evidence bytes')
    need(S(c,'SELECT count(*) FROM cti.v2_cve_source_snapshots')==1 and S(c,'SELECT released_at=%s::timestamptz FROM cti.v2_cve_source_snapshots WHERE document_id=%s',(manifest['dateReleased'],doc)), 'one snapshot with exact release timestamp')
    got=c.execute('SELECT cve_id,record_sha256,payload FROM cti.v2_cve_source_observations WHERE document_id=%s',(doc,)).fetchall()
    need(len(got)==1810 and all(records.get(k)==v and p.kev.digest(p.kev.canonical(v))==d for k,d,v in got) and S(c,'SELECT count(*) FROM cti.v2_cve_source_observations')==1810,'1810 exact original observations')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==31799 and S(c,'SELECT count(*) FROM cti.object_access_policies')==31796,'STIX counts unchanged')
    need(S(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0 and S(c,'SELECT count(*) FROM cti.taxii_release_decisions')==0,'no publication')
    new_access(c,names)

def main():
    print('CTI 33.4 | LOCAL CVE MODEL AND CISA SNAPSHOT | NO PUBLICATION',flush=True)
    prior=json.loads(PRIOR.read_text(encoding='utf-8'))
    need(prior['status']=='isolated_cve_source_model_verified' and prior['cleanup'] is True and prior['live_writes'] is False and prior['exercise']['records']==1810,'successful 33.3 report')
    candidate=BASE/'33_3_cve_model_TEST.sql'
    need(file_hash(candidate)==prior['migration_sha256'],'exact rehearsed SQL hash')
    body=adapt(candidate.read_text(encoding='utf-8'),SOURCE,5432)
    manifest,records=q.evidence()
    raw,sch,lic=[(p.SNAPSHOT/f).read_bytes() for f in p.kev.FILES]
    need(all(p.kev.digest(blob)==manifest['sha256'][name] for name,blob in zip(p.kev.FILES,(raw,sch,lic))),'rechecked evidence bytes')
    pw=getpass.getpass('PostgreSQL sifresi (postgres): ')
    bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    rd=BASE/'reports'/datetime.now().strftime('%Y%m%d_%H%M%S'); rd.mkdir(parents=True,exist_ok=False)
    dump=rd/'cti_before_33_4.backup'
    report={'status':'incomplete_before_commit','migration_sha256':file_hash(candidate),'adapted_sql_sha256':hashlib.sha256(body.encode()).hexdigest(),'commit':p.COMMIT,'publication_allowed':False,'backup_restore_tested':False}
    def save(): (rd/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    opts='-c statement_timeout=120000 -c lock_timeout=10000'
    def connect(): return psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user='postgres',password=pw,autocommit=True,connect_timeout=8,options=opts)
    try:
        with connect() as c:
            with c.transaction():
                c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
                sid=S(c,'SELECT system_identifier FROM pg_control_system()'); identity(c,SOURCE,5432,sid); quiet(c); baseline(c)
                tables=[r[0] for r in c.execute("SELECT tablename FROM pg_tables WHERE schemaname='cti' ORDER BY 1")]
                need(len(tables)==54 and not NEW.intersection(tables),'54 original tables only')
                roledata=rolecheck(c); names=[r[0] for r in roledata[0]]
                need(S(c,'SELECT count(*) FROM cti.v2_ingest_work_leases')==0,'no outstanding worker leases')
                # Prevent concurrent DML/DDL on original CTI tables during the backup and import.
                c.execute(sql.SQL('LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE').format(sql.SQL(', ').join(sql.Identifier('cti',t) for t in tables)))
                quiet(c)
                cols=table_columns(c); need(set(tables)<=set(cols),'original column inventory')
                cols={t:cols[t] for t in tables}
                old=old_schema(c); acl=old_acl(c); seq=sequences(c); fingerprints=data_fingerprints(c,cols)
                snap=S(c,'SELECT pg_export_snapshot()')
                h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U','postgres','-d',SOURCE,'--no-password','-Fc','--snapshot='+snap,'-f',dump],pw,timeout=300)
                need(dump.stat().st_size>0,'full database archive created')
                report['backup_sha256']=file_hash(dump)
                listing=h.command([bins['pg_restore'],'-l',dump],timeout=120)
                need('TABLE DATA' in listing and 'stix_object_versions' in listing,'archive list readable')
                save(); print('YEDEK:',dump,flush=True)
                need(input('56 tablo ve 1810 CISA kaydi icin ELS 33.4 KUR yaz: ').strip()=='ELS 33.4 KUR','explicit schema and data approval')
                quiet(c); identity(c,SOURCE,5432,sid); need(file_hash(dump)==report['backup_sha256'],'backup hash verified')
                c.execute(body)
                source=S(c,"INSERT INTO cti.data_sources(owner_organization_id,name,source_type,base_url,enabled,redistribution_allowed,license_info) VALUES(1,'CISA KEV','cisa_kev',%s,false,false,'CC0 1.0 evidence retained; no publication approval') RETURNING id",('https://github.com/cisagov/kev-data',))
                doc=S(c,'INSERT INTO cti.raw_documents(source_id,external_key,original_url,raw_text,content_hash,published_at) VALUES(%s,%s,%s,%s,%s,%s) RETURNING id',(source,'cisa.kev.commit.'+p.COMMIT,'https://raw.githubusercontent.com/cisagov/kev-data/'+p.COMMIT+'/'+p.kev.FILES[0],raw.decode('utf-8'),p.kev.digest(raw),manifest['dateReleased']))
                c.execute("INSERT INTO cti.v2_cve_source_snapshots(document_id,provider,source_revision,catalog_version,released_at,record_count,catalog_sha256,schema_bytes,schema_sha256,license_bytes,license_sha256,evidence_manifest) VALUES(%s,'cisa_kev',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(doc,p.COMMIT,manifest['catalogVersion'],manifest['dateReleased'],1810,p.kev.digest(raw),sch,p.kev.digest(sch),lic,p.kev.digest(lic),Jsonb(manifest)))
                with c.cursor() as cur:
                    cur.executemany('INSERT INTO cti.v2_cve_source_observations VALUES(%s,%s,%s,%s)',[(doc,k,p.kev.digest(p.kev.canonical(v)),Jsonb(v)) for k,v in sorted(records.items())])
                verify_new(c,source,doc,manifest,records,raw,sch,lic,names)
                expected=dict(fingerprints)
                for t,i in [('data_sources',source),('raw_documents',doc)]: expected[t]=expected[t]+delta_row(c,t,cols[t],i)
                need(data_fingerprints(c,cols)==expected,'all 54 original table rows preserved except two expected inserts')
                need(old_schema(c)==old and old_acl(c)==acl and rolecheck(c)==roledata,'all original schema and ACL inventory and roles unchanged')
                allowed={S(c,'SELECT pg_get_serial_sequence(%s,\'id\')',('cti.'+t,)) for t in ('data_sources','raw_documents')}
                allowed={str(x).split('.')[-1] for x in allowed if x is not None}
                now=sequences(c)
                need(set(now)==set(seq) and all(now[k]==v for k,v in seq.items() if k not in allowed),'only source/document sequences may advance')
                report.update(status='commit_outcome_unknown',source_id=source,document_id=doc,records=1810); save()
            report['status']='committed_pending_postcheck'; save()
        with connect() as c:
            with c.transaction():
                c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
                identity(c,SOURCE,5432,sid); verify_new(c,source,doc,manifest,records,raw,sch,lic,names)
                need(old_schema(c)==old and old_acl(c)==acl and rolecheck(c)==roledata,'postcommit original schema and ACL unchanged')
                need(data_fingerprints(c,cols)==expected,'postcommit all original rows preserved')
        report['status']='local_33_4_cisa_snapshot_verified'
    finally:
        save(); print('DURUM:',report['status'],'| REPORT:',rd,flush=True)
        print('LIMIT: admin-only CISA snapshot; backup archive checked, not restored; no STIX synthesis, NVD, tenant access, automatic import, source activation or publication. Sequences are nontransactional; failed insert can leave gaps. Do not rerun after uncertain commit.',flush=True)
if __name__=='__main__':
    try: main()
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if isinstance(e,RuntimeError) else '',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)

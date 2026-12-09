"""Admin-only NVD batch archive import, guarded local transaction, no publication."""
import getpass, json, hashlib, traceback
from collections import Counter
from datetime import datetime
from pathlib import Path
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_33_4_kurulum as k
import cti_33_5_nvd as n
from nvd_evidence import load
from cti_31_8_prova import schema, data_fingerprints, sequences, table_columns
from cti_31_9_kurulum import acl_extra, identity, quiet
from cti_33_3_prova import p,h,S,SOURCE,need,file_hash
BASE=Path(__file__).resolve().parent
PRIOR=BASE.parent/'CTI_33_4_CISA_Kurulumu'/'reports'/'20261203_153253'/'report.json'
STATE=BASE.parent/'CTI_33_5_NVD_Entegrasyonu'/'state'

def rows_for_doc(c,t,cols,doc):
    query=sql.SQL('SELECT to_jsonb(r)::text FROM (SELECT {} FROM cti.{} WHERE document_id=%s) r').format(sql.SQL(',').join(map(sql.Identifier,cols)),sql.Identifier(t))
    return Counter(hashlib.sha256(r[0].encode()).hexdigest() for r in c.execute(query,(doc,)))

def verify(c,source,docs,pages,names):
    need(S(c,"SELECT count(*) FROM pg_tables WHERE schemaname='cti'")==56,'56 tables unchanged')
    need(S(c,'SELECT count(*) FROM cti.data_sources')==6 and S(c,'SELECT count(*) FROM cti.data_sources WHERE enabled OR redistribution_allowed')==0,'six disabled nonredistributable sources')
    need(c.execute('SELECT name,source_type,owner_organization_id,enabled,redistribution_allowed,base_url FROM cti.data_sources WHERE id=%s',(source,)).fetchone()==('NVD','nvd',1,False,False,n.ENDPOINT),'NVD source identity')
    need(len(docs)==len(set(docs))==19,'19 NVD documents')
    for doc,(raw,sha,url,evidence,out) in zip(docs,pages):
        rev='nvd.kev.batch.sha256.'+sha
        need(c.execute('SELECT source_id,external_key,original_url,raw_text,content_hash FROM cti.raw_documents WHERE id=%s',(doc,)).fetchone()==(source,rev,url,raw.decode('utf-8'),sha),'exact NVD raw response '+str(evidence['batch']))
        got=c.execute('SELECT provider,source_revision,catalog_version,released_at,record_count,catalog_sha256,schema_bytes,schema_sha256,license_bytes,license_sha256,evidence_manifest FROM cti.v2_cve_source_snapshots WHERE document_id=%s',(doc,)).fetchone()
        need(got==('nvd',rev,None,None,len(out),sha,None,None,None,None,evidence),'exact NVD snapshot '+str(evidence['batch']))
        got=c.execute('SELECT cve_id,record_sha256,payload FROM cti.v2_cve_source_observations WHERE document_id=%s',(doc,)).fetchall()
        need(len(got)==len(out) and {r[0] for r in got}==set(out) and all(out[i]==v and n.digest(n.canonical(v))==d for i,d,v in got),'exact NVD observations '+str(evidence['batch']))
    need(S(c,'SELECT count(*) FROM cti.v2_cve_source_snapshots')==20,'20 source snapshots')
    need(c.execute('SELECT count(*),count(DISTINCT cve_id) FROM cti.v2_cve_source_observations').fetchone()==(3620,1810),'3620 observations, 1810 distinct CVEs')
    need(S(c,"SELECT count(*) FROM (SELECT o.cve_id FROM cti.v2_cve_source_observations o JOIN cti.v2_cve_source_snapshots s USING(document_id) GROUP BY o.cve_id HAVING count(*)=2 AND count(DISTINCT s.provider)=2) q")==1810,'all CVEs paired by provider')
    need(S(c,'SELECT count(*) FROM cti.stix_object_versions')==31799 and S(c,'SELECT count(*) FROM cti.object_access_policies')==31796,'STIX counts unchanged')
    need(S(c,'SELECT count(*) FROM cti.v2_common_intel_approvals')==0 and S(c,'SELECT count(*) FROM cti.taxii_release_decisions')==0,'no publication')
    k.new_access(c,names)

def main():
    print('CTI 33.6 | LOCAL NVD KEV ENRICHMENT | NO PUBLICATION',flush=True)
    prior=json.loads(PRIOR.read_text(encoding='utf-8'))
    need(prior['status']=='local_33_4_cisa_snapshot_verified' and prior['records']==1810 and prior['publication_allowed'] is False,'successful 33.4 report')
    manifest,records=p.snapshot(); raw,sch,lic=[(p.SNAPSHOT/f).read_bytes() for f in p.kev.FILES]
    pages,summary=load(STATE,manifest,{x:p.kev.digest(p.kev.canonical(v)) for x,v in records.items()})
    need(summary['received']==1810 and summary['all_requested_returned'] is True,'complete NVD evidence')
    pw=getpass.getpass('PostgreSQL sifresi (postgres): ')
    bins=h.binaries(); need(' 18.' in h.command([bins['pg_dump'],'--version']),'PG18 tools')
    rd=BASE/'reports'/datetime.now().strftime('%Y%m%d_%H%M%S'); rd.mkdir(parents=True,exist_ok=False)
    dump=rd/'cti_before_33_6.backup'
    report={'status':'incomplete_before_commit','cisa_commit':n.COMMIT,'publication_allowed':False,'backup_restore_tested':False,'nvd_summary':summary}
    def save(): (rd/'report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    def connect(): return psycopg.connect(host=h.HOST,port=5432,dbname=SOURCE,user='postgres',password=pw,autocommit=True,connect_timeout=8,options='-c statement_timeout=120000 -c lock_timeout=10000')
    try:
        with connect() as c:
            with c.transaction():
                c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
                sid=S(c,'SELECT system_identifier FROM pg_control_system()'); identity(c,SOURCE,5432,sid); quiet(c)
                tables=[r[0] for r in c.execute("SELECT tablename FROM pg_tables WHERE schemaname='cti' ORDER BY 1")]
                need(len(tables)==56,'56 existing tables'); roledata=k.rolecheck(c); names=[r[0] for r in roledata[0]]
                c.execute(sql.SQL('LOCK TABLE {} IN SHARE ROW EXCLUSIVE MODE').format(sql.SQL(', ').join(sql.Identifier('cti',t) for t in tables)))
                quiet(c)
                k.verify_new(c,prior['source_id'],prior['document_id'],manifest,records,raw,sch,lic,names)
                need(S(c,'SELECT count(*) FROM cti.v2_ingest_work_leases')==0 and S(c,"SELECT count(*) FROM cti.stix_ingestion_items WHERE status IN ('queued','validated')")==0,'no pending work')
                cols=table_columns(c); need(set(tables)<=set(cols),'column inventory'); cols={t:cols[t] for t in tables}
                old=schema(c); acl=acl_extra(c); seq=sequences(c); fingerprints=data_fingerprints(c,cols)
                snap=S(c,'SELECT pg_export_snapshot()')
                h.command([bins['pg_dump'],'-h',h.HOST,'-p',5432,'-U','postgres','-d',SOURCE,'--no-password','-Fc','--snapshot='+snap,'-f',dump],pw,timeout=300)
                need(dump.stat().st_size>0,'backup archive created'); report['backup_sha256']=file_hash(dump)
                listing=h.command([bins['pg_restore'],'-l',dump],timeout=120)
                need('TABLE DATA' in listing and 'v2_cve_source_observations' in listing,'archive list readable'); save(); print('YEDEK:',dump,flush=True)
                need(input('1810 NVD kaydi icin ELS 33.6 AKTAR yaz: ').strip()=='ELS 33.6 AKTAR','explicit data import approval')
                quiet(c); identity(c,SOURCE,5432,sid); need(file_hash(dump)==report['backup_sha256'],'backup hash verified')
                source=S(c,"INSERT INTO cti.data_sources(owner_organization_id,name,source_type,base_url,enabled,redistribution_allowed,license_info) VALUES(1,'NVD','nvd',%s,false,false,%s) RETURNING id",(n.ENDPOINT,n.NOTICE+' No publication approval.'))
                docs=[]
                for raw,sha,url,evidence,out in pages:
                    rev='nvd.kev.batch.sha256.'+sha
                    doc=S(c,'INSERT INTO cti.raw_documents(source_id,external_key,original_url,raw_text,content_hash) VALUES(%s,%s,%s,%s,%s) RETURNING id',(source,rev,url,raw.decode('utf-8'),sha)); docs.append(doc)
                    c.execute("INSERT INTO cti.v2_cve_source_snapshots(document_id,provider,source_revision,record_count,catalog_sha256,evidence_manifest) VALUES(%s,'nvd',%s,%s,%s,%s)",(doc,rev,len(out),sha,Jsonb(evidence)))
                    with c.cursor() as cur: cur.executemany('INSERT INTO cti.v2_cve_source_observations VALUES(%s,%s,%s,%s)',[(doc,i,n.digest(n.canonical(v)),Jsonb(v)) for i,v in sorted(out.items())])
                    print('IMPORTED BATCH:',evidence['batch'],'|',len(out),flush=True)
                verify(c,source,docs,pages,names)
                expected=dict(fingerprints); expected['data_sources']=expected['data_sources']+k.delta_row(c,'data_sources',cols['data_sources'],source)
                for doc in docs:
                    expected['raw_documents']=expected['raw_documents']+k.delta_row(c,'raw_documents',cols['raw_documents'],doc)
                    for t in k.TABLES: expected[t]=expected[t]+rows_for_doc(c,t,cols[t],doc)
                need(data_fingerprints(c,cols)==expected,'all existing rows preserved except exact expected inserts')
                need(schema(c)==old and acl_extra(c)==acl and k.rolecheck(c)==roledata,'schema and roles and ACL unchanged')
                allowed={S(c,"SELECT pg_get_serial_sequence(%s,'id')",('cti.'+t,)) for t in ('data_sources','raw_documents')}; allowed={str(x).split('.')[-1] for x in allowed if x is not None}
                now=sequences(c); need(set(now)==set(seq) and all(now[t]==v for t,v in seq.items() if t not in allowed),'only expected sequences may advance')
                report.update(status='commit_outcome_unknown',source_id=source,document_ids=docs,records=1810); save()
            report['status']='committed_pending_postcheck'; save()
        with connect() as c:
            with c.transaction():
                c.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'); identity(c,SOURCE,5432,sid)
                verify(c,source,docs,pages,names)
                need(schema(c)==old and acl_extra(c)==acl and k.rolecheck(c)==roledata,'postcommit schema and ACL unchanged')
                need(data_fingerprints(c,cols)==expected,'postcommit existing rows preserved')
        report['status']='local_33_6_nvd_enrichment_verified'
    finally:
        save(); print('DURUM:',report['status'],'| REPORT:',rd,flush=True)
        print('LIMIT: admin-only targeted KEV CVEs; structural validation only; backup archive not restored; no full NVD coverage, STIX synthesis, scheduling, activation or publication. Failed inserts may leave sequence gaps. Do not rerun after uncertain commit.',flush=True)
if __name__=='__main__':
    try: main()
    except Exception as e:
        print('STOP:',type(e).__name__,getattr(e,'sqlstate',None),str(e) if isinstance(e,RuntimeError) else '',flush=True)
        for f in traceback.extract_tb(e.__traceback__): print(Path(f.filename).name,f.lineno,f.name,flush=True)
        raise SystemExit(1)

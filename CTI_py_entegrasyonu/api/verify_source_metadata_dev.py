"""Live verification of the source endpoint; reads only. Run with writers stopped."""
import getpass,warnings
from api.source_metadata_dev import TITLE,PATH
from api.source_metadata_contract_dev import validate_sources
from api.verify_actor_http_dev import request,require
from api.auth_verify_dev import authenticate
from api.actor_db_dev import actor_connection
USERS=((1,'demo@example.invalid',(0,0,0)),(900000000441,'analyst@example.invalid',(6,5,25)),(900000000442,'foreign@example.invalid',(0,0,0)))

def reference(p,d):
    with actor_connection(p) as conn:
        require(conn.execute("SELECT row_security_active('cti.data_sources'::regclass),row_security_active('cti.collection_runs'::regclass),row_security_active('cti.raw_documents'::regclass)").fetchone()==(True,True,True),'RLS off')
        src=conn.execute('SELECT id,name,source_type,enabled,fetch_interval_minutes,redistribution_allowed,created_at FROM cti.data_sources ORDER BY id').fetchall()
        runs=conn.execute('SELECT id,source_id,started_at,finished_at,status,fetched_count,processed_count FROM cti.collection_runs ORDER BY started_at DESC,id DESC').fetchall()
        docs=conn.execute('SELECT id,source_id,run_id,published_at,fetched_at FROM cti.raw_documents ORDER BY fetched_at DESC,id DESC').fetchall()
        require(all(not conn.execute("SELECT has_table_privilege(current_user,%s,'SELECT') OR has_any_column_privilege(current_user,%s,'SELECT')",('cti.'+t,'cti.'+t)).fetchone()[0] for t in ('stix_ingestion_items','stix_version_conflicts','v2_ingest_service_events','v2_ingest_work_leases')),'unexpected service privileges')
    from datetime import datetime
    names={r[0]:r[1] for r in src}; rr=[r for r in runs if r[1] in names];dd=[r for r in docs if r[1] in names];runmap={r[0]:r[1] for r in rr}
    require(d['totals']==dict(sources=len(src),enabled=sum(r[3] for r in src),runs=len(rr),completed=sum(r[4]=='completed' for r in rr),running=sum(r[4]=='running' for r in rr),partial_failed=sum(r[4] in ('partial','failed') for r in rr),documents=len(dd)),'totals mismatch')
    dt=lambda s:datetime.fromisoformat(s) if s else None
    for x,r in zip(d['sources'],src[:100],strict=True):
        require((x['id'],x['name'],x['source_type'],x['enabled'],x['fetch_interval_minutes'],x['redistribution_allowed'],dt(x['created_at']))==r and x['last_status']==next((v[4] for v in rr if v[1]==r[0]),None),'source mismatch')
    for x,r in zip(d['runs'],rr[:200],strict=True):
        require((x['id'],x['source_id'],dt(x['started_at']),dt(x['finished_at']),x['status'],x['fetched_count'],x['processed_count'])==r and x['source_name']==names[r[1]],'run mismatch')
    for x,r in zip(d['documents'],dd[:200],strict=True):
        require((x['id'],x['source_id'],x['run_id'],dt(x['published_at']),dt(x['fetched_at']))==(r[0],r[1],r[2] if runmap.get(r[2])==r[1] else None,r[3],r[4]) and x['source_name']==names[r[1]],'doc mismatch')

def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json');require(status==200 and spec['info']['title']==TITLE and len(spec['paths'])==12,'wrong API')
    print('M900 PASS - twelve routes')
    tokens=[]
    def call(method,path,token=None,data=None,expected=200):
        status,body,cache=request(method,path,data=data,token=token);require(status==expected and cache=='no-store',f'HTTP expected {expected}, got {status}');return body
    try:
        call('GET',PATH,expected=401);call('GET',PATH,'A'*43,expected=401)
        for uid,email,expected in USERS:
            password=getpass.getpass(f'APPLICATION password for {email}: ')
            try:
                p=authenticate(email,password);require(p.user_id==uid,'actor mismatch');token=call('POST','/api/v1/auth/login',data={'email':email,'password':password})['access_token'];tokens.append(token)
            finally:del password
            d=validate_sources(call('GET',PATH,token));reference(p,d)
            actual=tuple(d['totals'][k] for k in ('sources','runs','documents'));require(actual==expected,'source baseline changed; inspect')
            require(call('GET',PATH+'?user_id=900000000441&organization_id=1',token)==d,'override mismatch')
            print(f'M901 PASS - actor={uid}; sources={actual[0]}; runs={actual[1]}; documents={actual[2]}')
        print('M902 PASS - independent actor metadata, no restricted fields, no service SELECT, override isolation')
    finally:
        for token in tokens:
            call('POST','/api/v1/auth/logout',token);call('GET',PATH,token,expected=401)
    print('M903 PASS - invalid and logged-out tokens rejected')
    print('STAGE 9 SOURCE METADATA VERIFIED - READ ONLY; PIPELINE AUTHORIZATION OPEN')
if __name__=='__main__':main()

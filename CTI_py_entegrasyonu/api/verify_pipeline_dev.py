"""Explicit DEV acceptance: creates and revokes one audited one-hour grant.
No source, STIX, IAM or service data mutations. Stop writers. Starts with NO grants.
"""
import getpass, warnings
from api.pipeline_dev import TITLE, PATH
from api.pipeline_contract_dev import validate_pipeline
from api.verify_actor_http_dev import request,require
from api.auth_verify_dev import authenticate
from api.actor_db_dev import actor_connection
from api.verify_47_isolation_dev import environment_guard,connect,guard
USERS=((1,'demo@example.invalid'),(900000000441,'analyst@example.invalid'),(900000000442,'foreign@example.invalid'))
UID=900000000441
EXPECTED={'candidate_status':{'imported':31796,'duplicate':304},'conflict_status':{},'service_events':{'collect:queued':1,'import:claimed':100,'import:duplicate':100,'validate:claimed':100,'validate:validated':100},'leases':{'active':0,'expired':0}}
TABLES=('stix_ingestion_items','stix_version_conflicts','v2_ingest_service_events','v2_ingest_work_leases','pipeline_read_grants_dev','pipeline_grant_events_dev')
def main():
    environment_guard(); warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json');require(status==200 and spec['info']['title']==TITLE and len(spec['paths'])==13,'wrong API')
    print('P900 PASS - thirteen routes')
    if input('Type TEST-GRANT to authorize temporary audited Analyst grant and revoke: ')!='TEST-GRANT': raise SystemExit('Cancelled; no grant created')
    password=getpass.getpass('TEST PostgreSQL postgres password: ')
    admin=connect('cti_api_dev',password);del password
    tokens={};principals={};granted=False
    def call(method,path,token=None,data=None,expected=200):
        s,b,c=request(method,path,data=data,token=token);require(s==expected and c=='no-store',f'HTTP {path.split("?")[0]} expected {expected}, got {s}');return b
    try:
        guard(admin,'cti_api_dev')
        require(admin.execute('SELECT count(*) FROM cti.pipeline_read_grants_dev').fetchone()==(0,),'Existing grants: stop; do not overwrite')
        baseline=admin.execute('SELECT count(*) FROM cti.pipeline_grant_events_dev').fetchone()[0]
        call('GET',PATH,expected=401);call('GET',PATH,'A'*43,expected=401)
        for uid,email in USERS:
            pw=getpass.getpass(f'APPLICATION password for {email}: ')
            try:
                principal=authenticate(email,pw);require(principal.user_id==uid,'actor mismatch');principals[uid]=principal
                tokens[uid]=call('POST','/api/v1/auth/login',data={'email':email,'password':pw})['access_token']
            finally:del pw
            call('GET',PATH,tokens[uid],expected=403)
            with actor_connection(principal) as conn:
                require(conn.execute('SELECT cti.pipeline_summary_dev()').fetchone()==(None,),'unexpected summary')
                for table in TABLES:
                    require(conn.execute("SELECT NOT (has_table_privilege(current_user,%s,'SELECT') OR has_any_column_privilege(current_user,%s,'SELECT'))",('cti.'+table,'cti.'+table)).fetchone()==(True,),'direct table SELECT')
        print('P901 PASS - no grant: all denied; direct SELECT denied')
        admin.execute("SELECT cti.pipeline_grant_dev(%s,1,'cti_api_analyst_dev',1,'stage 9 HTTP acceptance')",(UID,));granted=True
        token=tokens[UID]
        summary=validate_pipeline(call('GET',PATH,token));require(summary==EXPECTED,'unexpected pipeline baseline; inspect')
        with actor_connection(principals[UID]) as conn:
            require(conn.execute('SELECT cti.pipeline_summary_dev()').fetchone()[0]==summary,'actor reference mismatch')
        require(call('GET',PATH+'?organization_id=900000000441&user_id=1',token)==summary,'override mismatch')
        for uid in (1,900000000442):call('GET',PATH+'?user_id=900000000441&organization_id=1',tokens[uid],expected=403)
        print('P902 PASS - authorized existing token; exact aggregate; override isolation')
        require(admin.execute("SELECT cti.pipeline_revoke_dev(%s,1,'stage 9 HTTP acceptance complete')",(UID,)).fetchone()==(True,),'revoke failed');granted=False
        call('GET',PATH,token,expected=403)
        require(call('GET','/api/v1/auth/me',token)['user_id']==UID,'session unexpectedly invalidated')
        require(admin.execute('SELECT count(*) FROM cti.pipeline_read_grants_dev').fetchone()==(0,),'unexpected remaining grants')
        require(admin.execute('SELECT count(*) FROM cti.pipeline_grant_events_dev').fetchone()==(baseline+2,),'audit delta mismatch')
        print('P903 PASS - same token denied after revoke; two audit records; no grants remain')
        for uid,tok in tokens.items():
            call('POST','/api/v1/auth/logout',tok);call('GET',PATH,tok,expected=401)
        tokens.clear()
        print('P904 PASS - sessions revoked')
    finally:
        try:
            if granted:
                try:
                    admin.execute("SELECT cti.pipeline_revoke_dev(%s,1,'stage 9 acceptance cleanup')",(UID,));print('CLEANUP - temporary grant revoked')
                except Exception:
                    print('CLEANUP INCOMPLETE - administrator must revoke test grant');raise
        finally:
            admin.close()
            for tok in tokens.values():
                try:call('POST','/api/v1/auth/logout',tok)
                except Exception:print('SESSION CLEANUP INCOMPLETE - restart DEV API')
    print('STAGE 9 PIPELINE HTTP VERIFIED - TEST GRANT REVOKED')
if __name__=='__main__':main()

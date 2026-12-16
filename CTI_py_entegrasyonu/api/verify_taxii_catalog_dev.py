"""Current empty DEV baseline acceptance via real HTTP + actor SQL. Read only."""
import getpass,warnings
from api.taxii_catalog_dev import TITLE,PATH,RLS_SQL
from api.taxii_catalog_contract_dev import validate_catalog,EMPTY
from api.verify_actor_http_dev import request,require
from api.auth_verify_dev import authenticate
from api.actor_db_dev import actor_connection
USERS=((1,'demo@example.invalid'),(900000000441,'analyst@example.invalid'),(900000000442,'foreign@example.invalid'))
def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json');require(status==200 and spec['info']['title']==TITLE and len(spec['paths'])==14,'wrong API')
    require(set(spec['paths'][PATH])=={'get'},'catalog not read-only')
    print('C100 PASS - fourteen routes; catalog GET only')
    tokens=[]
    def call(method,path,token=None,data=None,expected=200):
        s,b,c=request(method,path,data=data,token=token);require(s==expected and c=='no-store',f'HTTP {path.split("?")[0]} expected {expected}, got {s}');return b
    try:
        call('GET',PATH,expected=401);call('GET',PATH,'A'*43,expected=401)
        for uid,email in USERS:
            pw=getpass.getpass(f'APPLICATION password for {email}: ')
            try:
                p=authenticate(email,pw);require(p.user_id==uid,'actor mismatch');token=call('POST','/api/v1/auth/login',data={'email':email,'password':pw})['access_token'];tokens.append(token)
            finally: del pw
            with actor_connection(p) as conn:
                require(conn.execute(RLS_SQL).fetchone()==(True,True,True),'RLS inactive')
                require(conn.execute('SELECT (SELECT count(*) FROM cti.taxii_collections),(SELECT count(*) FROM cti.taxii_collection_objects)').fetchone()==(0,0),'baseline changed: inspect')
                for t in ('taxii_api_roots','collection_permissions','taxii_peers','taxii_sync_state','taxii_release_decisions'):
                    require(conn.execute("SELECT NOT(has_table_privilege(current_user,%s,'SELECT') OR has_any_column_privilege(current_user,%s,'SELECT'))",('cti.'+t,'cti.'+t)).fetchone()==(True,),'unexpected restricted SELECT')
            require(validate_catalog(call('GET',PATH,token))==EMPTY,'catalog not empty')
            require(call('GET',PATH+'?user_id=900000000441&organization_id=1',token)==EMPTY,'override mismatch')
            print(f'C101 PASS - actor={uid}; empty catalog and restricted ACL verified')
        print('C102 PASS - actor SQL reference and parameter isolation')
    finally:
        for t in tokens:
            call('POST','/api/v1/auth/logout',t);call('GET',PATH,t,expected=401)
    print('C103 PASS - invalid and logged-out tokens rejected')
    print('STAGE 10 INTERNAL TAXII CATALOG HTTP VERIFIED - EMPTY BASELINE; NO EXPORT')
if __name__=='__main__':main()

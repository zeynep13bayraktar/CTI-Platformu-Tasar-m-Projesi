"""Real HTTP baseline acceptance: no privileged role assignment or administrator password."""
import getpass,warnings
from api.iam_summary_dev import TITLE,PATH,SQL
from api.taxii_catalog_contract_dev import EMPTY,validate_catalog
from api.verify_actor_http_dev import request,require
from api.auth_verify_dev import authenticate
from api.actor_db_dev import actor_connection
USERS=((1,'demo@example.invalid'),(900000000441,'analyst@example.invalid'),(900000000442,'foreign@example.invalid'))
def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json');require(status==200 and spec['info']['title']==TITLE and len(spec['paths'])==16,'wrong API')
    require(set(spec['paths'][PATH])=={'get'},'IAM summary not read-only')
    print('K120 PASS - sixteen routes; IAM GET only')
    tokens=[]
    def call(method,path,token=None,data=None,expected=200):
        s,b,c=request(method,path,data=data,token=token);require(s==expected and c=='no-store',f'HTTP {path.split("?")[0]} expected {expected}, got {s}');return b
    try:
        call('GET',PATH,expected=401);call('GET',PATH,'A'*43,expected=401)
        for uid,email in USERS:
            pw=getpass.getpass(f'APPLICATION password for {email}: ')
            try:
                p=authenticate(email,pw);require(p.user_id==uid,'actor mismatch');token=call('POST','/api/v1/auth/login',data={'email':email,'password':pw})['access_token'];tokens.append(token)
            finally:del pw
            with actor_connection(p) as conn:
                require(conn.execute(SQL).fetchone()==(None,),'expected no IAM grant')
                for t in ('users', 'v2_org_memberships', 'v2_groups', 'v2_group_users', 'v2_group_roles', 'roles', 'role_permissions', 'v2_org_user_roles', 'v2_marking_clearances', 'object_access_policies', 'v2_object_restrictions', 'v2_authorized_members'):
                    require(conn.execute("SELECT NOT(has_table_privilege(current_user,%s,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR has_any_column_privilege(current_user,%s,'SELECT,INSERT,UPDATE'))",('cti.'+t,'cti.'+t)).fetchone()==(True,),'unexpected direct IAM access')
            call('GET',PATH,token,expected=403);call('GET',PATH+'?user_id=1&organization_id=1',token,expected=403)
            require(validate_catalog(call('GET','/api/v1/data/taxii/catalog',token))==EMPTY,'catalog baseline changed')
            print(f'K121 PASS - actor={uid}; denied summary, no direct IAM ACL, catalog preserved')
        print('K122 PASS - caller override denied')
    finally:
        for t in tokens:
            call('POST','/api/v1/auth/logout',t);call('GET',PATH,t,expected=401)
    print('K123 PASS - invalid and logged-out tokens rejected')
    print('STAGE 11 IAM HTTP BASELINE VERIFIED - NO PRIVILEGED GRANTS')
if __name__=='__main__':main()

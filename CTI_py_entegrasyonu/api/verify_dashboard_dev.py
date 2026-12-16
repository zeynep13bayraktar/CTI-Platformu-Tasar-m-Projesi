"""Real loopback verification. No admin credentials, writes or payload logging."""
import getpass,warnings,time
from datetime import datetime,date,timezone
from api.dashboard_dev import TITLE,PATH,PERIODS,validate_dashboard
from api.verify_stix_combined_actor_dev import request,LOGIN,LOGOUT
from api.verify_actor_http_dev import require
from api.auth_verify_dev import authenticate
from api.actor_db_dev import actor_connection
USERS=((1,'demo@example.invalid'),(900000000441,'analyst@example.invalid'),(900000000442,'foreign@example.invalid'))

def reference(principal,d):
    start=datetime.combine(date.fromisoformat(d['start']),datetime.min.time(),tzinfo=timezone.utc)
    end=datetime.fromisoformat(d['as_of'])
    with actor_connection(principal) as conn:
        # One independent row read, under the exact actor; compare in Python.
        rows=conn.execute('SELECT version_id,stix_id,object_type,ingested_at FROM cti.stix_object_versions').fetchall()
        period=[r for r in rows if start<=r[3]<=end]
        counts={};days={x['date']:0 for x in d['activity']}
        for vid,sid,t,stamp in period:
            counts[t]=counts.get(t,0)+1;days[stamp.astimezone(timezone.utc).date().isoformat()]+=1
        require(d['total_visible']==len(rows) and d['period_versions']==len(period) and d['period_objects']==len({r[1] for r in period}) and d['period_relationships']==counts.get('relationship',0),'counts_mismatch')
        require({x['object_type']:x['count'] for x in d['distribution']}==counts and {x['date']:x['count'] for x in d['activity']}==days,'distribution_or_daily_mismatch')
        recent=sorted(period,key=lambda r:(r[3],r[0]),reverse=True)[:10]
        require([(x['version_id'],x['stix_id'],x['object_type'],datetime.fromisoformat(x['ingested_at'])) for x in d['recent']]==recent,'recent_mismatch')
        require(not {4,5,6}&{r[0] for r in rows},'policyless_visible')

def main():
    warnings.simplefilter('error',getpass.GetPassWarning)
    status,spec,_=request('GET','/openapi.json');require(status==200 and spec['info']['title']==TITLE and len(spec['paths'])==11,'wrong_dashboard_server')
    print('D800 PASS - dashboard API, eleven routes')
    tokens=[]
    def call(method,path,token=None,data=None,expected=200):
        status,body,cache=request(method,path,data=data,token=token)
        require(status==expected and cache=='no-store',f'HTTP expected {expected}, got {status}')
        return body
    try:
        call('GET',PATH,expected=401)
        call('GET',PATH,'A'*43,expected=401)
        for uid,email in USERS:
            password=getpass.getpass(f'APPLICATION password for {email}: ')
            try:
                principal=authenticate(email,password);require(principal.user_id==uid,'actor_mismatch')
                token=call('POST',LOGIN,data={'email':email,'password':password})['access_token'];tokens.append(token)
            finally:del password
            call('GET',PATH+'?days=8',token,expected=422)
            for days in PERIODS:
                t=time.monotonic();d=call('GET',PATH+f'?days={days}',token);elapsed=time.monotonic()-t
                validate_dashboard(d,days);reference(principal,d)
                if uid==900000000442:require(d['total_visible']==0,'foreign_dashboard_leak')
                # A live MITRE gate is needed to exercise nonempty data; fail rather than silently accept expiry.
                else:require(d['total_visible']==31796,'baseline mismatch: check MITRE gate and dataset')
                print(f'D801 PASS - actor={uid}; days={days}; total={d["total_visible"]}; period={d["period_versions"]}; HTTP seconds={elapsed:.2f}')
            for x in d['recent'][:2]:
                item=call('GET','/api/v1/stix/versions/'+str(x['version_id']),token)
                require(item['stix_id']==x['stix_id'] and item['object_type']==x['object_type'] and (item['payload'].get('name') if isinstance(item['payload'].get('name'),str) else '')==x['name'],'recent detail mismatch')
        print('D802 PASS - independent actor counts, UTC daily/type totals, recent ordering, foreign isolation and details')
        require(call('GET',PATH+'?days=7&user_id=1',tokens[-1])['total_visible']==0,'override_leak')
    finally:
        for token in tokens:
            call('POST',LOGOUT,token);call('GET',PATH,token,expected=401)
    print('D803 PASS - invalid/logged-out sessions rejected')
    print('STAGE 8 DASHBOARD STIX VERIFIED - READ ONLY')
if __name__=='__main__':main()

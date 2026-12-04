"""Loopback-only reference request boundary; synthetic sessions, not an IdP or production API."""
import hashlib
import http.client
import json
import re
import secrets
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import cti_v2_concurrency_test as h
from cti_v2_29_11c_test import TAIL


def tests(connect,c,fx):
    a,b,au,ar,au2,ar2,br,col,vs=fx
    scalar=h.scalar
    with c.transaction():
        for n in (*TAIL,'29_11d_failure_audit_TEST.sql'):
            c.execute((h.BASE/n).read_text(encoding='utf-8'))
        c.execute("INSERT INTO cti.v2_org_user_roles(user_id,organization_id,role_id) SELECT %s,%s,id FROM cti.roles WHERE name='CTI v2 Analyst'",(au,a))
        bu=scalar(c,'SELECT user_id FROM cti.v2_db_actor_bindings WHERE db_role=%s',(br,))
        source=scalar(c,'SELECT id FROM cti.data_sources WHERE owner_organization_id=%s',(a,))
        writer='cti_2911d_audit_login'
        passwords={r:secrets.token_urlsafe(40) for r in (ar,br,writer)}
        c.execute("SET LOCAL password_encryption='scram-sha-256'")
        for role in (ar,br):
            c.execute(sql.SQL('ALTER ROLE {} LOGIN PASSWORD {}').format(sql.Identifier(role),sql.Literal(passwords[role])))
        c.execute(sql.SQL('CREATE ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(writer),sql.Literal(passwords[writer])))
        c.execute(sql.SQL('GRANT cti_v2_api_failure_writer TO {} WITH ADMIN FALSE, INHERIT TRUE, SET FALSE').format(sql.Identifier(writer)))
    def login(role):
        x=psycopg.connect(host=h.HOST,port=h.PORT,dbname=h.DB,user=role,password=passwords[role],autocommit=True,connect_timeout=8)
        try:
            if (scalar(x,'SHOW port'),scalar(x,'SELECT current_database()'),scalar(x,'SELECT session_user'))!=(str(h.PORT),h.DB,role):
                raise RuntimeError('Isolated login mismatch')
            return x
        except BaseException: x.close(); raise
    def log_failure(rid,reason,uid):
        # Separate connection and committed transaction after the operation transaction exits.
        with login(writer) as x:
            with x.transaction():
                x.execute("INSERT INTO cti.audit_logs(actor_kind,action,target_type,event_status,request_id,metadata) VALUES('service','api.request.rejected','api_request',%s,%s,%s)",('failure' if reason=='db_error' else 'denied',rid,Jsonb({'reason':reason,'subject_user_id':uid})))
    sessions={}
    def digest(token): return hashlib.sha256(token.encode('ascii')).digest()
    def issue(role,uid,seconds=60):
        token=secrets.token_urlsafe(40)
        sessions[digest(token)]=(role,uid,time.monotonic()+seconds)
        return token
    def revoke(token): sessions.pop(digest(token),None)
    ta,tb=issue(ar,au),issue(br,bu)
    class Rejected(Exception):
        def __init__(self,status,reason): self.status,self.reason=status,reason
    def dispatch(method,path,headers):
        rid=uuid.uuid4(); uid=None
        try:
            vals=headers.get_all('Authorization',[])
            match=re.fullmatch(r'Bearer ([A-Za-z0-9_-]{40,100})',vals[0]) if len(vals)==1 else None
            sess=sessions.get(digest(match.group(1))) if match else None
            if not sess: raise Rejected(401,'unauthenticated')
            role,uid,until=sess
            if time.monotonic()>=until: raise Rejected(401,'expired')
            m=re.fullmatch(r'/v1/(versions|sources|revoke)/([1-9][0-9]{0,17})',path)
            if not m or (method,m.group(1)) not in {('GET','versions'),('GET','sources'),('POST','revoke')}:
                raise Rejected(400,'invalid_request')
            if headers.get('Transfer-Encoding') or headers.get('Content-Length','0')!='0':
                raise Rejected(400,'invalid_request')
            kind,num=m.group(1),int(m.group(2))
            with login(role) as x:
                with x.transaction():
                    x.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED '+('READ ONLY' if method=='GET' else 'READ WRITE'))
                    x.execute("SET LOCAL statement_timeout='5s'")
                    if scalar(x,'SELECT cti.v2_actor_id()')!=uid: raise Rejected(401,'inactive')
                    if kind=='versions':
                        row=x.execute('SELECT payload FROM cti.stix_object_versions WHERE version_id=%s',(num,)).fetchone()
                    elif kind=='sources':
                        row=x.execute('SELECT id FROM cti.data_sources WHERE id=%s',(num,)).fetchone()
                    else:
                        # The recipient is a fixed synthetic fixture, not an arbitrary API input.
                        x.execute('SELECT cti.v2_revoke_org_grant(%s,%s,%s)',(num,b,rid)); row=(True,)
                    if row is None: raise Rejected(404,'not_visible')
                    result=row[0]
            return 200,{'request_id':str(rid),'result':result}
        except Rejected as exc: status,reason=exc.status,exc.reason
        except psycopg.Error as exc:
            status,reason=(403,'permission_denied') if exc.sqlstate=='42501' else (503,'db_error')
        try: log_failure(rid,reason,uid)
        except Exception: status=503  # Never report a successful operation if failure audit is unavailable.
        return status,{'request_id':str(rid),'error':'request rejected' if status!=503 else 'service unavailable'}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self): self.handle_request()
        def do_POST(self): self.handle_request()
        def handle_request(self):
            try: status,payload=dispatch(self.command,self.path,self.headers)
            except Exception: status,payload=503,{'error':'service unavailable'}
            body=json.dumps(payload,separators=(',',':')).encode('utf-8')
            self.send_response(status); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    passed=0; findings=[]
    def check(label,actual,expected=True):
        nonlocal passed
        if actual==expected: passed+=1; print('OK:',label,flush=True)
        else: findings.append(label); print('BULGU:',label,flush=True)
    def denied(x,q,args=()):
        try:
            with x.transaction(): x.execute(q,args)
        except psycopg.Error as exc: return exc.sqlstate=='42501'
        return False
    def audited(response,reason,uid):
        return scalar(c,"SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND actor_kind='service' AND action='api.request.rejected' AND event_status='denied' AND metadata=%s",(uuid.UUID(response['request_id']),Jsonb({'reason':reason,'subject_user_id':uid})))==1
    print('=== 29.11D: LOCAL HTTP / REQUEST BOUNDARY / FAILURE AUDIT ===',flush=True)
    with HTTPServer(('127.0.0.1',0),Handler) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        def req(path,token=None,method='GET',extra=None):
            conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=12)
            try:
                headers=dict(extra or {})
                if token is not None: headers['Authorization']='Bearer '+token
                conn.request(method,path,headers=headers); resp=conn.getresponse(); payload=json.loads(resp.read())
                return resp.status,payload,resp.getheader('Cache-Control')
            finally: conn.close()
        def reject(label,path,token,status,reason,uid,method='GET'):
            s,p,_=req(path,token,method); check(label,s,status); check(label+' durable audit',audited(p,reason,uid)); return p
        try:
            path='/v1/versions/'+str(vs[0]); sp='/v1/sources/'+str(source)
            s,p,cache=req(path,tb); check('B valid HTTP token',s,200); check('B real payload',p.get('result',{}).get('type'),'attack-pattern'); check('no cache header',cache,'no-store')
            check('A own source',req(sp,ta)[0],200)
            reject('B cannot see A raw source',sp,tb,404,'not_visible',bu)
            reject('missing token',path,None,401,'unauthenticated',None)
            reject('unknown token',path,secrets.token_urlsafe(40),401,'unauthenticated',None)
            reject('expired session',path,issue(br,bu,-1),401,'expired',bu)
            rejected=req(sp,tb,extra={'X-User-Id':str(au),'X-Organization-Id':str(a)})
            check('client identity headers ignored',rejected[0],404); check('spoof attempt attributed to B',audited(rejected[1],'not_visible',bu))
            reject('invalid route',path+'?user_id='+str(au),tb,400,'invalid_request',bu)
            p=reject('unauthorized RPC', '/v1/revoke/'+str(vs[0]),tb,403,'permission_denied',bu,'POST')
            check('failed RPC no success audit',scalar(c,"SELECT count(*) FROM cti.audit_logs WHERE request_id=%s AND event_status='success'",(uuid.UUID(p['request_id']),)),0)
            check('failed RPC leaves grant intact',req(path,tb)[0],200)
            with login(writer) as w,login(br) as reader:
                check('writer cannot read audit',denied(w,'SELECT * FROM cti.audit_logs'))
                check('writer cannot read CTI',denied(w,'SELECT * FROM cti.stix_object_versions'))
                check('writer cannot modify audit',denied(w,"UPDATE cti.audit_logs SET action='x'"))
                check('writer cannot delete audit',denied(w,'DELETE FROM cti.audit_logs'))
                check('writer cannot truncate audit',denied(w,'TRUNCATE cti.audit_logs'))
                q="INSERT INTO cti.audit_logs(actor_kind,action,target_type,event_status,request_id,metadata) VALUES('service','api.request.rejected','api_request',%s,%s,%s)"
                check('writer cannot fabricate success',denied(w,q,('success',uuid.uuid4(),Jsonb({'reason':'not_visible','subject_user_id':bu}))))
                check('writer cannot log extra fields',denied(w,q,('denied',uuid.uuid4(),Jsonb({'reason':'not_visible','subject_user_id':bu,'extra':'synthetic'}))))
                check('tenant cannot insert failure audit',denied(reader,q,('denied',uuid.uuid4(),Jsonb({'reason':'not_visible','subject_user_id':bu}))))
            c.execute('DELETE FROM cti.organization_object_grants WHERE version_id=%s AND organization_id=%s',(vs[0],b))
            reject('next request after revocation',path,tb,404,'not_visible',bu)
            check('unrelated grant preserved',req('/v1/versions/'+str(vs[1]),tb)[0],200)
            old=issue(br,bu); revoke(old); reject('logged out session',path,old,401,'unauthenticated',None)
            c.execute('UPDATE cti.v2_db_actor_bindings SET enabled=false WHERE db_role=%s',(br,))
            reject('disabled binding next request',path,tb,401,'inactive',bu)
            check('unrelated account remains active',req(sp,ta)[0],200)
            c.execute(sql.SQL('ALTER ROLE {} NOLOGIN').format(sql.Identifier(writer)))
            check('audit outage returns unavailable',req(path,None)[0],503)
        finally:
            server.shutdown(); thread.join(timeout=5)
    print('29.11D:',passed,'kontrol gecti;',len(findings),'bulgu.',flush=True)
    print('NOT: Local synthetic token issuer only; production IdP, vault, TLS, complete endpoint and TAXII integration, audit outage alerting, restore and full regression remain open.',flush=True)
    return findings+['Production acceptance not validated']

if __name__=='__main__':
    h.tests=tests
    print('29.11D candidate (shared isolated runner)',flush=True)
    try: raise SystemExit(h.main())
    except Exception as exc:
        print('DURDU:',type(exc).__name__,getattr(exc,'sqlstate',None),'Operation failed; details suppressed to protect credentials.',flush=True)
        raise SystemExit(1)

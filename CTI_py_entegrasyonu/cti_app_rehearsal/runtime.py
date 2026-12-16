"""Only a disposable T158 clone; no default target or dev vault fallback."""
from contextlib import contextmanager
from dataclasses import asdict
import json, os, re
from api.auth_users_dev import Credential, validate_records
from api.auth_verify_dev import Principal, authenticate, AuthenticationUnavailable
from api.auth_sessions_dev import InvalidSession
from api.actor_db_dev import IDENTITY_SQL as DEV_IDENTITY_SQL, OPTIONS
from .monitoring_dev import create_app as route_factory
HOST='127.0.0.1'; PORT=55433
PREFIX='cti14http_'
IDENTITY_SQL=DEV_IDENTITY_SQL.replace('cti.v2_auth_self_profile_dev()', 'cti.v2_auth_self_profile_app()')

def require(ok, reason):
    if not ok: raise RuntimeError(reason)

def valid_target(db): return isinstance(db,str) and re.fullmatch(r'cti14http_[0-9a-f]{16}',db) is not None

def principal_of(r): return Principal(r.user_id,r.organization_id,r.email,r.db_role,r.db_role_oid)

class Runtime:
    def __init__(self, db, records, protect, connector=None):
        require(valid_target(db),'Refused non-proof database')
        require(not any(k.upper().startswith('PG') for k in os.environ),'Unexpected PG environment')
        self.db=db; self.protect=protect; self.connector=connector
        self.blobs=[]
        records=validate_records(list(records))
        for r in records:
            require(r.db_role.startswith('cti_api_r14_'+db[-16:]+'_'),'Wrong proof role namespace')
            raw=json.dumps({'context':'CTI14-HTTP-PROOF-v1','db':db,'port':PORT,'record':asdict(r)},ensure_ascii=True).encode('ascii')
            blob=protect(raw,True)
            require(0<len(blob)<=65536 and r.db_password.encode('ascii') not in blob,'Unsafe encrypted proof record')
            self.blobs.append(blob)
        require(self.records()==records,'DPAPI roundtrip mismatch')

    def records(self):
        result=[]
        for blob in self.blobs:
            d=json.loads(self.protect(blob,False))
            require(set(d)=={'context','db','port','record'} and (d['context'],d['db'],d['port'])==('CTI14-HTTP-PROOF-v1',self.db,PORT),'Credential context mismatch')
            r=Credential(**d['record'])
            require(r.db_role.startswith('cti_api_r14_'+self.db[-16:]+'_'),'Wrong proof role namespace')
            result.append(r)
        return validate_records(result)

    def record(self,p):
        matches=[r for r in self.records() if principal_of(r)==p]
        if len(matches)!=1: raise InvalidSession('Invalid identity')
        return matches[0]

    def assert_identity(self,c,p):
        row=c.execute(IDENTITY_SQL).fetchone()
        expected=(self.db,str(PORT),p.db_role,p.db_role,p.user_id,'on','read committed',p.db_role_oid,True,False,False,False,False,False,True,p.user_id,p.organization_id,p.email,True)
        if row is None or tuple(row[:-1])!=expected or row[-1] not in (HOST,HOST+'/32'): raise InvalidSession('Invalid proof identity')

    @contextmanager
    def connection(self,p):
        if type(p) is not Principal: raise InvalidSession('Invalid session')
        try:
            require(valid_target(self.db) and not any(k.upper().startswith('PG') for k in os.environ),'Wrong proof target')
            r=self.record(p)
            if self.connector is None:
                import psycopg
                connector=psycopg.connect
            else: connector=self.connector
            with connector(host=HOST,hostaddr=HOST,port=PORT,dbname=self.db,user=r.db_role,password=r.db_password,connect_timeout=8,application_name='cti14_http_proof',options=OPTIONS) as c:
                self.assert_identity(c,p); yield c; self.assert_identity(c,p)
        except (InvalidSession,AuthenticationUnavailable): raise
        except Exception: raise AuthenticationUnavailable('Proof service unavailable') from None

    def check_actor(self,role,password,uid,oid):
        matches=[r for r in self.records() if (r.db_role,r.db_password,r.user_id,r.db_role_oid)==(role,password,uid,oid)]
        require(len(matches)==1,'Credential mismatch')
        with self.connection(principal_of(matches[0])): pass
        return oid

    def verify(self,email,password):
        return authenticate(email,password,loader=self.records,actor_check=self.check_actor)

    def validate(self,p):
        with self.connection(p): pass

    def app(self):
        app=route_factory(verify=self.verify,validate=self.validate,connection=self.connection)
        app.title='CTI T158 disposable rehearsal only'; app.version='0.14.158'
        return app

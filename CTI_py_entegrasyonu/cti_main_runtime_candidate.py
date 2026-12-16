"""T161 candidate only: no default loader, no runnable ASGI singleton or vault fallback."""
from contextlib import contextmanager
import os, re
from api.auth_users_dev import validate_records
from api.auth_verify_dev import Principal, authenticate, AuthenticationUnavailable
from api.auth_sessions_dev import InvalidSession
from api.actor_db_dev import OPTIONS
from cti_app_rehearsal.runtime import IDENTITY_SQL, principal_of
from cti_app_rehearsal.monitoring_dev import create_app as route_factory
HOST='127.0.0.1'; PORT=5432; DB='cti_platformu_vt'
ROLE_PATTERN=r'cti_api_app_[0-9a-f]{16}'
PROBE='/api/v1/dev/actor-check'
PATHS={ '/api/v1'+p for p in ('/auth/login','/auth/logout','/auth/me','/auth/access','/stix/versions','/stix/versions/{version_id}','/stix/search','/stix/graph/{version_id}','/stix/mitre','/stix/dashboard','/data/sources','/data/taxii/catalog','/data/pipeline','/data/sharing/summary','/admin/iam/summary','/monitoring/audit','/monitoring/health')}

def require(ok,msg):
    if not ok: raise RuntimeError(msg)

def valid_role(role): return isinstance(role,str) and re.fullmatch(ROLE_PATTERN,role) is not None

def routes(verify,validate,connection):
    app=route_factory(verify=verify,validate=validate,connection=connection)
    require(sum(getattr(r,'path',None)==PROBE for r in app.router.routes)==1,'Unexpected diagnostic route')
    app.router.routes[:]=[r for r in app.router.routes if getattr(r,'path',None)!=PROBE]
    app.openapi_schema=None
    require(set(app.openapi()['paths'])==PATHS,'Main API route contract differs')
    app.title='CTI local main API candidate'; app.version='0.14.161'
    app.openapi_schema=None
    return app

class MainRuntimeCandidate:
    def __init__(self, database_oid, loader, connector=None):
        require(type(database_oid) is int and 0<database_oid<=4294967295,'Invalid main database OID')
        require(callable(loader),'Explicit main credential loader required')
        self.database_oid=database_oid; self.loader=loader; self.connector=connector
    def records(self):
        rows=validate_records(list(self.loader()))
        require(all(valid_role(r.db_role) for r in rows),'Not a permanent main credential')
        return rows
    def record(self,p):
        rows=[r for r in self.records() if principal_of(r)==p]
        if len(rows)!=1: raise InvalidSession('Invalid identity')
        return rows[0]
    def identity(self,c,p):
        row=c.execute(IDENTITY_SQL).fetchone()
        expected=(DB,str(PORT),p.db_role,p.db_role,p.user_id,'on','read committed',p.db_role_oid,True,False,False,False,False,False,True,p.user_id,p.organization_id,p.email,True)
        if row is None or tuple(row[:-1])!=expected or row[-1] not in (HOST,HOST+'/32'):
            raise InvalidSession('Invalid main identity')
        if c.execute('SELECT oid FROM pg_database WHERE datname=current_database()').fetchone()!=(self.database_oid,):
            raise InvalidSession('Wrong main database OID')
    @contextmanager
    def connection(self,p):
        if type(p) is not Principal: raise InvalidSession('Invalid session')
        try:
            require(not any(k.upper().startswith('PG') for k in os.environ),'Unexpected PG environment')
            r=self.record(p)
            if self.connector is None:
                import psycopg
                connector=psycopg.connect
            else: connector=self.connector
            with connector(host=HOST,hostaddr=HOST,port=PORT,dbname=DB,user=r.db_role,password=r.db_password,require_auth='scram-sha-256',connect_timeout=8,application_name='cti_main_api_candidate',options=OPTIONS) as c:
                self.identity(c,p); yield c; self.identity(c,p)
        except (InvalidSession,AuthenticationUnavailable): raise
        except Exception: raise AuthenticationUnavailable('Main service unavailable') from None
    def check_actor(self,role,password,uid,oid):
        matches=[r for r in self.records() if (r.db_role,r.db_password,r.user_id,r.db_role_oid)==(role,password,uid,oid)]
        require(len(matches)==1,'Credential mismatch')
        with self.connection(principal_of(matches[0])): pass
        return oid
    def verify(self,email,password): return authenticate(email,password,loader=self.records,actor_check=self.check_actor)
    def validate(self,p):
        with self.connection(p): pass
    def app(self): return routes(self.verify,self.validate,self.connection)

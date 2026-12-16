"""Single local enrolled main credential; no dev credential fallback."""
from dataclasses import asdict
import hashlib, json, os
from pathlib import Path
from api.auth_users_dev import Credential, ITERATIONS
from cti_main_runtime_candidate import DB, PORT, valid_role, require, MainRuntimeCandidate
FORMAT='els-cti-main-app-v1'

def encode(record,identity):
    require(valid_role(record.db_role),'Wrong main credential role')
    return json.dumps({'format':FORMAT,'database':DB,'port':PORT,'iterations':ITERATIONS,'identity':identity,'credential':asdict(record)},ensure_ascii=True,separators=(',',':')).encode('ascii')

def decode(raw,identity):
    require(0<len(raw)<=65536,'Invalid credential size')
    d=json.loads(raw)
    require(set(d)=={'format','database','port','iterations','identity','credential'} and (d['format'],d['database'],d['port'],d['iterations'],d['identity'])==(FORMAT,DB,PORT,ITERATIONS,identity),'Wrong main credential context')
    r=Credential(**d['credential']); require(valid_role(r.db_role),'Wrong main credential role'); return r

def sha(blob):return hashlib.sha256(blob).hexdigest()

def write_vault(root,record,identity,protect):
    raw=encode(record,identity); blob=protect(raw,True)
    require(0<len(blob)<=65536 and record.db_password.encode('ascii') not in blob and protect(blob,False)==raw,'DPAPI verification failed')
    root.mkdir() # no overwrite, current user's LocalAppData
    path=root/'credential.dpapi'
    with path.open('xb') as f:f.write(blob);f.flush();os.fsync(f.fileno())
    require(decode(protect(path.read_bytes(),False),identity)==record,'Vault roundtrip failed')
    return sha(blob)

def load_vault(root,identity,expected_sha,protect,path_check):
    path_check(root,True); p=path_check(root/'credential.dpapi',False)
    require(0<p.stat().st_size<=65536,'Invalid encrypted size')
    blob=p.read_bytes(); require(sha(blob)==expected_sha,'Main vault differs from accepted enrollment')
    return decode(protect(blob,False),identity)

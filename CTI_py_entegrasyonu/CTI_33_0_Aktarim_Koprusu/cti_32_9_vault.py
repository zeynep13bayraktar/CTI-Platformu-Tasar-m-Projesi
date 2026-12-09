"""Windows current-user DPAPI enrollment and read-only service authentication probe."""
import argparse
import ctypes as C
from ctypes import wintypes as W
import getpass
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import warnings

DB = 'cti_platformu_vt'
USERS = {'collect': 'cti_collector_login', 'validate': 'cti_validator_login', 'import': 'cti_importer_login'}
RPC = {'collect': ['v2_collect_taxii_page'], 'validate': ['v2_claim_validation','v2_finish_validation','v2_renew_validation'], 'import': ['v2_claim_import','v2_finish_import','v2_renew_import']}
BASE = Path(__file__).resolve().parent


def require(ok, msg):
    if not ok: raise RuntimeError(msg)


def hidden(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        return getpass.getpass(prompt)


def valid_password(p):
    return len(p) >= 20 and all(33 <= ord(x) <= 126 for x in p)


def entropy(stage):
    require(stage in USERS, 'unknown_stage')
    return ('els-cti-local-v1/127.0.0.1:5432/'+DB+'/'+USERS[stage]).encode('ascii')


class Blob(C.Structure):
    _fields_ = [('cbData', W.DWORD), ('pbData', C.c_void_p)]


def dpapi(data, stage, protect):
    require(os.name == 'nt', 'Windows_required')
    require(isinstance(data, bytes) and 0 < len(data) <= 65536, 'invalid_blob_size')
    crypt = C.WinDLL('crypt32', use_last_error=True)
    kernel = C.WinDLL('kernel32', use_last_error=True)
    ptr = C.POINTER(Blob)
    crypt.CryptProtectData.argtypes = [ptr,W.LPCWSTR,ptr,C.c_void_p,C.c_void_p,W.DWORD,ptr]
    crypt.CryptProtectData.restype = W.BOOL
    crypt.CryptUnprotectData.argtypes = [ptr,C.c_void_p,ptr,C.c_void_p,C.c_void_p,W.DWORD,ptr]
    crypt.CryptUnprotectData.restype = W.BOOL
    kernel.LocalFree.argtypes = [C.c_void_p]
    kernel.LocalFree.restype = C.c_void_p
    a = C.create_string_buffer(data); b = C.create_string_buffer(entropy(stage))
    ib = Blob(len(data), C.addressof(a)); eb = Blob(len(entropy(stage)), C.addressof(b)); ob = Blob()
    try:
        if protect:
            ok = crypt.CryptProtectData(C.byref(ib),None,C.byref(eb),None,None,1,C.byref(ob))
        else:
            ok = crypt.CryptUnprotectData(C.byref(ib),None,C.byref(eb),None,None,1,C.byref(ob))
        if not ok: raise C.WinError(C.get_last_error())
        require(ob.pbData and 0 < ob.cbData <= 65536,'invalid_dpapi_output')
        return C.string_at(ob.pbData, ob.cbData)
    finally:
        C.memset(C.addressof(a),0,C.sizeof(a))
        if ob.pbData:
            C.memset(ob.pbData,0,ob.cbData)
            kernel.LocalFree(ob.pbData)


def plain_path(path, directory=False):
    s = path.lstat()
    require(not path.is_symlink() and not (getattr(s,'st_file_attributes',0) & 0x400),'reparse_point_refused')
    require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode),'unexpected_file_type')
    return path


def vault_path():
    require(os.name=='nt','Windows_required')
    p = Path(os.environ['LOCALAPPDATA'])
    require(p.is_absolute(),'invalid_LOCALAPPDATA')
    plain_path(p,True)
    return p/'ELS_CTI_local_v1'


def load_password(stage, root=None):
    require(stage in USERS,'unknown_stage')
    root = vault_path() if root is None else root
    plain_path(root,True)
    f = plain_path(root/(stage+'.dpapi'))
    require(0 < f.stat().st_size <= 65536,'invalid_blob_size')
    p = dpapi(f.read_bytes(),stage,False).decode('ascii')
    require(valid_password(p),'invalid_password_format')
    return p


def check_login(stage,pw):
    import psycopg
    # Strip libpq environment overrides; never use an implicit database or password.
    for k in list(os.environ):
        if k.upper().startswith('PG'): del os.environ[k]
    name=USERS[stage]
    with psycopg.connect(host='127.0.0.1',port=5432,dbname=DB,user=name,password=pw,
                          connect_timeout=8,autocommit=True,application_name='cti_vault_probe_'+stage,
                          options='-c default_transaction_read_only=on -c statement_timeout=10000 -c lock_timeout=3000') as c:
        row=c.execute("SELECT current_user,session_user,current_database(),current_setting('port'),current_setting('transaction_read_only')").fetchone()
        require(row==(name,name,DB,'5432','on'),'identity_or_read_only_mismatch')
        row=c.execute('SELECT rolcanlogin,rolsuper,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls FROM pg_roles WHERE rolname=current_user').fetchone()
        require(row==(True,False,False,False,False,False),'unexpected_role_attributes')
        names=[r[0] for r in c.execute("SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti' AND has_function_privilege(p.oid,'EXECUTE') ORDER BY 1").fetchall()]
        require(names==RPC[stage],'unexpected_rpc_permissions')
    print('OK: read-only service login '+stage,flush=True)


def write_store(root, passwords, encrypt=dpapi):
    require(not root.exists() and not root.is_symlink(),'vault_already_exists_use_verify')
    temp=Path(tempfile.mkdtemp(prefix='.els_cti_',dir=root.parent))
    try:
        for stage in USERS:
            enc=encrypt(passwords[stage].encode('ascii'),stage,True)
            require(isinstance(enc,bytes) and 0<len(enc)<=65536,'invalid_encrypted_blob')
            require(passwords[stage].encode('ascii') not in enc,'plaintext_found_in_blob')
            with (temp/(stage+'.dpapi')).open('xb') as f:
                f.write(enc); f.flush(); os.fsync(f.fileno())
        # On Windows rename refuses an existing destination. No overwrite.
        require(not root.exists() and not root.is_symlink(),'vault_already_exists_use_verify')
        temp.rename(root)
    finally:
        if temp.exists(): shutil.rmtree(temp)


def verify_all():
    for stage in USERS:
        p=subprocess.run([sys.executable,str(Path(__file__).resolve()),'--probe',stage],
                         stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         encoding='utf-8',errors='replace',timeout=45)
        require(p.returncode==0,'fresh_process_probe_failed_'+stage)
        require(p.stdout.strip()=='OK: read-only service login '+stage,'unexpected_probe_output_'+stage)
        print(p.stdout.strip(),flush=True)


def enroll():
    root=vault_path()
    require(not root.exists() and not root.is_symlink(),'vault_already_exists_use_verify')
    prior=BASE.parent/'CTI_32_5_Gercek_Worker_Dongusu'/'reports'/'20261203_142516'/'report.json'
    require(json.loads(prior.read_text(encoding='utf-8')).get('status')=='local_32_5_network_worker_pilot_verified','32_5_pilot_report_required')
    passwords={}
    for stage,name in USERS.items():
        while True:
            p=hidden(name+' mevcut parola: ')
            q=hidden(name+' tekrar: ')
            if p==q and valid_password(p) and p not in passwords.values(): break
            print('Parola kosullari/eslesme basarisiz; tekrar dene.',flush=True)
        check_login(stage,p)
        passwords[stage]=p
    if input('Uc parolayi yerel DPAPI ile saklamak icin ELS 32.9 SAKLA yaz: ')!='ELS 32.9 SAKLA':
        print('STOP: approval_not_given',flush=True); return 1
    write_store(root,passwords)
    passwords.clear()
    print('OK: encrypted files stored outside project',flush=True)
    verify_all()
    print('DURUM: local_dpapi_service_credentials_verified',flush=True)
    return 0


def main():
    p=argparse.ArgumentParser(); g=p.add_mutually_exclusive_group(); g.add_argument('--verify',action='store_true'); g.add_argument('--probe',choices=USERS); a=p.parse_args()
    if a.probe:
        check_login(a.probe,load_password(a.probe)); return 0
    print('CTI 32.9 | CURRENT USER DPAPI | READ ONLY DB PROBE',flush=True)
    if a.verify:
        verify_all(); print('DURUM: local_dpapi_service_credentials_verified',flush=True); return 0
    return enroll()


if __name__=='__main__':
    try: raise SystemExit(main())
    except (Exception,KeyboardInterrupt) as e:
        # No exception text, credentials, driver DSNs or raw blobs in logs.
        print('STOP:',type(e).__name__,'sqlstate:',getattr(e,'sqlstate',None),'| no database writes; existing vault preserved',flush=True)
        raise SystemExit(1)

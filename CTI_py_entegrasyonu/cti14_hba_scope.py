"""T162: stage and verify a role-specific HBA prefix. Never edits the live file or creates roles."""
import argparse, getpass, json, os, warnings
from pathlib import Path
import cti14_main_cutover as cut
from cti14_runtime_prepare import collect
from cti_main_runtime_candidate import valid_role, DB
from cti14_relation_diagnostic import RUN_ID
from cti14_restore_rehearsal import require,digest

SCOPE='T162 exact planned login HBA scope only; no account or effective actor authentication proof'
BOM=b'\xef\xbb\xbf'

def rule_lines(role,local=False):
    require(valid_role(role),'Invalid planned login')
    lines=[f'host {DB} {role} 127.0.0.1/32 scram-sha-256',f'host replication {role} all reject',f'host all {role} all reject']
    if local: lines += [f'local replication {role} reject',f'local all {role} reject']
    return lines

def normalized(raw):
    require(b'\x00' not in raw,'Unexpected HBA encoding; inspect manually')
    return raw.replace(b'\r\n',b'\n')

def prefix(raw,role,local=False):
    raw=normalized(raw)
    bom=BOM if raw.startswith(BOM) else b''
    body=raw[len(bom):]
    return bom+('\n'.join(rule_lines(role,local))+'\n').encode('ascii')+body

def read_rows(c):
    rows=c.execute('SELECT rule_number,file_name,line_number,type,database,user_name,address,netmask,auth_method,options,error FROM pg_hba_file_rules ORDER BY rule_number NULLS LAST').fetchall()
    require(rows and all(r[0] is not None and r[-1] is None for r in rows),'HBA parse error or empty rule set')
    require([r[0] for r in rows]==list(range(1,len(rows)+1)),'Unexpected HBA ordering')
    return rows

def remaining_hash(rows):
    # Physical line numbers and rule numbers change on prepend; preserve file names and every parsed field.
    return digest([(r[1],*r[3:]) for r in rows])

def check_prefix(rows,role,local,filename,old_hash):
    expected=[('host',[DB],[role],'127.0.0.1','255.255.255.255','scram-sha-256'),('host',['replication'],[role],'all',None,'reject'),('host',['all'],[role],'all',None,'reject')]
    if local: expected += [('local',['replication'],[role],None,None,'reject'),('local',['all'],[role],None,None,'reject')]
    n=len(expected)
    require(len(rows)>n,'Missing original HBA rules')
    for r,e in zip(rows[:n],expected):
        require(Path(r[1]).resolve()==Path(filename).resolve() and tuple(r[3:9])==e and not r[9] and r[10] is None,'Unexpected first HBA rule')
    require(remaining_hash(rows[n:])==old_hash,'Original parsed HBA rules changed')


def read_json(p):
    from api.db import plain_path
    return json.loads(plain_path(p,False).read_text(encoding='utf-8'))


def context():
    from api.db import plain_path
    require(os.name=='nt' and not any(k.upper().startswith('PG') for k in os.environ),'Windows only; unset PG environment')
    base=plain_path(Path(os.environ['LOCALAPPDATA']),True)
    root=base/'ELS_CTI_stage14_rehearsal'/RUN_ID; out=root/'main_cutover_t159'
    for p in (root.parent,root,out):plain_path(p,True)
    require(not (root/'cluster'/'postmaster.pid').exists(),'Stop rehearsal first')
    record=read_json(out/'main_migration_accepted.json'); plan=read_json(out/'main_runtime_prepare.json')
    require(plan['run_id']==RUN_ID and plan['scope']=='read-only planning; no actor, no persistent vault or effective authentication proof','Wrong T161 plan')
    for k in ('main_identity','main_snapshot','extra_acl_digest'):require(plan[k]==record[k],'T161/T160 record mismatch')
    require(valid_role(plan['planned_role']),'Bad planned role')
    require(not (base/'ELS_CTI_main_app_v1').exists(),'Unexpected permanent credential directory')
    return out,record,plan


def inspect(pw,record,plan):
    from api.db import plain_path
    with cut.connect(pw,True) as c:
        state,rules,hba_hash,others=collect(c,record,plan['planned_role'])
        filename=Path(c.execute('SHOW hba_file').fetchone()[0]); require(filename.is_absolute(),'HBA path not absolute')
        path=plain_path(filename,False)
        rows=read_rows(c)
        require(path.stat().st_size<=2_000_000,'HBA unexpectedly large')
        raw=path.read_bytes(); normalized(raw)
    return filename,raw,rows,hba_hash,others


def main():
    from api.db import plain_path
    p=argparse.ArgumentParser(); group=p.add_mutually_exclusive_group(required=True); group.add_argument('--prepare',action='store_true'); group.add_argument('--verify',action='store_true'); args=p.parse_args()
    out,record,plan=context(); role=plan['planned_role']; folder=out/'hba_scope_t162'; pending=folder/'prepared.json'; accepted=folder/'accepted.json'
    require(not accepted.exists(),'Already accepted; do not repeat')
    if args.prepare: require(not folder.exists(),'Existing HBA preparation; inspect, do not overwrite')
    else: plain_path(folder,True); require(pending.is_file(),'Prepare first')
    require(input('Type '+('PREPARE-HBA-14' if args.prepare else 'VERIFY-HBA-14')+': ').strip()==('PREPARE-HBA-14' if args.prepare else 'VERIFY-HBA-14'),'Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning); pw=getpass.getpass('MAIN postgres password (read only): ')
    filename,raw,rows,hba_hash,others=inspect(pw,record,plan)
    if args.prepare:
        require(hba_hash==plan['hba_digest'] and others==plan['other_connectable_dbs'],'HBA or other DB scope changed since T161')
        local=any(r[3]=='local' for r in rows)
        require(b'cti_api_app_' not in raw or role.encode('ascii') not in raw,'Planned login already mentioned in HBA')
        folder.mkdir(); backup=folder/'pg_hba.original'; candidate=folder/'pg_hba.candidate.conf'
        # Only private local copies are written, never the server file.
        with backup.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
        desired=prefix(raw,role,local)
        if b'\r\n' in raw:desired=desired.replace(b'\n',b'\r\n')
        with candidate.open('xb') as f:f.write(desired);f.flush();os.fsync(f.fileno())
        cut.write_new(pending,{'scope':SCOPE,'run_id':RUN_ID,'main_identity':record['main_identity'],'role':role,'hba_file':str(filename),'old_hash':remaining_hash(rows),'original_sha256':__import__('hashlib').sha256(raw).hexdigest(),'local':local,'t161_hba_digest':hba_hash})
        require(inspect(pw,record,plan)==(filename,raw,rows,hba_hash,others),'Main/HBA changed during preparation')
        print('T162A PASS - exact T160/T161 state and original parsed HBA rules verified')
        print('T162B PASS - private original backup and candidate written; live file NOT edited')
        print('Live HBA path (local only):',filename)
        print('Original backup (keep private):',backup)
        print('Candidate (keep private):',candidate)
        print('Insert ONLY these lines at the very top of the live HBA file, using elevated editor if needed:')
        for line in rule_lines(role,local):print(line)
        print('STAGE 14 HBA PREFIX PREPARED - MANUAL EDIT AND VERIFY PENDING')
    else:
        import hashlib
        prep=read_json(pending)
        require(prep['scope']==SCOPE and prep['run_id']==RUN_ID and prep['main_identity']==record['main_identity'] and prep['role']==role and prep['t161_hba_digest']==plan['hba_digest'],'Wrong HBA preparation record')
        original=plain_path(folder/'pg_hba.original',False).read_bytes()
        require(hashlib.sha256(original).hexdigest()==prep['original_sha256'],'Original backup changed')
        require(str(filename)==prep['hba_file'],'HBA location changed')
        require(normalized(raw)==prefix(original,role,prep['local']),'Live file differs from exact prefix + original; do not enroll')
        check_prefix(rows,role,prep['local'],filename,prep['old_hash'])
        print('T162C PASS - exact login-only HBA prefix; original rules preserved; no parse errors')
        require(inspect(pw,record,plan)==(filename,raw,rows,hba_hash,others),'Main/HBA changed during verification')
        cut.write_new(accepted,{'scope':SCOPE,'run_id':RUN_ID,'main_identity':record['main_identity'],'role':role,'hba_file':str(filename),'hba_digest':hba_hash,'parsed_hash':remaining_hash(rows),'live_sha256':hashlib.sha256(raw).hexdigest(),'original_sha256':prep['original_sha256']})
        print('T162D PASS - exact main SQL state unchanged; fresh admin connection and HBA inventory verified')
        print('STAGE 14 HBA SCOPE VERIFIED - NO ACCOUNT; ACTOR AUTHENTICATION PENDING')

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if type(e) is RuntimeError else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not rerun migration, delete records, or share HBA contents/passwords. If live HBA edit was made, preserve original backup; inspect before enrollment.')
        raise SystemExit(1) from None

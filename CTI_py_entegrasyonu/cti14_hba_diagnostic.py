"""T162 read-only HBA mismatch diagnostic; never edits live HBA or enrolls users."""
import getpass, hashlib, warnings
from pathlib import Path
import cti14_hba_scope as h


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def formatting(raw):
    raw=h.normalized(raw)
    if raw.startswith(h.BOM): raw=raw[len(h.BOM):]
    return tuple(line.strip(b' \t') for line in raw.split(b'\n') if line.strip(b' \t'))


def classify(raw, original, candidate, rows, prep, filename):
    expected=h.prefix(original,prep['role'],prep['local'])
    h.require(h.normalized(candidate)==expected,'Private candidate differs from reconstructed expected file')
    old_ok=h.remaining_hash(rows)==prep['old_hash']
    try:
        h.check_prefix(rows,prep['role'],prep['local'],filename,prep['old_hash'])
        new_ok=True
    except RuntimeError:
        new_ok=False
    if new_ok and h.normalized(raw)==expected:
        return 'EXACT_ALREADY',old_ok,new_ok
    if old_ok and formatting(raw)==formatting(original):
        return 'ORIGINAL_RULES_ONLY',old_ok,new_ok
    if new_ok and formatting(raw)==formatting(candidate):
        return 'FORMATTING_ONLY',old_ok,new_ok
    return 'STOP_UNEXPECTED_CHANGE',old_ok,new_ok


def ps_quote(value):
    return "'"+str(value).replace("'","''")+"'"


def repair_commands(filename,candidate,backup,live_sha,candidate_sha):
    # Commands are only displayed, never executed by this program. Preserve observed bytes first.
    return '\n'.join([
        '$live = '+ps_quote(filename), '$candidate = '+ps_quote(candidate), '$before = '+ps_quote(backup),
        "if ((Get-FileHash -LiteralPath $live -Algorithm SHA256).Hash -ne '"+live_sha+"') { throw 'Live HBA changed; stop' }",
        "if ((Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -ne '"+candidate_sha+"') { throw 'Candidate changed; stop' }",
        "if (Test-Path -LiteralPath $before) { throw 'Existing diagnostic backup; stop' }",
        'Copy-Item -LiteralPath $live -Destination $before -ErrorAction Stop',
        "if ((Get-FileHash -LiteralPath $before -Algorithm SHA256).Hash -ne '"+live_sha+"') { throw 'Backup verification failed; stop' }",
        "if ((Get-FileHash -LiteralPath $live -Algorithm SHA256).Hash -ne '"+live_sha+"') { throw 'Live HBA changed; stop' }",
        'Copy-Item -LiteralPath $candidate -Destination $live -ErrorAction Stop',
        "if ((Get-FileHash -LiteralPath $live -Algorithm SHA256).Hash -ne '"+candidate_sha+"') { throw 'Live copy verification failed; stop' }",
        "Write-Output 'HBA CANDIDATE COPIED - RUN ORIGINAL VERIFY'",
    ])


def main():
    from api.db import plain_path
    out,record,plan=h.context(); folder=plain_path(out/'hba_scope_t162',True)
    h.require(not (folder/'accepted.json').exists(),'Already accepted; do not repeat')
    prep=h.read_json(folder/'prepared.json')
    h.require(prep['scope']==h.SCOPE and prep['run_id']==h.RUN_ID and prep['main_identity']==record['main_identity'] and prep['role']==plan['planned_role'] and prep['t161_hba_digest']==plan['hba_digest'],'Wrong HBA preparation record')
    original=plain_path(folder/'pg_hba.original',False).read_bytes()
    candidate_path=plain_path(folder/'pg_hba.candidate.conf',False)
    candidate=candidate_path.read_bytes()
    h.require(sha(original)==prep['original_sha256'],'Original backup changed')
    h.require(input('Type DIAGNOSE-HBA-14 (read only): ').strip()=='DIAGNOSE-HBA-14','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    pw=getpass.getpass('MAIN postgres password (read only): ')
    before=h.inspect(pw,record,plan); filename,raw,rows,_,others=before
    h.require(str(filename)==prep['hba_file'] and others==plan['other_connectable_dbs'],'HBA path or other DB inventory changed')
    result,old_ok,new_ok=classify(raw,original,candidate,rows,prep,filename)
    h.require(h.inspect(pw,record,plan)==before,'Main/HBA changed during diagnostic')
    print('T162X1 PASS - original backup hash, candidate, main SQL snapshot and stable live inventory checked')
    print('T162X2 old parsed rules only:',old_ok,'; exact new parsed prefix + original:',new_ok)
    print('T162X3 classification:',result)
    print('T162X4 PASS - main and live HBA unchanged by diagnostic')
    if result=='EXACT_ALREADY':
        print('RUN ORIGINAL --verify; no file copy needed')
    elif result in ('ORIGINAL_RULES_ONLY','FORMATTING_ONLY'):
        backup=folder/'pg_hba.before_manual_fix'
        h.require(not backup.exists(),'Existing manual fix backup; inspect before proceeding')
        print('SAFE MANUAL COPY CANDIDATE - only if no other administrator is editing HBA. Do not share generated commands or paths.')
        print('Copy the following commands as ONE block into same-user elevated PowerShell if needed:')
        # A script block makes throw terminate the whole block, even if pasted interactively.
        print('& {\n'+repair_commands(filename,candidate_path,backup,sha(raw),sha(candidate))+'\n}')
    else:
        print('STOP - no file replacement authorized; report classification only')
    print('STAGE 14 HBA DIAGNOSTIC COMPLETE - NOT HBA ACCEPTANCE')

if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as e:
        print('FAIL:',str(e) if type(e) is RuntimeError else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not edit, enroll, delete records or share HBA contents/passwords. Send redacted result.')
        raise SystemExit(1) from None

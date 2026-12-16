"""T162Y: inspect raw HBA mismatch without disclosing rule text or editing live HBA."""
import difflib
import getpass
import warnings
import cti14_hba_scope as h
import cti14_hba_diagnostic as d


def body_lines(raw):
    raw = h.normalized(raw)
    if raw.startswith(h.BOM):
        raw = raw[len(h.BOM):]
    return raw.split(b'\n')


def kind(line):
    stripped = line.strip(b' \t')
    if not stripped:
        return 'blank'
    if stripped.startswith(b'#'):
        return 'comment'
    return 'noncomment'


def comment_equivalent(a, b):
    """Deliberately conservative: never ignore line continuation or edit active lines."""
    aa, bb = body_lines(a), body_lines(b)
    if any(b'\r' in line or line.rstrip(b' \t').endswith(b'\\') for line in aa + bb):
        return False
    return [x for x in aa if kind(x) == 'noncomment'] == [x for x in bb if kind(x) == 'noncomment']


def classify(raw, original, candidate, rows, prep, filename):
    previous, old_ok, new_ok = d.classify(raw, original, candidate, rows, prep, filename)
    # The previous formatting classifier ignores whitespace even in continuation lines.
    # Keep stricter byte equality for active lines when suggesting a replacement.
    if new_ok and h.normalized(raw) == h.normalized(candidate):
        return 'EXACT_ALREADY'
    if old_ok and comment_equivalent(raw, original):
        return 'OLD_RULES_COMMENT_OR_BLANK_ONLY'
    if new_ok and comment_equivalent(raw, candidate):
        return 'NEW_RULES_COMMENT_OR_BLANK_ONLY'
    return 'STOP_NONCOMMENT_OR_CONTINUATION_CHANGE'


def diff_summary(old, live):
    a, b = body_lines(old), body_lines(live)
    result = []
    for tag, i, j, k, l in difflib.SequenceMatcher(None, a, b).get_opcodes():
        if tag == 'equal':
            continue
        result.append({'operation': tag, 'original_start': i+1, 'original_count': j-i,
                       'live_start': k+1, 'live_count': l-k,
                       'original_types': sorted(set(map(kind, a[i:j]))),
                       'live_types': sorted(set(map(kind, b[k:l])))})
    return result


def main():
    from api.db import plain_path
    import json
    out, record, plan = h.context()
    folder = plain_path(out/'hba_scope_t162', True)
    h.require(not (folder/'accepted.json').exists(), 'Already accepted; do not repeat')
    prep = h.read_json(folder/'prepared.json')
    h.require(prep['scope']==h.SCOPE and prep['run_id']==h.RUN_ID and prep['main_identity']==record['main_identity'] and prep['role']==plan['planned_role'] and prep['t161_hba_digest']==plan['hba_digest'], 'Wrong preparation record')
    original = plain_path(folder/'pg_hba.original', False).read_bytes()
    candidate_path = plain_path(folder/'pg_hba.candidate.conf', False)
    candidate = candidate_path.read_bytes()
    h.require(d.sha(original)==prep['original_sha256'], 'Original backup changed')
    h.require(input('Type CHECK-HBA-DIFF-14 (read only): ').strip()=='CHECK-HBA-DIFF-14', 'Cancelled')
    warnings.simplefilter('error', getpass.GetPassWarning)
    pw = getpass.getpass('MAIN postgres password (read only): ')
    before = h.inspect(pw, record, plan)
    filename, raw, rows, _, others = before
    h.require(str(filename)==prep['hba_file'] and others==plan['other_connectable_dbs'], 'HBA path or DB inventory changed')
    result = classify(raw, original, candidate, rows, prep, filename)
    delta = diff_summary(original, raw)
    h.require(h.inspect(pw, record, plan)==before, 'Main/HBA changed during diagnostic')
    print('T162Y1 PASS - original and reconstructed candidate, main state and stable HBA checked')
    print('T162Y2 classification:', result)
    print('T162Y3 diff hunks vs original:', len(delta), '; BOM changed:', raw.startswith(h.BOM)!=original.startswith(h.BOM))
    for item in delta[:20]:
        print(json.dumps(item, sort_keys=True))
    if len(delta)>20:
        print('Additional hunks omitted:',len(delta)-20)
    print('T162Y4 PASS - no live edit or enrollment')
    if result=='EXACT_ALREADY':
        print('RUN ORIGINAL --verify')
    elif result in ('OLD_RULES_COMMENT_OR_BLANK_ONLY','NEW_RULES_COMMENT_OR_BLANK_ONLY'):
        backup = folder/'pg_hba.before_comment_fix'
        h.require(not backup.exists(), 'Existing comment repair backup; inspect before continuing')
        print('Only comments/blank lines differ from the corresponding baseline; active lines match byte-for-byte (LF normalized).')
        print('If you explicitly agree to restore the original comments and install the prepared login prefix, and no other administrator is editing HBA, paste the following entire block into same-user PowerShell (elevated if needed). Current bytes will be backed up. Do not share the block.')
        print('& {\n'+d.repair_commands(filename,candidate_path,backup,d.sha(raw),d.sha(candidate))+'\n}')
    else:
        print('STOP - no file replacement authorized; inspect diff locally. Send only T162Y classification and hunk metadata.')
    print('STAGE 14 HBA DIFF CHECK COMPLETE - NOT HBA ACCEPTANCE')

if __name__=='__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as e:
        print('FAIL:', str(e) if type(e) is RuntimeError else type(e).__name__+(' SQLSTATE='+str(e.sqlstate) if getattr(e,'sqlstate',None) else ''))
        print('Do not edit, enroll, delete records or share HBA contents/passwords.')
        raise SystemExit(1) from None

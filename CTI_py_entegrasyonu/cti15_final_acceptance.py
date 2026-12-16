"""T167 final local integration evidence review; no SQL/config changes or server starts."""
from pathlib import Path
import getpass
import warnings
import cti15_runtime_e2e as life
import cti15_pipeline_e2e as pipe

ROOT = Path(__file__).resolve().parent
SCOPE = 'T167 local integration acceptance; prior operator UI, TCP lifecycle, isolated worker proof and current read-only main; not production acceptance'
LIMITS = [
    'No live external TAXII collection or continuous worker scheduler acceptance',
    'No real MITRE approval, cross-organization redistribution or TAXII publication acceptance',
    'No automated browser proof, database outage or broad concurrency/load proof',
    'No production deployment, post-enrollment recovery rehearsal or new final backup',
]

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def check_chain(e, migration, ready, mitre, http, pipeline, run_id, files):
    require(ready['run_id'] == migration['run_id'] == run_id, 'T159/T160 run mismatch')
    require(ready['main_identity'] == migration['main_identity'] == e['main_identity'], 'T159/T160 main identity mismatch')
    require(ready['source_snapshot'] == migration['source_snapshot'] == mitre['source_snapshot'] == http['source_snapshot'], 'Original pre-migration snapshot mismatch')
    require(ready['sql_sha256'] == migration['sql_sha256'] == files, 'Migration hashes differ')
    require(ready['expected_rehearsal_snapshot'] == mitre['rehearsal_snapshot'], 'T159 expected rehearsal mismatch')
    require(mitre['scope'] == 'inactive MITRE rehearsal installation only; no real approval' and http['scope'] == 'ASGI HTTP/SCRAM/DPAPI in memory; no real account enrollment', 'Rehearsal acceptance scope mismatch')
    pipe.verify_baseline((mitre['rehearsal_snapshot'],), mitre, http, run_id)
    require(pipeline == {'scope':pipe.SCOPE, 'run_id':run_id, 'main_identity':e['main_identity'], 'main_snapshot':e['main_snapshot'], 'rehearsal_snapshot':mitre['rehearsal_snapshot'], 'worker_sha256':pipe.SOURCE_HASH}, 'T166 receipt mismatch')


def check_inventory(row):
    # Explicit actual queries, not a replacement for the full T163 snapshot comparison.
    require(row == (31799, 31799, 1, 6, 0, 0, 0, 0), 'Final source, user, STIX, queue, lease or TAXII inventory differs')


def check_stopped():
    life.assert_stopped()
    require(not life.port_open(pipe.PORT), 'Rehearsal listener must remain stopped')


def main():
    import cti14_main_runtime as rt
    import cti14_main_cutover as cut
    import cti14_cutover_preflight as pre
    import cti14_hba_scope as hba
    from api.db import plain_path
    ctx = rt.context()
    out, migration, _, _, e, _ = ctx
    root = out.parent
    final = out / 'stage15_final_local_accepted.json'
    require(not final.exists(), 'T167 already accepted; do not repeat')
    check_stopped()
    ready = hba.read_json(out / 'cutover_ready.json')
    m = hba.read_json(root / 'mitre_install_rehearsal.json')
    h = hba.read_json(root / 'http_actor_proof.json')
    pipeline = hba.read_json(out / 'stage15_pipeline_e2e_accepted.json')
    life.check_receipt(hba.read_json(out / 'main_local_runtime_accepted.json'), hba.read_json(out / 'main_tcp_accepted.json'), e, rt.RUN_ID, rt.VERSION, rt.UI_CHECKS)
    pipe.verify_receipt(hba.read_json(out / 'stage15_runtime_e2e_accepted.json'), e, rt.RUN_ID, rt.VERSION, life.SCOPE)
    check_chain(e, migration, ready, m, h, pipeline, rt.RUN_ID, pre.FILES)
    print('T167A PASS - T159/T160/T163/T164/T165/T166 receipt chain and T157/T158 baseline match', flush=True)
    require(pre.check_files(ROOT) == ready['sql_sha256'], 'SQL hash mismatch')
    for name in cut.BACKUPS:
        plain_path(out / name, False)
    cut.check_backup(out, ready)
    pipe.verify_core()
    print('T167B PASS - four SQL hashes, retained pre-cutover backup hashes and worker core/validator version', flush=True)
    print('Keep all main clients/writers, Uvicorn, Vite and rehearsal stopped. No database changes.', flush=True)
    for item in LIMITS:
        print('Scope limit:', item, flush=True)
    require(input('Type ACCEPT-LOCAL-E2E-15 (local scope only): ').strip() == 'ACCEPT-LOCAL-E2E-15', 'Cancelled')
    warnings.simplefilter('error', getpass.GetPassWarning)
    pw = getpass.getpass('MAIN postgres password (read only): ')
    life.check_main(ctx, pw)
    print('T167C PASS - full accepted main snapshot, real actor, vault, HBA, inactive MITRE and ACL rechecked', flush=True)
    with cut.connect(pw, True) as c:
        cut.guard(c, e['main_identity'], True)
        row = c.execute('''SELECT (SELECT count(*) FROM cti.stix_objects),
            (SELECT count(*) FROM cti.stix_object_versions),
            (SELECT count(*) FROM cti.users),
            (SELECT count(*) FROM cti.data_sources),
            (SELECT count(*) FROM cti.data_sources WHERE enabled IS DISTINCT FROM false),
            (SELECT count(*) FROM cti.stix_ingestion_items WHERE status IN ('queued','validated')),
            (SELECT count(*) FROM cti.v2_ingest_work_leases),
            (SELECT count(*) FROM cti.taxii_collections)''').fetchone()
        check_inventory(row)
        cut.guard(c, e['main_identity'], True)
    check_stopped()
    # Recheck full state after inventory to detect changes during the final review.
    life.check_main(ctx, pw)
    check_stopped()
    require(not (root / 'cluster' / 'postmaster.pid').exists(), 'Retained rehearsal started during acceptance')
    print('T167D PASS - 31799 objects/versions, one real account, six disabled sources, empty pending queue/leases/TAXII; listeners stopped', flush=True)
    cut.write_new(final, {'scope':SCOPE, 'run_id':rt.RUN_ID, 'main_identity':e['main_identity'], 'main_snapshot':e['main_snapshot'], 'extra_acl_digest':e['extra_acl_digest'], 'user_id':e['user_id'], 'vault_sha256':e['vault_sha256'], 'api_version':rt.VERSION, 'worker_sha256':pipe.SOURCE_HASH, 'inventory':list(row), 'limitations':LIMITS, 'operator_accepted_local_scope':True})
    print('T167E PASS - private final local acceptance record written', flush=True)
    print('STAGE 15 LOCAL E2E ACCEPTED - 15 STAGES COMPLETE; PRODUCTION DEPLOYMENT NOT CERTIFIED', flush=True)

if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print('FAIL:', str(exc) if type(exc) is RuntimeError else type(exc).__name__ + (' SQLSTATE=' + str(exc.sqlstate) if getattr(exc, 'sqlstate', None) else ''))
        print('Stop; do not repeat migration/enrollment or delete any receipt/backup. Send redacted status only.')
        raise SystemExit(1) from None

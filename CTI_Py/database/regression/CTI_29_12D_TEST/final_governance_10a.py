"""29.10A: read-only role catalog inventory after the verified 29.9C candidate.
The existing disposable-cluster runner is used unchanged apart from its title.
No actual users, bindings, or intelligence are copied from the source.
"""
import cti_v2_concurrency_test as h

EXPECTED = {
    'CTI v2 Viewer': {'stix.object.read'},
    'CTI v2 Analyst': {'stix.object.read','source.document.read','taxii.collection.read'},
    'CTI v2 Org Administrator': {'stix.object.read','source.document.read','taxii.collection.read','stix.object.publish','stix.object.share','stix.object.members.manage','taxii.export.approve'},
    'CTI v2 Marking Manager': {'marking.clearance.manage'},
    'CTI v2 IAM Manager': {'tenant.role.assign.basic'},
    'CTI v2 Membership Manager': {'tenant.membership.manage.basic'},
    'CTI v2 Group Manager': {'tenant.group.manage.basic'},
    'CTI v2 Role Catalog Manager': {'tenant.role.catalog.manage'},
}

def tests(connect,c,fx):
    if h.scalar(c,'SHOW port') != '55432' or h.scalar(c,'SELECT current_database()') != h.DB:
        raise RuntimeError('Isolated cluster required')
    findings=[]
    passed=0
    def check(label, condition):
        nonlocal passed
        if condition:
            passed+=1; print('OK:',label,flush=True)
        else:
            findings.append(label); print('BULGU:',label,flush=True)
    print('=== 29.10A: PRIVILEGED ROLE CATALOG / READ ONLY ===',flush=True)
    with c.transaction():
        c.execute('SET TRANSACTION READ ONLY')
        rows=c.execute("""SELECT r.id,r.name,r.v2_custom_org,r.v2_custom_retired,
            coalesce(array_agg(p.code ORDER BY p.code) FILTER (WHERE p.code IS NOT NULL),ARRAY[]::text[])
            FROM cti.roles r LEFT JOIN cti.role_permissions rp ON rp.role_id=r.id
            LEFT JOIN cti.permissions p ON p.id=rp.permission_id
            GROUP BY r.id,r.name,r.v2_custom_org,r.v2_custom_retired ORDER BY r.name""").fetchall()
        roles={name:(rid,org,retired,set(codes)) for rid,name,org,retired,codes in rows}
        for name,codes in EXPECTED.items():
            item=roles.get(name)
            check('exact role catalog: '+name, item is not None and item[1] is None and not item[2] and item[3]==codes)
        print('=== LEGACY / OTHER ROLES: REVIEW ONLY, NOT DELEGABLE ===',flush=True)
        for rid,name,org,retired,codes in rows:
            if name not in EXPECTED:
                print('REVIEW:',repr(name),'codes:',repr(codes),'scope:',org,'retired:',retired,flush=True)
        print('=== DATABASE ROLE BOUNDARY ===',flush=True)
        operator=c.execute("SELECT rolcanlogin,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication FROM pg_roles WHERE rolname='cti_v2_lifecycle_operator'").fetchone()
        check('lifecycle operator no login / no elevated database flags',operator==(False,False,False,False,False,False))
        check('tenant reader not lifecycle operator',not h.scalar(c,"SELECT pg_has_role('cti_tenant_reader','cti_v2_lifecycle_operator','MEMBER')"))
        for tab in ['cti.roles','cti.permissions','cti.role_permissions','cti.v2_org_user_roles','cti.v2_group_roles','cti.v2_db_actor_bindings']:
            check('tenant reader no direct write: '+tab,not h.scalar(c,"SELECT has_any_column_privilege('cti_tenant_reader',%s,'INSERT,UPDATE') OR has_table_privilege('cti_tenant_reader',%s,'DELETE,TRUNCATE')",(tab,tab)))
        owners=c.execute("""SELECT rolname,rolcanlogin,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,rolreplication FROM pg_roles WHERE rolname LIKE 'cti_v2_%' AND rolname LIKE '%owner' ORDER BY rolname""").fetchall()
        check('candidate function owners exist',bool(owners))
        for name,*flags in owners:
            check('owner no login / no elevated database flags: '+name,not any(flags))
            check('tenant reader not owner member: '+name,not h.scalar(c,"SELECT pg_has_role('cti_tenant_reader',%s,'MEMBER')",(name,)))
        print('=== PRIVILEGED ROLE ASSIGNMENT PATHS (SYNTHETIC FIXTURE ONLY) ===',flush=True)
        for name, direct, group, legacy in c.execute("""SELECT r.name,
            (SELECT count(*) FROM cti.v2_org_user_roles u WHERE u.role_id=r.id),
            (SELECT count(*) FROM cti.v2_group_roles g WHERE g.role_id=r.id),
            (SELECT count(*) FROM cti.user_roles u WHERE u.role_id=r.id)
            FROM cti.roles r WHERE r.name=ANY(%s) ORDER BY r.name""",(list(EXPECTED)[2:],)).fetchall():
            print('FIXTURE:',name,'direct=',direct,'group=',group,'legacy=',legacy,flush=True)
            check('privileged role no group/legacy assignment in fixture: '+name,group==0 and legacy==0)
    print('29.10A:',passed,'kontrol gecti;',len(findings),'envanter bulgusu.',flush=True)
    print('NOT: final catalog inventory; production identity not validated.',flush=True)
    return findings


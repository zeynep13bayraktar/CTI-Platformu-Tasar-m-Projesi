"""4.5.F: live read-only combined API check, restricted to loopback 8003.
No passwords, tokens, or returned STIX payloads are printed.
"""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from urllib.parse import urlencode
from urllib.request import Request, build_opener, ProxyHandler
from urllib.error import HTTPError
import getpass
import json
import warnings

from api.verify_actor_http_dev import BASE, NoRedirect, require
from api.stix_search_actor_dev import TITLE, SEARCH_PATH
from api.stix_detail_actor_dev import DETAIL_PATH, MAX_ID
from api.stix_list_actor_dev import LIST_PATH
from api.actor_http_dev import PROBE_PATH

LOGIN = '/api/v1/auth/login'
ME = '/api/v1/auth/me'
LOGOUT = '/api/v1/auth/logout'
USERS = ((1, 'demo@example.invalid', 31796),
         (900000000441, 'analyst@example.invalid', 31796),
         (900000000442, 'foreign@example.invalid', 0))


def request(method, path, data=None, token=None):
    # Independent opener per request; no shared cookies or proxy state.
    opener = build_opener(ProxyHandler({}), NoRedirect())
    headers = {'Content-Type': 'application/json'}
    if token is not None:
        headers['Authorization'] = 'Bearer ' + token
    req = Request(BASE + path, data=json.dumps(data).encode() if data is not None else None,
                  headers=headers, method=method)
    try:
        with opener.open(req, timeout=45) as response:
            return response.status, json.loads(response.read()), response.headers.get('Cache-Control')
    except HTTPError as exc:
        with exc:
            try:
                body = json.loads(exc.read())
            except (ValueError, UnicodeError):
                body = None
            return exc.code, body, exc.headers.get('Cache-Control')


def run_checks(send=request, prompt=getpass.getpass):
    warnings.simplefilter('error', getpass.GetPassWarning)
    status, spec, _ = send('GET', '/openapi.json')
    require(status == 200 and spec['info']['title'] == TITLE and set(spec['paths']) == {
        LOGIN, ME, LOGOUT, PROBE_PATH, LIST_PATH, DETAIL_PATH, SEARCH_PATH}, 'wrong_test_server')
    print('F00 PASS - correct combined API and seven routes')
    tokens = {}
    profiles = {}
    a, b, c = (u[0] for u in USERS)
    extra = 'demo_second_session'

    def call(method, path, token=None, expected=200, data=None):
        status, body, cache = send(method, path, data=data, token=token)
        require(status == expected and cache == 'no-store', f'http_expected_{expected}_got_{status}')
        return body

    def login(key, email, password):
        body = call('POST', LOGIN, data={'email': email, 'password': password})
        token = body.get('access_token')
        require(isinstance(token, str) and bool(token), 'invalid_login_token')
        tokens[key] = token
        require(body.get('token_type') == 'bearer' and body.get('expires_in') == 1800, 'login_contract')
        return token

    def profile(token, uid):
        p = call('GET', ME, token)
        require(p == profiles[uid], 'profile_mismatch')

    def check_all(token, uid, override=False):
        profile(token, uid)
        suffix = '&user_id=1&organization_id=1&db_role=cti_api_demo_login' if override else ''
        listing = call('GET', LIST_PATH + '?limit=10' + suffix, token)
        found = call('GET', search_path + suffix, token)
        detail = call('GET', detail_path + ('?' + suffix[1:] if suffix else ''), token,
                      expected=404 if uid == c else 200)
        if uid == c:
            require(listing == empty_list and found == {'count': 0, 'items': []}
                    and detail == absent, 'foreign_data_or_existence_leak')
        else:
            require(listing == reference_list and found == reference_search and detail == reference_detail,
                    'same_org_cross_route_mismatch')

    try:
        for uid, email, expected in USERS:
            password = prompt(f'APPLICATION password for {email}: ')
            try:
                token = login(uid, email, password)
                if uid == a:
                    login(extra, email, password)
            finally:
                del password
            p = call('GET', ME, token)
            org = p.get('organization_id')
            require(type(org) is int and org > 0 and p == {'user_id': uid, 'organization_id': org,
                    'email': email, 'authenticated': True}, 'initial_profile_mismatch')
            profiles[uid] = p
            probe = call('GET', PROBE_PATH, token)
            if probe.get('visible_versions') != expected:
                print(f'Visibility mismatch: user={uid}; visible={probe.get("visible_versions")}; expected={expected}. Check MITRE approval.')
                raise RuntimeError('baseline_mismatch')
            require(probe == {'user_id': uid, 'organization_id': org,
                              'rls_active': True, 'visible_versions': expected}, 'probe_mismatch')
            print(f'F01 PASS - user={uid}; RLS active; visible={expected}')
        require(len(set(tokens.values())) == 4 and profiles[a]['organization_id'] == profiles[b]['organization_id'] == 1
                and profiles[c]['organization_id'] != 1, 'identity_or_token_collision')
        profile(tokens[extra], a)
        reference_list = call('GET', LIST_PATH + '?limit=10', tokens[a])
        require(reference_list.get('count') == len(reference_list['items']) == 10, 'list_fixture_missing')
        sample = reference_list['items'][0]
        detail_path = LIST_PATH + '/' + str(sample['version_id'])
        reference_detail = call('GET', detail_path, tokens[a])
        require(all(reference_detail[k] == sample[k] for k in ('version_id', 'stix_id', 'ingested_at'))
                and reference_detail['payload']['id'] == sample['stix_id']
                and reference_detail['payload']['type'] == reference_detail['object_type'], 'detail_fixture_mismatch')
        search_path = SEARCH_PATH + '?' + urlencode({'q': sample['stix_id'], 'object_type': reference_detail['object_type'], 'limit': 10})
        reference_search = call('GET', search_path, tokens[a])
        require(reference_search.get('count') == len(reference_search['items']) and any(
            all(row[k] == sample[k] for k in ('version_id', 'stix_id', 'ingested_at')) and
            row['object_type'] == reference_detail['object_type'] for row in reference_search['items']), 'search_fixture_mismatch')
        empty_list = {'count': 0, 'limit': 10, 'oldest_first': False, 'items': []}
        absent = call('GET', LIST_PATH + '/' + str(MAX_ID), tokens[a], 404)
        require(absent == {'detail': 'STIX version not found'}, 'missing_detail_contract')
        check_all(tokens[b], b)
        check_all(tokens[c], c, override=True)
        print('F02 PASS - cross-route consistency and foreign 404/empty isolation')

        # Two rounds, three concurrent clients. A barrier aligns the start of
        # each round; this is not a proof of simultaneous SQL execution.
        for _ in range(2):
            barrier = Barrier(3, timeout=15)
            def worker(uid):
                barrier.wait()
                check_all(tokens[uid], uid, override=(uid == c))
            with ThreadPoolExecutor(max_workers=3) as executor:
                jobs = [executor.submit(worker, uid) for uid in (a, b, c)]
                for job in jobs:
                    job.result()
        print('F03 PASS - two parallel three-client rounds across me/list/detail/search')

        protected = (ME, PROBE_PATH, LIST_PATH, detail_path, search_path)
        for path in protected:
            for token in (None, 'invalid'):
                call('GET', path, token, 401)
        for uid in (a, b, c):
            for hidden in (4, 5, 6):
                require(call('GET', LIST_PATH + '/' + str(hidden), tokens[uid], 404) == absent,
                        'restricted_detail_leak')
        print('F04 PASS - all protected routes reject invalid tokens; restricted IDs remain hidden')

        call('POST', LOGOUT, tokens[a])
        for path in protected:
            call('GET', path, tokens[a], 401)
        check_all(tokens[extra], a)
        check_all(tokens[b], b)
        check_all(tokens[c], c)
        print('F05 PASS - single-session logout leaves second demo and both other users valid')
        for key in (extra, b, c):
            call('POST', LOGOUT, tokens[key])
            for path in protected:
                call('GET', path, tokens[key], 401)
        print('F06 PASS - all four sessions revoked across every protected route')
    finally:
        for token in tokens.values():
            try:
                send('POST', LOGOUT, token=token)
            except Exception:
                pass
    print('4.5.F COMBINED ACTOR API VERIFIED - LIST DETAIL SEARCH ENABLED')


if __name__ == '__main__':
    try:
        run_checks()
    except (Exception, KeyboardInterrupt) as exc:
        print('FAIL:', type(exc).__name__, str(exc) if type(exc) is RuntimeError else '')
        raise SystemExit(1) from None

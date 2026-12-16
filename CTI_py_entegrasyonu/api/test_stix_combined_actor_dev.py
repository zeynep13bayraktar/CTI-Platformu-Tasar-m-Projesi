"""Exercise the combined verifier against the real ASGI routes with fake DB connections."""
from contextlib import contextmanager, redirect_stdout
from datetime import datetime, timezone
import io
import unittest
from fastapi.testclient import TestClient
from api.auth_verify_dev import Principal, InvalidCredentials
from api.stix_search_actor_dev import create_app, SEARCH_SQL
from api.stix_list_actor_dev import LIST_SQL
from api.stix_detail_actor_dev import DETAIL_SQL
from api.verify_stix_combined_actor_dev import USERS, run_checks


class Tests(unittest.TestCase):
    def exercise(self, leak=False):
        principals = {email: Principal(uid, 2 if n == 0 else 1, email,
                      ('cti_api_demo_login' if uid == 1 else 'cti_api_analyst_dev' if n else 'cti_api_foreign_dev'),
                      101+i) for i, (uid, email, n) in enumerate(USERS)}
        counts = {uid: n for uid, _, n in USERS}
        dt = datetime(2026, 1, 1, tzinfo=timezone.utc)
        data = [(i, f'identity--00000000-0000-4000-8000-{i:012d}', 'identity',
                 f'Sample {i}', dt) for i in range(20, 10, -1)]

        def verify(email, password):
            if password != 'test-password' or email not in principals:
                raise InvalidCredentials('Invalid credentials')
            return principals[email]

        @contextmanager
        def connect(principal):
            rows = data if principal.organization_id == 1 or leak else []
            class Conn:
                def execute(self, sql, args=()):
                    if sql == LIST_SQL:
                        self.rows = [(v, sid, ts) for v, sid, _, _, ts in rows][:args[1]]
                    elif sql == SEARCH_SQL:
                        typ, _, q, _, _, limit = args
                        self.rows = [r for r in rows if (not typ or r[2] == typ) and
                                     (not q or q.lower() in r[1].lower() or q.lower() in r[3].lower())][:limit]
                    elif sql == DETAIL_SQL:
                        r = next((r for r in rows if r[0] == args[0]), None)
                        self.row = None if r is None else (r[0],r[1],r[2],r[4],{'id':r[1],'type':r[2],'name':r[3]})
                    elif 'row_security_active' in sql:
                        self.row = (principal.user_id, True, counts[principal.user_id])
                    else:
                        raise AssertionError('Unexpected SQL')
                    return self
                def fetchall(self): return self.rows
                def fetchone(self): return self.row
            yield Conn()

        with TestClient(create_app(verify=verify, validate=lambda p: None, connection=connect)) as client:
            def send(method, path, data=None, token=None):
                resp = client.request(method, path, json=data,
                                      headers={'Authorization': 'Bearer '+token} if token else {})
                return resp.status_code, resp.json(), resp.headers.get('Cache-Control')
            output = io.StringIO()
            with redirect_stdout(output):
                run_checks(send=send, prompt=lambda _: 'test-password')
            return output.getvalue()

    def test_combined_live_verifier_on_mock_db(self):
        self.assertIn('4.5.F COMBINED ACTOR API VERIFIED', self.exercise())

    def test_foreign_leak_is_rejected(self):
        with self.assertRaises(RuntimeError):
            self.exercise(leak=True)

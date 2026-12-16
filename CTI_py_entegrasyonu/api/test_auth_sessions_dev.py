import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from api.auth_verify_dev import Principal
from api.auth_sessions_dev import (SessionStore, InvalidSession, SessionCapacity,
                                  SESSION_SECONDS, MAX_PER_USER, MAX_SESSIONS, token_key)


class Tests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.store = SessionStore(clock=lambda: self.now)
        self.a = Principal(1, 1, 'demo@example.invalid', 'cti_api_demo_login', 123)
        self.b = Principal(2, 2, 'other@example.invalid', 'cti_api_other_dev', 124)

    def issue(self, principal=None):
        return self.store.issue(principal or self.a).access_token

    def test_distinct_identity(self):
        a, b = self.issue(), self.issue(self.b)
        self.assertNotEqual(a, b)
        self.assertEqual(self.store.resolve(a), self.a)
        self.assertEqual(self.store.resolve(b), self.b)

    def test_hash_only(self):
        response = self.store.issue(self.a)
        token = response.access_token
        self.assertEqual(set(self.store._sessions), {token_key(token)})
        self.assertNotIn(token, repr(self.store._sessions))
        self.assertNotIn(token, repr(response))
        self.assertEqual(response.expires_in, 1800)
        self.assertEqual(response.token_type, 'bearer')

    def test_expiry_boundary_no_sliding(self):
        a = self.issue()
        self.now += SESSION_SECONDS - 0.01
        self.assertEqual(self.store.resolve(a), self.a)
        self.now += 0.01
        with self.assertRaises(InvalidSession): self.store.resolve(a)
        self.assertEqual(len(self.store._sessions), 0)

    def test_logout_isolated(self):
        a, b, c = self.issue(), self.issue(self.b), self.issue()
        self.store.logout(a)
        with self.assertRaises(InvalidSession): self.store.resolve(a)
        self.assertEqual(self.store.resolve(b), self.b)
        self.assertEqual(self.store.resolve(c), self.a)

    def test_logout_twice(self):
        a = self.issue()
        self.store.logout(a)
        with self.assertRaises(InvalidSession): self.store.logout(a)

    def test_revoke_user_only(self):
        a, b, c = self.issue(), self.issue(self.b), self.issue()
        self.assertEqual(self.store.revoke_user(1), 2)
        for token in (a,c):
            with self.assertRaises(InvalidSession): self.store.resolve(token)
        self.assertEqual(self.store.resolve(b), self.b)
        self.assertEqual(self.store.revoke_user(1), 0)

    def test_invalid_token_formats(self):
        for token in (None, 123, '', 'x'*42, 'x'*44, 'x'*42+'\n', 'é'*43, 'x'*100000):
            with self.subTest(token_type=type(token)):
                with self.assertRaises(InvalidSession): self.store.resolve(token)

    def test_unknown_token(self):
        with self.assertRaises(InvalidSession): self.store.resolve('a'*43)

    def test_fresh_store(self):
        a = self.issue()
        with self.assertRaises(InvalidSession): SessionStore().resolve(a)

    def test_per_user_limit(self):
        tokens = [self.issue() for _ in range(MAX_PER_USER)]
        with self.assertRaises(SessionCapacity): self.issue()
        self.assertEqual(self.store.resolve(tokens[0]), self.a)
        self.assertEqual(self.store.resolve(self.issue(self.b)), self.b)

    def test_global_limit(self):
        for i in range(MAX_SESSIONS):
            self.issue(replace(self.a,user_id=100+i))
        with self.assertRaises(SessionCapacity): self.issue(self.b)
        self.assertEqual(len(self.store._sessions), MAX_SESSIONS)

    def test_expired_capacity_reclaimed(self):
        for _ in range(MAX_PER_USER): self.issue()
        self.now += SESSION_SECONDS
        self.assertEqual(self.store.resolve(self.issue()),self.a)
        self.assertEqual(len(self.store._sessions),1)

    def test_collision_never_overwrites(self):
        self.store = SessionStore(clock=lambda:self.now,token_factory=lambda:'a'*43)
        a = self.issue()
        with self.assertRaises(SessionCapacity): self.issue(self.b)
        self.assertEqual(self.store.resolve(a),self.a)

    def test_collision_retry(self):
        tokens = iter(['a'*43,'a'*43,'b'*43])
        self.store = SessionStore(clock=lambda:self.now,token_factory=lambda:next(tokens))
        a,b = self.issue(),self.issue(self.b)
        self.assertEqual(self.store.resolve(a),self.a)
        self.assertEqual(self.store.resolve(b),self.b)

    def test_concurrent_limit(self):
        def attempt(_):
            try: return self.issue()
            except SessionCapacity: return None
        with ThreadPoolExecutor(max_workers=16) as pool:
            tokens = [t for t in pool.map(attempt,range(32)) if t is not None]
        self.assertEqual(len(tokens),MAX_PER_USER)
        self.assertEqual(len(set(tokens)),MAX_PER_USER)
        for t in tokens: self.assertEqual(self.store.resolve(t),self.a)

    def test_non_principal_rejected(self):
        with self.assertRaises(TypeError): self.store.issue({'user_id':1})

    def test_invalid_revoke_id(self):
        for uid in (True,0,-1,'1'):
            with self.assertRaises(ValueError): self.store.revoke_user(uid)


if __name__ == '__main__': unittest.main()

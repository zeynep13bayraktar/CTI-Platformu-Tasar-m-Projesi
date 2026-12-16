import unittest
import os
import sys
from types import SimpleNamespace
from unittest.mock import Mock, MagicMock, patch
from concurrent.futures import ThreadPoolExecutor
from api.auth_http_hardened_dev import LoginLimiter, read_profile
from fastapi.testclient import TestClient
from api.auth_http_hardened_dev import create_app, revalidate
from api.auth_verify_dev import Principal, InvalidCredentials, AuthenticationUnavailable
from api.auth_sessions_dev import SessionStore, InvalidSession
from api.auth_users_dev import Credential


class Tests(unittest.TestCase):
    def setUp(self):
        self.a = Principal(1,1,'demo@example.invalid','cti_api_demo_login',123)
        self.b = Principal(2,2,'foreign@example.invalid','cti_api_foreign_dev',124)
        self.now = 100.0
        self.validate = Mock()
        self.verify = Mock(side_effect=self.verifier)
        self.store = SessionStore(clock=lambda:self.now)
        self.client = TestClient(create_app(verify=self.verify, validate=self.validate,
                             store=self.store, clock=lambda:self.now))

    def verifier(self,email,password):
        if (email,password)==(self.a.email,'test-a'): return self.a
        if (email,password)==(self.b.email,'test-b'): return self.b
        raise InvalidCredentials('secret must not leak')

    def login(self,email=None,password='test-a'):
        return self.client.post('/api/v1/auth/login',json={'email':email or self.a.email,'password':password})

    def issue(self):
        r=self.login(); self.assertEqual(r.status_code,200); return r.json()['access_token']

    def me(self,t): return self.client.get('/api/v1/auth/me',headers={'Authorization':'Bearer '+t})
    def logout(self,t): return self.client.post('/api/v1/auth/logout',headers={'Authorization':'Bearer '+t})

    def test_login_contract(self):
        r=self.login(); self.assertEqual(r.status_code,200)
        self.assertEqual(set(r.json()),{'access_token','expires_in','token_type'})
        self.assertEqual(r.json()['expires_in'],1800)
        self.assertEqual(r.headers['cache-control'],'no-store')

    def test_distinct_profiles(self):
        a=self.issue(); b=self.login(self.b.email,'test-b').json()['access_token']
        self.assertNotEqual(a,b)
        self.assertEqual(self.me(a).json(),{'user_id':1,'email':self.a.email,'organization_id':1,'authenticated':True})
        self.assertEqual(self.me(b).json()['user_id'],2)
        self.assertEqual(self.me(b).json()['organization_id'],2)
        self.validate.assert_any_call(self.b)

    def test_logout_isolation(self):
        a=self.issue(); b=self.login(self.b.email,'test-b').json()['access_token']
        self.assertEqual(self.logout(a).json(),{'status':'logged_out'})
        self.assertEqual(self.me(a).status_code,401)
        self.assertEqual(self.logout(a).status_code,401)
        self.assertEqual(self.me(b).status_code,200)

    def test_wrong_and_unknown(self):
        for email,pw in [(self.a.email,'wrong'),('unknown@example.invalid','test-a'),(self.b.email,'test-a')]:
            r=self.login(email,pw); self.assertEqual(r.status_code,401)
            self.assertEqual(r.json(),{'detail':'Invalid credentials or session'})
            self.assertEqual(r.headers['www-authenticate'],'Bearer')

    def test_missing_and_invalid_token(self):
        self.assertEqual(self.client.get('/api/v1/auth/me').status_code,401)
        self.assertEqual(self.me('a'*43).status_code,401)
        self.assertEqual(self.me('bad').status_code,401)
        self.validate.assert_not_called()

    def test_validation_sanitized(self):
        for data in [{'email':self.a.email,'password':'secret'*30},{'email':self.a.email,'password':'test-a','user_id':2},{'email':1,'password':'secret'}]:
            r=self.client.post('/api/v1/auth/login',json=data)
            self.assertEqual(r.status_code,422); self.assertEqual(r.json(),{'detail':'Invalid request'})
        self.verify.assert_not_called()

    def test_backend_failure(self):
        self.verify.side_effect=AuthenticationUnavailable('secret')
        r=self.login(); self.assertEqual(r.status_code,503); self.assertNotIn('secret',r.text)

    def test_revalidation_failure(self):
        t=self.issue(); self.validate.side_effect=RuntimeError('secret')
        r=self.me(t); self.assertEqual(r.status_code,503); self.assertNotIn('secret',r.text)
        self.assertEqual(self.logout(t).status_code,200)

    def test_changed_identity_revokes_session(self):
        t=self.issue(); self.validate.side_effect=InvalidSession()
        self.assertEqual(self.me(t).status_code,401)
        self.validate.side_effect=None
        self.assertEqual(self.me(t).status_code,401)

    def test_expiry(self):
        t=self.issue(); self.now+=1800; self.assertEqual(self.me(t).status_code,401)

    def test_logout_during_validation(self):
        t=self.issue(); self.validate.side_effect=lambda p:self.store.logout(t)
        self.assertEqual(self.me(t).status_code,401)

    def test_global_guard(self):
        for i in range(5): self.assertEqual(self.login(email=f'unknown{i}@example.invalid',password='wrong').status_code,401)
        self.assertEqual(self.login().status_code,429); self.assertEqual(self.verify.call_count,5)
        self.now+=60; self.assertEqual(self.login().status_code,200)

    def test_no_stix(self):
        t=self.issue(); h={'Authorization':'Bearer '+t}
        for path in ['/api/v1/stix/versions','/api/v1/stix/versions/1','/api/v1/stix/search']:
            self.assertEqual(self.client.get(path,headers=h).status_code,404)
        self.assertEqual(set(self.client.get('/openapi.json').json()['paths']),{'/api/v1/auth/login','/api/v1/auth/me','/api/v1/auth/logout'})

    def test_revalidate_record_and_actor(self):
        r=Credential(1,1,self.a.email,self.a.db_role,123,'ab'*32,'cd'*32,'test-only-db-password-12345')
        with patch('api.auth_http_hardened_dev.load_records',return_value=[r]), patch('api.auth_http_hardened_dev.read_profile') as check:
            revalidate(self.a); check.assert_called_once_with(r)
            with self.assertRaises(InvalidSession): revalidate(self.b)
            check.side_effect=InvalidSession()
            with self.assertRaises(InvalidSession): revalidate(self.a)

    def test_per_email_normalized(self):
        for email in (self.a.email, self.a.email.upper(), ' '+self.a.email+' '):
            self.assertEqual(self.login(email,password='wrong').status_code,401)
        r=self.login(); self.assertEqual(r.status_code,429)
        self.assertEqual(r.headers['retry-after'],'60')
        self.assertEqual(self.login(self.b.email,'test-b').status_code,200)
        self.now+=60
        self.assertEqual(self.login().status_code,200)

    def test_login_profile_denied(self):
        self.validate.side_effect=InvalidSession()
        self.assertEqual(self.login().status_code,401)

    def test_login_profile_unavailable(self):
        self.validate.side_effect=RuntimeError('secret')
        r=self.login(); self.assertEqual(r.status_code,503); self.assertNotIn('secret',r.text)

    def test_limiter_concurrent(self):
        limiter=LoginLimiter(lambda:100)
        with ThreadPoolExecutor(max_workers=10) as pool:
            results=list(pool.map(limiter.admit,[self.a.email]*20))
        self.assertEqual(results.count(None),3)
        self.assertEqual(len(limiter.events),3)

    def test_limiter_bounded(self):
        limiter=LoginLimiter(lambda:100)
        for i in range(1000): limiter.admit(f'{i}@example.invalid')
        self.assertEqual(len(limiter.events),5)

    def test_limiter_retry_after(self):
        limiter=LoginLimiter(lambda:self.now)
        for _ in range(3): self.assertIsNone(limiter.admit(self.a.email))
        self.now+=19.1
        self.assertEqual(limiter.admit(self.a.email),41)
        self.now+=40.9
        self.assertIsNone(limiter.admit(self.a.email))

    def test_live_profile_row_validation(self):
        r=Credential(1,1,self.a.email,self.a.db_role,123,'ab'*32,'cd'*32,'test-only-db-password-12345')
        good=('cti_api_dev','55432',r.db_role,r.db_role,1,'on','read committed',123,True,False,False,False,False,False,True,1,1,r.email)
        fake=MagicMock()
        conn=fake.connect.return_value.__enter__.return_value
        with patch.dict(sys.modules, {'psycopg':fake}), patch.dict(os.environ,{},clear=True):
            conn.execute.return_value.fetchone.return_value=good
            read_profile(r)
            self.assertEqual(fake.connect.call_args.kwargs['user'],r.db_role)
            for index,value in ((4,None),(7,999),(10,True),(15,None),(16,2),(17,'changed@example.invalid')):
                bad=list(good); bad[index]=value
                conn.execute.return_value.fetchone.return_value=tuple(bad)
                with self.assertRaises(InvalidSession): read_profile(r)

    def test_live_profile_rejects_pg_environment(self):
        r=Credential(1,1,self.a.email,self.a.db_role,123,'ab'*32,'cd'*32,'test-only-db-password-12345')
        fake=MagicMock()
        with patch.dict(sys.modules, {'psycopg':fake}), patch.dict(os.environ,{'PGHOST':'elsewhere'}):
            with self.assertRaises(AuthenticationUnavailable): read_profile(r)
        fake.connect.assert_not_called()

if __name__=='__main__': unittest.main()

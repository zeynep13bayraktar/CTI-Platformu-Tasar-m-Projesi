import unittest
from dataclasses import replace
from unittest.mock import Mock, patch
from api.auth_users_dev import Credential
from api.auth_verify_dev import (authenticate, derive, Principal, InvalidCredentials,
                                 AuthenticationUnavailable)


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = 'test-only application password'
        cls.record = Credential(1, 1, 'demo@example.invalid', 'cti_api_demo_login', 123,
                                'ab'*32, derive(cls.password, bytes.fromhex('ab'*32)),
                                'test-only-db-password-123456789')
        cls.other = replace(cls.record, user_id=2, organization_id=2,
                            email='other@example.invalid', db_role='cti_api_other_dev',
                            db_role_oid=124, salt='cd'*32,
                            password_hash=derive('another test password', bytes.fromhex('cd'*32)))

    def setUp(self):
        self.loader = Mock(return_value=[self.record,self.other])
        self.actor = Mock(side_effect=lambda role,pw,uid,oid: oid)

    def login(self,email,password):
        return authenticate(email,password,loader=self.loader,actor_check=self.actor)

    def rejected(self,email,password):
        with self.assertRaises(InvalidCredentials):
            self.login(email,password)
        self.actor.assert_not_called()

    def test_demo(self):
        p=self.login(self.record.email,self.password)
        self.assertEqual(p,Principal(1,1,self.record.email,self.record.db_role,123))
        self.actor.assert_called_once_with(self.record.db_role,self.record.db_password,1,123)

    def test_other_identity(self):
        p=self.login(self.other.email,'another test password')
        self.assertEqual(p.user_id,2)
        self.actor.assert_called_once_with(self.other.db_role,self.other.db_password,2,124)

    def test_normalized_email(self):
        self.assertEqual(self.login(' DEMO@example.invalid ',self.password).user_id,1)

    def test_wrong_password(self): self.rejected(self.record.email,'wrong')
    def test_unknown_email(self): self.rejected('unknown@example.invalid',self.password)
    def test_cross_account_password(self): self.rejected(self.other.email,self.password)
    def test_password_not_trimmed(self): self.rejected(self.record.email,self.password+' ')
    def test_invalid_input(self): self.rejected(self.record.email,'a'*129)
    def test_ambiguous_email(self):
        self.loader.return_value=[self.record,replace(self.other,email=self.record.email)]
        self.rejected(self.record.email,self.password)

    def test_unknown_uses_kdf(self):
        with patch('api.auth_verify_dev.derive', wraps=derive) as kdf:
            self.rejected('unknown@example.invalid',self.password)
            kdf.assert_called_once()

    def test_oid_mismatch(self):
        self.actor.side_effect=None; self.actor.return_value=999
        with self.assertRaises(AuthenticationUnavailable): self.login(self.record.email,self.password)

    def test_database_failure(self):
        self.actor.side_effect=RuntimeError('sensitive details')
        with self.assertRaisesRegex(AuthenticationUnavailable,'^Authentication unavailable$'):
            self.login(self.record.email,self.password)

    def test_store_failure(self):
        self.loader.side_effect=RuntimeError('sensitive details')
        with self.assertRaises(AuthenticationUnavailable): self.login(self.record.email,self.password)
        self.actor.assert_not_called()

    def test_no_secrets_in_principal(self):
        p=self.login(self.record.email,self.password)
        self.assertEqual(set(vars(p)),{'user_id','organization_id','email','db_role','db_role_oid'})
        for value in (self.record.db_password,self.record.salt,self.record.password_hash,self.password):
            self.assertNotIn(value,repr(p))


if __name__=='__main__': unittest.main()

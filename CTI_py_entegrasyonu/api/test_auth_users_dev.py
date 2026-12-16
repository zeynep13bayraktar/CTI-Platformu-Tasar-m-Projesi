"""Pure storage logic tests; fake encryption only, never used in runtime."""
import base64
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from api.auth_users_dev import Credential, Store, encode, decode, resolve_email, validate_records


def fake_protect(data, protect):
    return base64.b64encode(data) if protect else base64.b64decode(data, validate=True)


def path_check(p, directory=False):
    if p.is_symlink() or not (p.is_dir() if directory else p.is_file()):
        raise RuntimeError('bad_path')
    return p


def fixture():
    return Credential(1, 1, 'demo@example.invalid', 'cti_api_demo_login', 123,
                      'a'*64, 'b'*64, 'test-only-password-123456789')


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name), fake_protect, path_check)
        self.record = fixture()

    def test_roundtrip(self):
        self.assertEqual(decode(encode(self.record)), self.record)
        self.store.add(self.record)
        self.assertEqual(self.store.load_all(), [self.record])

    def test_no_overwrite(self):
        target = self.store.add(self.record)
        before = target.read_bytes()
        with self.assertRaises(RuntimeError):
            self.store.add(replace(self.record, password_hash='c'*64))
        self.assertEqual(target.read_bytes(), before)

    def test_role_duplicate(self):
        with self.assertRaises(RuntimeError):
            validate_records([self.record, replace(self.record, user_id=2)])

    def test_oid_duplicate(self):
        with self.assertRaises(RuntimeError):
            validate_records([self.record, replace(self.record, user_id=2, db_role='cti_api_other_login', email='other@example.invalid')])

    def test_tenant_email_duplicate(self):
        with self.assertRaises(RuntimeError):
            validate_records([self.record, replace(self.record, user_id=2, db_role='cti_api_other_login', db_role_oid=124)])

    def test_ambiguous_email_fails_closed(self):
        other = replace(self.record, user_id=2, organization_id=2, db_role='cti_api_other_login', db_role_oid=124)
        records = validate_records([self.record, other])
        self.assertIsNone(resolve_email(records, 'DEMO@example.invalid'))
        self.assertEqual(resolve_email(records, ' DEMO@example.invalid ', 2), other)

    def test_corrupt_blob(self):
        target = self.store.add(self.record)
        target.write_bytes(b'not a blob')
        with self.assertRaises(Exception):
            self.store.load_all()

    def test_swapped_filename(self):
        target = self.store.add(self.record)
        target.rename(target.with_name('user_2.dpapi'))
        with self.assertRaises(RuntimeError):
            self.store.load_all()

    def test_wrong_context(self):
        with self.assertRaises(RuntimeError):
            decode(encode(self.record).replace(b'cti_api_dev', b'cti_platformu_vt'))

    def test_invalid_record(self):
        with self.assertRaises(RuntimeError):
            replace(self.record, db_role='postgres')
        with self.assertRaises(RuntimeError):
            replace(self.record, salt='invalid')

    def test_repr_no_secrets(self):
        for val in (self.record.db_password, self.record.salt, self.record.password_hash):
            self.assertNotIn(val, repr(self.record))


if __name__ == '__main__':
    unittest.main()

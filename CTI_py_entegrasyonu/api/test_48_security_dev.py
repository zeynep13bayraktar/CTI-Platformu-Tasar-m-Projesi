import unittest
from unittest.mock import MagicMock, patch
from api import verify_48_security_dev as m

class Tests(unittest.TestCase):
    def test_clone_name(self):
        self.assertTrue(m.valid_clone('cti48_test_0123456789abcdef'))
        for n in (m.SOURCE,'cti_platformu_vt','cti47_test_0123456789abcdef','cti48_test_0123456789abcdef;DROP DATABASE',None):
            self.assertFalse(m.valid_clone(n))
    def test_wrong_clone_rejected_before_connection(self):
        with patch.object(m,'guard') as guard:
            with self.assertRaises(RuntimeError): m.assert_clone(None,m.SOURCE)
            guard.assert_not_called()
    def test_expected_sql_denial(self):
        class Denied(Exception): sqlstate='42501'
        conn=MagicMock(); conn.execute.side_effect=Denied()
        m.sql_denied(conn,'test')
    def test_unexpected_sql_success_and_error(self):
        conn=MagicMock()
        with self.assertRaisesRegex(RuntimeError,'unauthorized SQL operation succeeded'): m.sql_denied(conn,'test')
        conn.execute.side_effect=ValueError('other error')
        with self.assertRaisesRegex(RuntimeError,'unexpected SQL denial state'): m.sql_denied(conn,'test')
    def test_reject_all_protected_routes(self):
        with patch.object(m,'call',return_value={'detail':'Invalid credentials or session'}) as call:
            m.reject_all('token')
            self.assertEqual({x.args[1] for x in call.call_args_list},{m.ME,m.ACCESS,m.PROBE,m.LIST,m.SEARCH,m.LIST+'/'+str(m.A)})
            self.assertTrue(all(x.args[3]==401 for x in call.call_args_list))
        with patch.object(m,'call',return_value={'detail':'unexpected private details'}):
            with self.assertRaises(RuntimeError): m.reject_all('token')
    def test_mitre_search_leak_rejected(self):
        conn=MagicMock(); conn.execute.return_value.fetchone.return_value=(123,'identity--fixture')
        def call(method,path,token=None,expected=200,data=None):
            if path.startswith(m.SEARCH): return {'items':[{'version_id':123}]}
            return {'detail':'STIX version not found'}
        with patch.object(m,'call',side_effect=call):
            with self.assertRaisesRegex(RuntimeError,'MITRE search mismatch'):
                m.mitre_detail(conn,{uid:str(uid) for uid in m.USERS})(False)

    def test_preflight_success(self):
        from api.auth_verify_dev import Principal
        principals=[Principal(uid,org,email,role,100+i) for i,(uid,(email,org,role)) in enumerate(m.USERS.items())]
        verify=MagicMock(side_effect=principals); validate=MagicMock()
        with patch('builtins.print'):
            m.preflight_credentials({uid:'test-password' for uid in m.USERS},verify=verify,validate=validate)
        self.assertEqual(verify.call_count,3)
        self.assertEqual([c.args[0] for c in validate.call_args_list],principals)
    def test_preflight_bad_password_redacted(self):
        from api.auth_verify_dev import InvalidCredentials
        verify=MagicMock(side_effect=InvalidCredentials('secret-not-for-output')); validate=MagicMock()
        with self.assertRaisesRegex(RuntimeError,'user=1: application credentials rejected') as err:
            m.preflight_credentials({uid:'secret-not-for-output' for uid in m.USERS},verify=verify,validate=validate)
        self.assertNotIn('secret-not-for-output',str(err.exception)); validate.assert_not_called()
    def test_preflight_profile_denied(self):
        from api.auth_verify_dev import Principal
        from api.auth_sessions_dev import InvalidSession
        uid=m.DEMO; email,org,role=m.USERS[uid]
        with self.assertRaisesRegex(RuntimeError,'user=1: current database profile rejected'):
            m.preflight_credentials({uid:'test-password'},verify=MagicMock(return_value=Principal(uid,org,email,role,100)),validate=MagicMock(side_effect=InvalidSession('secret')))
    def test_clone_login_error_identifies_account(self):
        with patch.object(m,'call',side_effect=RuntimeError('HTTP /api/v1/auth/login expected 200, got 401')):
            with self.assertRaisesRegex(RuntimeError,'clone login user=1: HTTP /api/v1/auth/login expected 200, got 401'):
                m.run_checks(None,'unused',{uid:'test-password' for uid in m.USERS})

if __name__=='__main__': unittest.main()

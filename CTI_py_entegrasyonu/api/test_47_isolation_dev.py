import unittest
from unittest.mock import patch
from api import verify_47_isolation_dev as m

class Tests(unittest.TestCase):
    def test_clone_name(self):
        self.assertTrue(m.valid_clone('cti47_test_0123456789abcdef'))
        for name in ('cti_api_dev','cti_platformu_vt','cti47_test_ABCDEF0123456789','cti47_test_0123456789abcdef;DROP DATABASE','cti47_test_123',None):
            self.assertFalse(m.valid_clone(name))
    def test_invalid_clone_guard_precedes_connection(self):
        with patch.object(m,'guard') as guard:
            with self.assertRaises(RuntimeError): m.assert_clone(None,m.SOURCE)
            guard.assert_not_called()
    def test_cache_policy(self):
        with patch.object(m,'request',return_value=(200,{},'public')):
            with self.assertRaises(RuntimeError): m.call('GET',m.LIST,'token')
    def test_leak_rejected(self):
        uid=m.FOREIGN; email,org,_=m.USERS[uid]
        def call(method,path,token=None,expected=200,data=None):
            if path==m.ME: return {'user_id':uid,'organization_id':org,'email':email,'authenticated':True}
            if path==m.ACCESS: return {'user_id':uid,'organization_id':org,'email':email}
            if path==m.PROBE: return {'user_id':uid,'organization_id':org,'rls_active':True}
            if path.startswith(m.LIST+'?'): return {'count':2,'items':[{'version_id':m.A},{'version_id':m.B}]}
            if path.startswith(m.SEARCH): return {'count':1,'items':[{'version_id':m.B}]}
            self.fail('must stop before detail requests')
        with patch.object(m,'call',side_effect=call):
            with self.assertRaisesRegex(RuntimeError,'list fixture isolation mismatch'): m.check_actor('token',uid,{m.B})

if __name__=='__main__': unittest.main()

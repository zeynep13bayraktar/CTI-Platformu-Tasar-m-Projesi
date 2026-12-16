import copy, re, unittest
from pathlib import Path
import cti14_app_foundation as m

class FoundationTests(unittest.TestCase):
    def setUp(self):
        self.text=Path(m.__file__).with_name(m.SQL_NAME).read_text(encoding='utf-8')
    def test_target(self):
        self.assertIn("current_setting('port') <> '55433'",self.text)
        self.assertIn('80c8d1a405b4d64f/cluster',self.text)
        self.assertNotIn('55432',self.text)
    def test_inventory(self):
        self.assertEqual(set(re.findall(r'^CREATE FUNCTION cti\.(\w+)\(',self.text,re.M)),m.FUNCS)
        self.assertEqual(set(re.findall(r'^CREATE ROLE (\w+) ',self.text,re.M)),m.OWNERS)
        for name,count in m.POLICIES.items():
            self.assertEqual(len(re.findall(r'^CREATE POLICY '+name+r' ',self.text,re.M)),count)
    def test_no_fixture_or_marking_mutation(self):
        self.assertNotRegex(self.text,r'\b\w+_dev\b|cti_api_demo_login|example\.invalid|90000000044')
        self.assertNotRegex(self.text,r'(?im)^\s*(UPDATE|DELETE|TRUNCATE|DROP|COMMIT|ALTER TABLE)\b')
        self.assertEqual(re.findall(r'^INSERT INTO cti\.(\w+)',self.text,re.M),['roles','role_permissions'])
        self.assertNotIn('CREATE OR REPLACE FUNCTION cti.v2_can_read_version',self.text)
    def test_no_public_execute(self):
        for name in m.FUNCS:
            self.assertIn('REVOKE ALL ON FUNCTION cti.'+name+'() FROM PUBLIC;',self.text)
    def test_owner_flags(self):
        for name in m.OWNERS:
            self.assertIn('CREATE ROLE '+name+' NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;',self.text)
    def test_json(self):
        self.assertTrue(m.same_json({'x':(1,2)},{'x':[1,2]}))
        self.assertFalse(m.same_json({'x':[1,2]},{'x':[1,3]}))
    def catalog_pair(self):
        before={k:[] for k in m.QUERIES}
        before['relations']=[('audit_logs','r','postgres',True,True,[],None)]
        before['columns']=[('audit_logs',1,'id','bigint',True,'','',None,[])]
        before['schema_acl']=[('postgres',['postgres=UC/postgres'])]
        before['functions']=[('v2_privileged_expected(text)','owner'," WHEN 'CTI v2 Role Catalog Manager' THEN ARRAY['tenant.role.catalog.manage'] END",[])]
        after=copy.deepcopy(before)
        after['functions'][0]=('v2_privileged_expected(text)','owner'," WHEN 'CTI v2 Role Catalog Manager' THEN ARRAY['tenant.role.catalog.manage']\n WHEN 'CTI v2 Audit Reader' THEN ARRAY['audit.read'] END",[])
        after['functions'] += [(x+'()','owner','definition',[]) for x in m.FUNCS]
        for name,count in m.POLICIES.items():
            after['policies'] += [(str(i),name,'PERMISSIVE',['cti_audit_read_owner_app'],'SELECT','qual',None) for i in range(count)]
        return before,after
    def test_catalog_accept(self):
        m.check_catalog(*self.catalog_pair())
    def test_catalog_reject_rls(self):
        a,b=self.catalog_pair(); b['relations'][0]=('audit_logs','r','postgres',True,False,[],None)
        with self.assertRaises(RuntimeError): m.check_catalog(a,b)
    def test_catalog_reject_public_acl(self):
        a,b=self.catalog_pair(); b['columns'][0]=(*b['columns'][0][:-1],['=r/postgres'])
        with self.assertRaises(RuntimeError): m.check_catalog(a,b)
    def test_catalog_reject_write_policy(self):
        a,b=self.catalog_pair(); r=b['policies'][0]; b['policies'][0]=(*r[:4],'ALL',*r[5:])
        with self.assertRaises(RuntimeError): m.check_catalog(a,b)
    def test_catalog_reject_privileged_body_change(self):
        a,b=self.catalog_pair(); r=b['functions'][0]; b['functions'][0]=(*r[:2],r[2].replace('tenant.role.catalog.manage','audit.read'),r[3])
        with self.assertRaises(RuntimeError): m.check_catalog(a,b)
if __name__=='__main__': unittest.main()

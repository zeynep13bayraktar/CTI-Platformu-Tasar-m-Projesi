import unittest,copy
from api.source_metadata_contract_dev import validate_sources

def sample():
    t='2026-12-15T12:00:00+00:00'
    return {'totals':{'sources':1,'enabled':1,'runs':1,'completed':1,'running':0,'partial_failed':0,'documents':1},'sources':[{'id':1,'name':'example','source_type':'test','enabled':True,'fetch_interval_minutes':None,'redistribution_allowed':False,'created_at':t,'last_status':'completed'}],'runs':[{'id':2,'source_id':1,'source_name':'example','started_at':t,'finished_at':t,'status':'completed','fetched_count':1,'processed_count':1}],'documents':[{'id':3,'source_id':1,'source_name':'example','run_id':2,'published_at':None,'fetched_at':t}]}
class SourceContractTests(unittest.TestCase):
    def test_valid(self): self.assertEqual(validate_sources(sample()),sample())
    def test_empty(self):
        d=sample();d['totals']={k:0 for k in d['totals']};d.update(sources=[],runs=[],documents=[]);self.assertEqual(validate_sources(d),d)
    def test_extra_sensitive(self):
        for k,field in [('sources','config'),('runs','error_message'),('documents','raw_payload'),('documents','storage_uri')]:
            d=sample();d[k][0][field]='not permitted'
            with self.assertRaises(ValueError):validate_sources(d)
    def test_inconsistent(self):
        d=sample();d['totals']['enabled']=2
        with self.assertRaises(ValueError):validate_sources(d)
    def test_length(self):
        d=sample();d['documents']=[]
        with self.assertRaises(ValueError):validate_sources(d)
    def test_bad_id(self):
        d=sample();d['runs'][0]['id']=True
        with self.assertRaises(ValueError):validate_sources(d)
    def test_bad_date(self):
        d=sample();d['documents'][0]['fetched_at']='2026-12-15'
        with self.assertRaises(ValueError):validate_sources(d)
    def test_bad_status(self):
        d=sample();d['runs'][0]['status']='unknown'
        with self.assertRaises(ValueError):validate_sources(d)

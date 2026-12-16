import unittest
from copy import deepcopy
from api.pipeline_contract_dev import validate_pipeline

def sample(): return {'candidate_status':{'imported':31796,'duplicate':304},'conflict_status':{},'service_events':{'collect:queued':1},'leases':{'active':0,'expired':0}}
class PipelineContractTests(unittest.TestCase):
    def test_valid(self): self.assertEqual(validate_pipeline(sample()),sample())
    def test_denial(self): self.assertIsNone(validate_pipeline(None))
    def test_empty(self): self.assertEqual(validate_pipeline({'candidate_status':{},'conflict_status':{},'service_events':{},'leases':{'active':0,'expired':0}})['leases']['active'],0)
    def test_extra(self):
        d=sample();d['payload']={};self.assertRaises(ValueError,validate_pipeline,d)
    def test_unknown_keys(self):
        for field,key in [('candidate_status','secret'),('conflict_status','secret'),('service_events','collect:imported'),('leases','token')]:
            d=sample();d[field][key]=1;self.assertRaises(ValueError,validate_pipeline,d)
    def test_bad_counts(self):
        for value in (True,-1,1.1,'1',2**53):
            d=sample();d['leases']['active']=value;self.assertRaises(ValueError,validate_pipeline,d)
    def test_missing(self):
        d=sample();del d['leases']['expired'];self.assertRaises(ValueError,validate_pipeline,d)
    def test_overflow(self):
        d=sample();d['candidate_status']={'queued':2**53-1,'failed':1};self.assertRaises(ValueError,validate_pipeline,d)

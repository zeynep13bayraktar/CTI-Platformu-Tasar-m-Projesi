# 4.5.E fixture selection hotfix

Extract into CTI_py_entegrasyonu and replace only api/verify_stix_search_actor_dev.py. The API implementation, existing 143 tests, SQL, credentials and frontend are unchanged. The verifier retains E00-E06 and checks named fixtures via actor-bound HTTP type filters when the newest 100 contain none. It also compares the name-search result across both same-organization users. It fails explicitly if no suitable named fixture is found; it does not skip any search assertions.

Keep test PostgreSQL running. Restart the same 8003 API to reset the in-memory login limiter and sessions, then run python -m api.verify_stix_search_actor_dev in a separate activated terminal. Enter existing application passwords locally.

Local checks: Python syntax and five isolated fixture-selection scenarios passed. Live HTTP/PostgreSQL verification is still required.

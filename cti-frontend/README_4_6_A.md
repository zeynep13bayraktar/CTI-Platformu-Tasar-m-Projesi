# 4.6.A — Frontend / actor-bound API bridge (DEV)

Apply to the React/Vite project root (the directory containing its package.json, vite.config.js, src and tests). Based on CTI_entegrasyon_2_frontend and CTI_entegrasyon_3_frontend. Back up the three replacement files or commit current work first. If these files were subsequently edited, compare rather than blindly overwrite.

- vite.config.js: local /api/v1/ proxy now points to 127.0.0.1:8003 (both dev and preview).
- src/api/session.js: ASCII email normalization before login and identity comparison; no password normalization. Identity validation, token lifecycle and best-effort cleanup otherwise unchanged.
- tests/session.test.js: three additional tests, existing ones preserved.

Node tests: `node --test tests/api-client.test.js tests/session.test.js`. No new dependencies. Actual Vite build and live browser tests must be performed on the user's machine.

Backend: `python -m uvicorn api.stix_search_actor_dev:app --host 127.0.0.1 --port 8003 --workers 1 --no-access-log`.
Frontend: `npm.cmd run dev -- --host 127.0.0.1`.
Use the existing three application accounts, not PostgreSQL passwords. Check API reachability, login, profile email and numeric user/org IDs, logout for each. No real role labels or permission data yet: /auth/me currently returns only user_id, email, organization_id, authenticated. All other UI datasets remain synthetic. Do not expose Vite or backend to LAN. Do not use the demo preview as an authenticated session. Keep 8001/8002 off. No DB migration.

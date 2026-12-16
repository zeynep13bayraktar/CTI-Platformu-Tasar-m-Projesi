import { validateAccess } from '../api/access.js';
// Render only the verified identity/profile projection; no token or extra fields.
export function profileView(identity, access, state) {
  if (identity === null) return {kind:'demo',profile:null};
  if (state === 'checking') return {kind:'checking',profile:null};
  if (state !== 'reachable') return {kind:'unavailable',profile:null};
  try { return {kind:'verified',profile:validateAccess(access,identity)}; }
  catch { return {kind:'unavailable',profile:null}; }
}

import { apiRequest, ApiError } from './client.js';
import { readIdentity, validateIdentity } from './session.js';
const invalid = () => new ApiError('unexpected-response');
const mismatch = () => new ApiError('identity-mismatch');
const sameIdentity = (a,b) => a.user_id === b.user_id && a.organization_id === b.organization_id && a.email === b.email;
function strings(values) {
  if (!Array.isArray(values) || values.some(v => typeof v !== 'string' || !v.trim()) || new Set(values).size !== values.length) throw invalid();
  return [...values];
}
export function validateAccess(value, expected) {
  const identity = validateIdentity(expected);
  if (!value || !Number.isSafeInteger(value.user_id) || value.user_id <= 0 || !Number.isSafeInteger(value.organization_id) || value.organization_id <= 0 || typeof value.email !== 'string' || !value.email) throw invalid();
  if (!sameIdentity(value, identity)) throw mismatch();
  if (typeof value.organization_name !== 'string' || !value.organization_name.trim()) throw invalid();
  return { user_id: value.user_id, organization_id: value.organization_id, email: value.email,
    organization_name: value.organization_name, assigned_roles: strings(value.assigned_roles), effective_permissions: strings(value.effective_permissions) };
}
export async function readVerifiedAccess(token, expected, options = {}) {
  const identity = validateIdentity(expected);
  const current = await readIdentity(token, options);
  if (!sameIdentity(current, identity)) throw mismatch();
  return validateAccess(await apiRequest('/auth/access', {...options, method:'GET', token}), identity);
}

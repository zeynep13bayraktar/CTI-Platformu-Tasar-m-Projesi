import { apiRequest, ApiError } from './client.js';

const invalid = () => new ApiError('unexpected-response');
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
export function validateIdentity(value) {
  if (value?.authenticated !== true || !Number.isSafeInteger(value.user_id) || value.user_id <= 0 || !Number.isSafeInteger(value.organization_id) || value.organization_id <= 0 || typeof value.email !== 'string' || !value.email || value.email.length > 254) throw invalid();
  return { user_id: value.user_id, email: value.email, organization_id: value.organization_id, authenticated: true };
}
export async function readIdentity(token, options = {}) {
  if (typeof token !== 'string' || !tokenPattern.test(token)) throw invalid();
  return validateIdentity(await apiRequest('/auth/me', { ...options, method: 'GET', token }));
}
export async function closeSession(token, options = {}) {
  if (typeof token !== 'string' || !tokenPattern.test(token)) throw invalid();
  try {
    const data = await apiRequest('/auth/logout', { ...options, method: 'POST', token });
    if (data?.status !== 'logged_out') throw invalid();
    return true;
  } catch (error) {
    if (error.status === 401) return false; // Denied; revocation itself is not confirmed.
    throw error;
  }
}
export async function openSession(email, password, options = {}) {
  // Match the ASCII, case-insensitive development identity contract.
  // Do not normalize passwords.
  if (typeof email !== 'string') throw invalid();
  const trimmedEmail = email.trim();
  if (trimmedEmail.length > 254 || !/^[\x21-\x7e]+$/.test(trimmedEmail) || !/^[^@]+@[^@]+$/.test(trimmedEmail)) throw invalid();
  const normalizedEmail = trimmedEmail.toLowerCase();
  const started = Date.now();
  const data = await apiRequest('/auth/login', { ...options, method: 'POST', body: { email: normalizedEmail, password } });
  if (typeof data?.access_token !== 'string' || !tokenPattern.test(data.access_token) || data.token_type !== 'bearer' || !Number.isSafeInteger(data.expires_in) || data.expires_in <= 0 || data.expires_in > 1800) throw invalid();
  const token = data.access_token;
  const expiresAt = started + data.expires_in * 1000;
  try {
    const identity = await readIdentity(token, options);
    if (identity.email !== normalizedEmail || Date.now() >= expiresAt) throw invalid();
    return { token, expiresAt, identity };
  } catch (error) {
    // Never enter the workspace with a partially verified identity.
    try { await closeSession(token, { ...options, timeoutMs: 12000 }); } catch { /* Server expiry remains the fallback. */ }
    throw error;
  }
}
export function authMessage(error) {
  if (error.status === 401) return 'E-posta veya parola geçersiz ya da oturum sonlanmış.';
  if (error.status === 429) return 'Çok fazla giriş denemesi. Bir dakika bekleyip tekrar deneyin.';
  if (error.status === 422) return 'Giriş bilgilerini kontrol edin.';
  if (error.status === 503) return 'Kimlik doğrulama hizmeti kullanılamıyor. Test PostgreSQL sunucusunu ve API durumunu kontrol edin.';
  if (error.kind === 'timeout') return 'İstek zaman aşımına uğradı. Tekrar deneyin.';
  if (error.kind === 'network' || error.status >= 500) return 'API bağlantısı kurulamadı. FastAPI ve proxy durumunu kontrol edin.';
  return 'API beklenen kimlik doğrulama yanıtını vermedi.';
}

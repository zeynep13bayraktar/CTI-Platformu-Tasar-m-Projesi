// Same-origin requests through the local Vite proxy. No credentials are persisted.
export class ApiError extends Error {
  constructor(kind, status = null, detail = null, challenge = null) {
    super(kind);
    this.name = 'ApiError';
    this.kind = kind;
    this.status = status;
    this.detail = detail;
    this.challenge = challenge;
  }
}

export async function apiRequest(path, { method = 'GET', body, token, timeoutMs = 45000, fetchImpl = globalThis.fetch } = {}) {
  if (typeof path !== 'string' || !/^\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*(?:\?[^#]*)?$/.test(path)) {
    throw new ApiError('invalid-path');
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = `Bearer ${token}`;
    const response = await fetchImpl(`/api/v1${path}`, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'omit', cache: 'no-store', redirect: 'error', signal: controller.signal,
    });
    if (!(response.headers.get('content-type') ?? '').toLowerCase().includes('application/json')) {
      throw new ApiError('unexpected-response', response.status);
    }
    let data;
    try { data = await response.json(); }
    catch (error) {
      if (controller.signal.aborted) throw error;
      throw new ApiError('unexpected-response', response.status);
    }
    if (!response.ok) throw new ApiError('http', response.status, typeof data?.detail === 'string' ? data.detail : null, response.headers.get('www-authenticate'));
    return data;
  } catch (error) {
    if (controller.signal.aborted) throw new ApiError('timeout');
    if (error instanceof ApiError) throw error;
    throw new ApiError('network');
  } finally { clearTimeout(timer); }
}

// The existing protected endpoint is intentionally called WITHOUT a token.
// Its exact 401 response proves the route is reachable, not database readiness.
export async function probeApi(options = {}) {
  try {
    await apiRequest('/auth/me', { fetchImpl: options.fetchImpl, timeoutMs: options.timeoutMs ?? 8000 });
    return { state: 'unexpected', message: 'Beklenmeyen başarılı yanıt; kimlik doğrulama kontrol edilmeli.' };
  } catch (error) {
    if (error.kind === 'http' && error.status === 401 && error.detail === 'Invalid credentials or session' && /^Bearer$/i.test(error.challenge ?? '')) {
      return { state: 'reachable', message: 'API yanıt verdi (HTTP 401). Oturum henüz açılmadı.' };
    }
    if (error.kind === 'network' || error.kind === 'timeout' || error.status >= 500) {
      return { state: 'unavailable', message: error.kind === 'timeout' ? 'API kontrolü zaman aşımına uğradı.' : 'API kullanılamıyor; FastAPI ve proxy bağlantısını kontrol edin.' };
    }
    return { state: 'unexpected', message: 'API beklenen yanıtı vermedi; adresi ve proxy ayarını kontrol edin.' };
  }
}

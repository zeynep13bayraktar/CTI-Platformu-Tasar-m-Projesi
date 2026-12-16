import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { probeApi } from './api/client.js';
import { openSession, closeSession, authMessage } from './api/session.js';
import { readVerifiedAccess } from './api/access.js';
import LoginPage from './pages/LoginPage.jsx';
import LoadBoundary, { LoadingView } from './components/LoadBoundary.jsx';
import { browserStorage, readPreferences, normalizePreferences, savePreferences } from './data/preferences.js';
const Workspace = lazy(() => import('./Workspace.jsx'));
const idle = { state: 'idle', message: 'API bağlantısı henüz kontrol edilmedi.' };
const verified = { state: 'reachable', message: 'API oturumu ve erişim profili doğrulandı (HTTP 200).' };

export default function App() {
  const [apiResult, setApiResult] = useState(idle);
  const [auth, setAuth] = useState({ session: null, notice: '', busy: false });
  const [demoSession, setDemoSession] = useState(false);
  const checkingToken = useRef(null);
  const session = auth.session;
  const token = session?.token;
  const expiresAt = session?.expiresAt;
  const identity = session?.identity;
  const [preferences, setPreferences] = useState(() => readPreferences(browserStorage()));
  const [saveStatus, setSaveStatus] = useState(null);
  function updatePreferences(next) {
    const normalized = normalizePreferences(next);
    setPreferences(normalized);
    setSaveStatus(savePreferences(browserStorage(), normalized));
  }
  const expire = useCallback((expectedToken, notice) => {
    setAuth(prev => prev.session?.token === expectedToken ? { session: null, busy: false, notice } : prev);
  }, []);
  const onDataUnauthorized = useCallback(() => { if (token) expire(token, 'API oturumu geçersiz. Yeniden giriş yapın.'); }, [token, expire]);
  const verifySession = useCallback(async (expectedToken, deadline, expectedIdentity) => {
    if (Date.now() >= deadline) { expire(expectedToken, 'Oturum süresi doldu. Yeniden giriş yapın.'); return; }
    if (checkingToken.current === expectedToken) return;
    checkingToken.current = expectedToken;
    const update = check => setAuth(prev => prev.session?.token === expectedToken ? { ...prev, session: { ...prev.session, access: null, check } } : prev);
    update({ state: 'checking', message: 'API oturumu kontrol ediliyor…' });
    try {
      const access = await readVerifiedAccess(expectedToken, expectedIdentity);
      setAuth(prev => {
        if (prev.session?.token !== expectedToken) return prev;
        if (Date.now() >= deadline) return { session: null, busy: false, notice: 'Oturum artık geçerli değil. Yeniden giriş yapın.' };
        return { ...prev, session: { ...prev.session, access, check: verified } };
      });
    } catch (error) {
      if (error.status === 401 || error.kind === 'identity-mismatch') {
        expire(expectedToken, 'API oturumu geçersiz veya kimlik uyuşmuyor. Yeniden giriş yapın.');
        if (error.kind === 'identity-mismatch') { try { await closeSession(expectedToken); } catch { /* Server expiry remains the fallback. */ } }
      }
      else update({ state: 'unavailable', message: 'Oturum veya erişim profili şu anda doğrulanamıyor. ' + authMessage(error) });
    } finally { if (checkingToken.current === expectedToken) checkingToken.current = null; }
  }, [expire]);
  useEffect(() => {
    if (!token) return;
    const timeout = setTimeout(() => expire(token, 'Oturum süresi doldu. Yeniden giriş yapın.'), Math.max(0, expiresAt - Date.now()));
    void verifySession(token, expiresAt, identity);
    const interval = setInterval(() => { void verifySession(token, expiresAt, identity); }, 60000);
    const onVisible = () => { if (document.visibilityState === 'visible' && Date.now() >= expiresAt) expire(token, 'Oturum süresi doldu. Yeniden giriş yapın.'); };
    document.addEventListener('visibilitychange', onVisible);
    return () => { clearTimeout(timeout); clearInterval(interval); document.removeEventListener('visibilitychange', onVisible); };
  }, [token, expiresAt, identity, expire, verifySession]);
  async function checkApi() {
    if (session) { await verifySession(token, expiresAt, identity); return; }
    if (apiResult.state === 'checking') return;
    setApiResult({ state: 'checking', message: 'API yanıtı bekleniyor…' });
    setApiResult(await probeApi());
  }
  async function login(email, password) {
    if (auth.busy) return;
    setAuth({ session: null, notice: '', busy: true });
    try {
      const next = await openSession(email, password);
      setAuth({ session: { ...next, access: null, check: { state: 'checking', message: 'Erişim profili doğrulanıyor…' } }, notice: '', busy: false });
    } catch (error) {
      setAuth({ session: null, notice: authMessage(error), busy: false });
    }
  }
  async function logout() {
    if (!session) { setDemoSession(false); return; }
    // Exit locally before the remote request. Never reopen on network failure.
    setAuth({ session: null, notice: 'Oturum kapatılıyor…', busy: true });
    setApiResult(idle);
    try {
      const revoked = await closeSession(token);
      setAuth({ session: null, notice: revoked ? 'Oturum kapatıldı.' : 'Yerel oturum kapatıldı. Sunucu tokenı kabul etmedi; iptal doğrulanamadı.', busy: false });
    } catch {
      setAuth({ session: null, notice: 'Yerel oturum kapatıldı; sunucuda token iptali doğrulanamadı. Token en geç kendi süresinde geçersiz olur.', busy: false });
    }
  }
  return demoSession || session ? (
    <LoadBoundary onExit={logout}><Suspense fallback={<LoadingView full />}><Workspace token={token} onDataUnauthorized={onDataUnauthorized} access={session?.access ?? null} identity={session?.identity ?? null} expiresAt={expiresAt} apiResult={session?.check ?? apiResult} onCheckApi={checkApi} onLogout={logout} preferences={preferences} onPreferencesChange={updatePreferences} saveStatus={saveStatus} /></Suspense></LoadBoundary>
  ) : (
    <LoginPage apiResult={apiResult} onCheckApi={checkApi} onDemo={() => { if (!auth.busy) setDemoSession(true); }} onLogin={login} busy={auth.busy} notice={auth.notice} />
  );
}

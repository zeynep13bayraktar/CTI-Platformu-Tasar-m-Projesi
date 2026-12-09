import { lazy, Suspense, useState } from "react";
import LoginPage from "./pages/LoginPage.jsx";
import LoadBoundary, { LoadingView } from "./components/LoadBoundary.jsx";
import { browserStorage, readPreferences, normalizePreferences, savePreferences } from "./data/preferences.js";
const Workspace = lazy(() => import("./Workspace.jsx"));

export default function App() {
  // Demo session remains in memory; only non-sensitive visual preferences persist.
  const [demoSession, setDemoSession] = useState(false);
  const [preferences, setPreferences] = useState(() => readPreferences(browserStorage()));
  const [saveStatus, setSaveStatus] = useState(null);
  function updatePreferences(next) {
    const normalized = normalizePreferences(next);
    setPreferences(normalized);
    setSaveStatus(savePreferences(browserStorage(), normalized));
  }
  return demoSession ? (
    <LoadBoundary onExit={() => setDemoSession(false)}><Suspense fallback={<LoadingView full />}><Workspace onLogout={() => setDemoSession(false)} preferences={preferences} onPreferencesChange={updatePreferences} saveStatus={saveStatus} /></Suspense></LoadBoundary>
  ) : (
    <LoginPage onDemo={() => setDemoSession(true)} />
  );
}

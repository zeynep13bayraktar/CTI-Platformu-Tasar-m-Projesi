// Only display preferences, never identity, passwords or tokens.
export const preferenceKey = 'cti-ui-preferences-v1';
export const startPages = Object.freeze([['dashboard','Genel Bakış'],['search','Gelişmiş Arama'],['stix','STIX Nesneleri'],['observations','Gözlemler (IoC)']]);
export const defaults = Object.freeze({density:'standard', startPage:'dashboard', sidebar:'open', reducedMotion:false});
export function normalizePreferences(input) {
  const p = input && typeof input === 'object' ? input : {};
  return {
    density: p.density === 'compact' ? 'compact' : 'standard',
    startPage: startPages.some(([id])=>id===p.startPage) ? p.startPage : defaults.startPage,
    sidebar: p.sidebar === 'closed' ? 'closed' : 'open',
    reducedMotion: p.reducedMotion === true,
  };
}
export function readPreferences(storage) {
  try { return normalizePreferences(JSON.parse(storage.getItem(preferenceKey))); }
  catch { return {...defaults}; }
}
export function savePreferences(storage, value) {
  try { storage.setItem(preferenceKey, JSON.stringify(normalizePreferences(value))); return true; }
  catch { return false; }
}
export function browserStorage() {
  try { return window.localStorage; } catch { return null; }
}

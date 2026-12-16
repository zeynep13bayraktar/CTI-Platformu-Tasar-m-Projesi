export default function ApiConnectionCheck({ result, onCheck }) {
  const color = result.state === 'reachable' ? 'text-emerald-300' : result.state === 'unavailable' || result.state === 'unexpected' ? 'text-rose-300' : 'text-slate-400';
  return <div className="space-y-2">
    <div role="status" aria-live="polite" className={`text-xs ${color}`}>{result.message}</div>
    <button type="button" disabled={result.state === 'checking'} onClick={onCheck} className="rounded-md border border-slate-700 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-50">{result.state === 'checking' ? 'Kontrol ediliyor…' : 'API bağlantısını test et'}</button>
  </div>;
}

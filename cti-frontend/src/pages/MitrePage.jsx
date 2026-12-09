import { useState } from 'react';
import { demoObjects } from '../data/objectDemo.js';
import { attackIds,attackPhases,matrixTechniques,tactics,buildGraph } from '../data/graphQueries.js';
import ObjectDetail from '../components/ObjectDetail.jsx';
const graph=buildGraph(demoObjects);
const all=matrixTechniques(demoObjects);
// Colors identify tactics only, never severity, detection volume or risk.
const palette={
  'initial-access':{card:'bg-rose-500/20 border-rose-500/40 text-rose-200 hover:border-rose-400',dot:'bg-rose-400',heading:'text-rose-300'},
  execution:{card:'bg-amber-500/20 border-amber-500/40 text-amber-200 hover:border-amber-400',dot:'bg-amber-400',heading:'text-amber-300'},
  persistence:{card:'bg-emerald-500/20 border-emerald-500/40 text-emerald-200 hover:border-emerald-400',dot:'bg-emerald-400',heading:'text-emerald-300'},
  other:{card:'bg-slate-800 border-slate-600 text-slate-200 hover:border-slate-400',dot:'bg-slate-400',heading:'text-slate-300'}
};
const field='w-full rounded-lg border border-slate-700 bg-slate-950 p-2 text-sm text-slate-100';
export default function MitrePage({onNavigate}){
  const [query,setQuery]=useState(''),[tactic,setTactic]=useState('all'),[selected,setSelected]=useState(null);
  const results=matrixTechniques(demoObjects,query,tactic);
  const active=results.find(r=>r.stix_id===selected);
  const columns=tactics.filter(t=>tactic==='all'||t.id===tactic);
  const unclassified=results.filter(r=>!attackPhases(r).some(p=>tactics.some(t=>t.id===p)));
  const count=r=>graph.edges.filter(e=>e.kind==='relationship'&&(e.from===r.stix_id||e.to===r.stix_id)).length;
  function card(r,tacticId='other'){
    const colors=palette[tacticId]??palette.other;
    const chosen=r.stix_id===selected;
    return <button type="button" key={r.stix_id} aria-pressed={chosen} onClick={()=>setSelected(r.stix_id)} className={`block w-full rounded-md border p-2.5 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-300 ${colors.card} ${chosen?'ring-2 ring-cyan-400 ring-offset-2 ring-offset-slate-950':''}`}>
      <span className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1 font-mono text-[11px] opacity-90"><span>{attackIds(r).join(', ')||'ATT&CK kimliği yok'}</span><span>{count(r)} ilişki</span></span>
      <span className="mt-1 block text-xs font-semibold break-words">{r.display_name}</span>
    </button>;
  }
  return <div className="space-y-4"><section className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
    <div className="flex flex-wrap items-start justify-between gap-3"><div><h2 className="text-lg font-semibold">ATT&CK teknik matrisi · Demo</h2><p className="mt-1 text-sm text-slate-400">Enterprise taktiklerinden üçü için kısmi örnek eşleştirmeler. Tam MITRE kataloğu, canlı tespit, risk veya savunma kapsamı değildir. STIX kimlikleri sentetiktir.</p></div><button type="button" onClick={()=>onNavigate('graph')} className="rounded-lg border border-slate-700 px-3 py-2 text-xs hover:bg-slate-800">İlişki ağına git</button></div>
    <div className="grid gap-3 sm:grid-cols-2"><label className="text-xs text-slate-300">Teknik ara<input className={field} value={query} onChange={e=>{setQuery(e.target.value);setSelected(null);}} placeholder="T1059 veya teknik adı"/></label><label className="text-xs text-slate-300">Taktik<select className={field} value={tactic} onChange={e=>{setTactic(e.target.value);setSelected(null);}}><option value="all">Tüm örnek taktikler</option>{tactics.map(t=><option key={t.id} value={t.id}>{t.label}</option>)}</select></label></div>
    <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">{[['Katalogdaki teknik',all.length],['Filtrelenen benzersiz teknik',results.length],['Görünen taktik eşleştirmesi',results.reduce((n,r)=>n+columns.filter(t=>attackPhases(r).includes(t.id)).length,0)]].map(([label,n])=><div key={label} className="rounded-lg bg-slate-950 p-3"><p className="text-xs text-slate-400">{label}</p><p className="text-xl text-cyan-300">{n}</p></div>)}</div>
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-300" aria-label="Taktik renkleri"><span className="text-slate-400">Renkler: taktik kategorisi</span>{tactics.map(t=><span key={t.id} className="flex items-center gap-1.5"><span aria-hidden="true" className={`h-2.5 w-2.5 rounded-sm ${palette[t.id]?.dot??palette.other.dot}`}/>{t.label}</span>)}</div>
    <div className={`grid gap-3 ${tactic==='all'?'md:grid-cols-3':'grid-cols-1'}`}>{columns.map(t=>{const items=results.filter(r=>attackPhases(r).includes(t.id));return <div key={t.id} className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2.5"><h3 className={`flex items-center justify-between gap-2 border-b border-slate-800 pb-2 text-xs font-bold uppercase tracking-wider ${palette[t.id]?.heading??palette.other.heading}`}><span>{t.label}</span><span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">{items.length}</span></h3>{items.length?items.map(r=>card(r,t.id)):<p className="text-xs text-slate-400">Bu filtrede teknik yok.</p>}</div>;})}</div>
    {unclassified.length>0&&<div className="space-y-2"><h3 className="text-sm font-semibold">Örnek taktik kapsamı dışında</h3>{unclassified.map(r=>card(r))}</div>}
    {results.length===0&&<p role="status" className="rounded border border-slate-700 p-3 text-sm text-slate-400">Filtreye uygun teknik bulunamadı.</p>}
    <p className="text-xs text-slate-400">Bir teknik birden fazla taktik altında yer alabilir. Kartlardaki sayı, katalogdaki güncel STIX ilişki kayıtlarının adedidir; saldırı tespiti değildir. Renkler yalnızca taktik kategorilerini ayırır; risk veya yoğunluk belirtmez. Referans: <a className="text-cyan-300 underline" href="https://attack.mitre.org/techniques/" target="_blank" rel="noreferrer">MITRE ATT&CK Enterprise</a>.</p>
  </section>{active&&<ObjectDetail key={active.version_id} row={active} rows={demoObjects} onClose={()=>setSelected(null)}/>}</div>;
}

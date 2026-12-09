import { useState } from 'react';
import { demoObjects } from '../data/objectDemo.js';
import { latestVersions } from '../data/objectQueries.js';
import ObjectExplorerPage from './ObjectExplorerPage.jsx';

const configs={
  'threat-actor':{label:'Tehdit aktörleri',desc:'Aktör profilleri, motivasyonlar, takma adlar ve ilişki kayıtları.'},
  campaign:{label:'Kampanyalar',desc:'Belirli amaçlar ve zaman aralıkları ile tanımlanan istihbarat kampanyaları.'},
  'intrusion-set':{label:'Saldırı grupları (Intrusion Set)',desc:'Ortak saldırı davranışları ve kaynaklar ile tanımlanan faaliyet kümeleri.'},
};
export default function ThreatResearchPage({page,onNavigate}){
  const [scope,setScope]=useState('campaign');
  const type=page.id==='actors'?'threat-actor':scope;
  const latest=latestVersions(demoObjects);
  const objects=latest.filter(r=>r.object_type===type);
  const ids=new Set(objects.map(r=>r.stix_id));
  const relations=latest.filter(r=>r.object_type==='relationship'&&(ids.has(r.payload.source_ref)||ids.has(r.payload.target_ref)));
  const named=objects.filter(r=>r.payload.aliases?.length).length;
  const dated=objects.filter(r=>r.payload.first_seen).length;
  return <div className="space-y-4">
    <section className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3"><div><p className="text-xs font-semibold uppercase tracking-wider text-cyan-300">Tehdit araştırma alanı · Demo</p><h2 className="mt-2 text-xl font-semibold">{configs[type].label}</h2><p className="mt-1 text-sm text-slate-400">{configs[type].desc} Bu kayıtlar tamamen sentetiktir.</p></div><button type="button" onClick={()=>onNavigate('stix')} className="rounded-lg border border-slate-700 px-3 py-2 text-xs hover:bg-slate-800">Tüm STIX kataloğu</button></div>
      {page.id==='campaigns'&&<div className="flex flex-wrap gap-2" aria-label="Nesne kategorisi">{['campaign','intrusion-set'].map(t=><button key={t} type="button" aria-pressed={type===t} onClick={()=>setScope(t)} className={`rounded-lg border px-4 py-2 text-sm ${type===t?'border-cyan-500 bg-cyan-500/10 text-cyan-300':'border-slate-700 text-slate-300 hover:bg-slate-800'}`}>{configs[t].label}</button>)}</div>}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">{[['Benzersiz nesne',objects.length],['İlişkili STIX kayıtları',relations.length],['Takma adı bulunan',named],['İlk gözlemi belirtilen',dated]].map(([label,value])=><div key={label} className="rounded-lg border border-slate-800 bg-slate-950 p-3"><p className="text-xs text-slate-400">{label}</p><p className="mt-2 text-2xl font-semibold text-cyan-300">{value}</p></div>)}</div>
      <p className="text-xs text-slate-400">Özet, ilgili türün tüm güncel demo nesnelerini kapsar; aşağıdaki liste filtreleri özeti değiştirmez. İlişkiler örnek STIX kayıtlarıdır, gerçek tehdit atfı değildir.</p>
    </section>
    <ObjectExplorerPage key={type} page={page} allowedTypes={[type]} title={`${configs[type].label} kataloğu`} />
  </div>;
}

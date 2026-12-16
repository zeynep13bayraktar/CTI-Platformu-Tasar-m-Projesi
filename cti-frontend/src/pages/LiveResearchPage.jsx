import { useState } from 'react';
import LiveStixPage from './LiveStixPage.jsx';
import { researchModes } from '../data/liveResearch.js';
export default function LiveResearchPage({page,token,onUnauthorized,onNavigate}) {
  const modes=researchModes(page.id);
  const [selected,setSelected]=useState(modes[0]?.type);
  const scope=modes.find(m=>m.type===selected)??modes[0];
  if(!scope)return <p role="alert">Araştırma kategorisi bulunamadı.</p>;
  return <div className="space-y-4">
    <section className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
      <h2 className="font-semibold text-cyan-300">Canlı istihbarat araştırması</h2>
      <p className="text-sm text-slate-300">Gerçek STIX sürümleri; yalnızca bu oturuma açık kayıtlar. Bir nesnenin bulunması doğrulanmış saldırı, kötü niyet veya tehdit atfı anlamına gelmez.</p>
      {modes.length>1&&<div className="flex flex-wrap gap-2" aria-label="Nesne kategorisi">{modes.map(m=><button key={m.type} type="button" aria-pressed={scope.type===m.type} onClick={()=>setSelected(m.type)} className={`rounded-lg border px-3 py-2 text-sm ${scope.type===m.type?'border-cyan-500 text-cyan-300':'border-slate-700 text-slate-300'}`}>{m.label}</button>)}</div>}
      {page.id==='observations'&&<p className="text-xs text-slate-400">Arama STIX kimliği ve nesne adıyla sınırlı; IP, hash veya desen içeriği araması henüz desteklenmiyor.</p>}
      {page.id==='entities'&&<p className="text-xs text-slate-400">STIX kimlikleri IAM hesaplarından ayrıdır. Konum bilgisi saldırı kaynak konumu olarak yorumlanmaz.</p>}
      {page.id==='incidents'&&<p className="text-xs text-slate-400">STIX olay kayıtlarıdır; canlı olay izleme veya müdahale sistemi değildir.</p>}
      {page.id==='vulnerabilities'&&<p className="text-xs text-slate-400">CVE kimlikleri yalnızca gerçek dış referanslardan çıkarılır. Kaynağı doğrulanmış CVSS verisi henüz entegre değil; puan hesaplanmaz veya uydurulmaz.</p>}
    </section>
    <LiveStixPage key={`${page.id}-${scope.type}`} page={page} token={token} onUnauthorized={onUnauthorized} onNavigate={onNavigate} researchType={scope.type} researchTitle={scope.label}/>
  </div>;
}

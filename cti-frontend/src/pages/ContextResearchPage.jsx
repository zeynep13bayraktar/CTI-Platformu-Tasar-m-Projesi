import { useState } from 'react';
import { demoObjects } from '../data/objectDemo.js';
import { latestVersions } from '../data/objectQueries.js';
import ObjectExplorerPage from './ObjectExplorerPage.jsx';

const modes={reports:['report','note'],incidents:['incident'],entities:['identity','location']};
const config={
  report:{label:'İstihbarat raporları',description:'Rapor türleri, yayın tarihleri ve raporun referans verdiği STIX nesneleri.'},
  note:{label:'Analist notları',description:'Nesneler hakkında bağlamsal notlar ve analist yorumları.'},
  incident:{label:'Olay kayıtları',description:'Sentetik olay kayıtları ve bağlantıları. Canlı saldırı tespiti veya olay müdahale sistemi değildir.'},
  identity:{label:'Kimlikler ve kuruluşlar',description:'STIX kimlik sınıfları, kuruluşlar, gruplar, roller ve sektörler. IAM kullanıcı hesaplarından ayrıdır.'},
  location:{label:'Coğrafi konumlar',description:'Bölge, ülke, şehir ve varsa koordinat bilgileri. Saldırı kaynak konumu olduğu varsayılmaz.'},
};
export default function ContextResearchPage({page,onNavigate}){
  const options=modes[page.id];
  const [scope,setScope]=useState(options[0]);
  const latest=latestVersions(demoObjects);
  const objects=latest.filter(r=>r.object_type===scope);
  const ids=new Set(objects.map(r=>r.stix_id));
  const refs=new Set(objects.flatMap(r=>r.payload.object_refs??[]));
  const relationCount=latest.filter(r=>r.object_type==='relationship'&&(ids.has(r.payload.source_ref)||ids.has(r.payload.target_ref))).length;
  const specific={report:['Yayın tarihi bulunan',objects.filter(r=>r.payload.published).length],note:['Yazar bilgisi bulunan',objects.filter(r=>r.payload.authors?.length).length],incident:['Açıklaması bulunan',objects.filter(r=>r.payload.description).length],identity:['Sektörü belirtilen',objects.filter(r=>r.payload.sectors?.length).length],location:['Ülkesi belirtilen',objects.filter(r=>r.payload.country).length]};
  const summary=[['Benzersiz nesne',objects.length],['İlişkili STIX kayıtları',relationCount],['Benzersiz nesne referansı',refs.size],specific[scope]];
  return <div className="space-y-4">
    <section className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
      <div className="flex flex-wrap justify-between items-start gap-3"><div><p className="text-xs font-semibold uppercase tracking-wider text-cyan-300">Bağlamsal istihbarat · Demo</p><h2 className="mt-2 text-xl font-semibold">{config[scope].label}</h2><p className="mt-1 text-sm text-slate-400">{config[scope].description}</p></div><button type="button" onClick={()=>onNavigate('stix')} className="rounded-lg border border-slate-700 px-3 py-2 text-xs hover:bg-slate-800">Tüm STIX kataloğu</button></div>
      {options.length>1&&<div className="flex flex-wrap gap-2" aria-label="Nesne kategorisi">{options.map(type=><button key={type} type="button" aria-pressed={scope===type} onClick={()=>setScope(type)} className={`rounded-lg border px-4 py-2 text-sm ${scope===type?'border-cyan-500 bg-cyan-500/10 text-cyan-300':'border-slate-700 text-slate-300 hover:bg-slate-800'}`}>{config[type].label}</button>)}</div>}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">{summary.map(([label,value])=><div key={label} className="rounded-lg border border-slate-800 bg-slate-950 p-3"><p className="text-xs text-slate-400">{label}</p><p className="mt-2 text-2xl font-semibold text-cyan-300">{value}</p></div>)}</div>
      <p className="text-xs text-slate-400">Özet, ilgili türün tüm güncel demo nesnelerini kapsar; liste filtreleri özeti değiştirmez. Nesne referansları ve ilişki kayıtları ayrı sayılır. Referans sayısı, seçili kategorinin tüm güncel nesnelerinden alınan benzersiz object_refs değerleridir.</p>
    </section>
    <ObjectExplorerPage key={scope} page={page} allowedTypes={[scope]} title={`${config[scope].label} kataloğu`}/>
  </div>;
}

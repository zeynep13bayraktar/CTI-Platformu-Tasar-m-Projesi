import {useState} from 'react';
import ObjectExplorerPage from './ObjectExplorerPage.jsx';
import {demoObjects} from '../data/objectDemo.js';
import {latestVersions} from '../data/objectQueries.js';
import {observableTypes,demoCvss,cvssSeverity,severityLabels,cveIds} from '../data/technicalDemo.js';
const modes={observations:[['indicator','Göstergeler'],['observable','Gözlemlenebilir veriler']],malware:[['malware','Zararlı yazılımlar'],['tool','Araçlar']],vulnerabilities:[['vulnerability','Zafiyetler']]};
const descriptions={indicator:'Tespit desenleri, geçerlilik ve STIX confidence. Gösterge, tek başına doğrulanmış saldırı olayı değildir.',observable:'IP, alan adı, URL, dosya ve e-posta adresi gibi gözlemlenebilir teknik veriler. Kötü niyetli oldukları varsayılmaz.',malware:'Zararlı yazılım profilleri, türleri ve ilişkileri.',tool:'Saldırı faaliyetleriyle ilişkilendirilebilen araçlar; araçlar doğaları gereği zararlı olmak zorunda değildir.',vulnerability:'Sentetik CVE kimlikleri (2099 örnek senaryosu) ve kaynak bazlı CVSS 3.1 metrikleri. CVSS risk skoru veya saldırı tespiti değildir.'};
export default function TechnicalResearchPage({page,onNavigate}){
  const options=modes[page.id];
  const [scope,setScope]=useState(options[0][0]);
  const [severity,setSeverity]=useState('all');
  const types=scope==='observable'?observableTypes:[scope];
  const latest=latestVersions(demoObjects).filter(r=>types.includes(r.object_type));
  const ids=new Set(latest.map(r=>r.stix_id));
  const relations=latestVersions(demoObjects).filter(r=>r.object_type==='relationship'&&(ids.has(r.payload.source_ref)||ids.has(r.payload.target_ref)));
  const summary=scope==='vulnerability'?[['Benzersiz zafiyet',latest.length],['CVE kimliği bulunan',latest.filter(r=>cveIds(r).length).length],['CVSS puanı bulunan',latest.filter(r=>demoCvss[r.version_id]).length],['CVSS belirtilmemiş',latest.filter(r=>!demoCvss[r.version_id]).length]]:[['Benzersiz nesne',latest.length],['İlişkili STIX kayıtları',relations.length],['Nesne türü sayısı',new Set(latest.map(r=>r.object_type)).size],['Kaynak sayısı',new Set(latest.flatMap(r=>r.sources)).size]];
  const catalogRows=scope==='vulnerability'&&severity!=='all'?demoObjects.filter(r=>r.object_type==='vulnerability'&&cvssSeverity(demoCvss[r.version_id]?.score)===severity):null;
  return <div className="space-y-4">
    <section className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
      <div className="flex flex-wrap justify-between items-start gap-3"><div><p className="text-xs font-semibold uppercase tracking-wider text-cyan-300">Teknik istihbarat · Demo</p><h2 className="mt-2 text-xl font-semibold">{options.find(x=>x[0]===scope)[1]}</h2><p className="mt-1 text-sm text-slate-400">{descriptions[scope]}</p></div><button type="button" onClick={()=>onNavigate('stix')} className="rounded-lg border border-slate-700 px-3 py-2 text-xs hover:bg-slate-800">Tüm STIX kataloğu</button></div>
      {options.length>1&&<div className="flex flex-wrap gap-2" aria-label="Nesne kategorisi">{options.map(([id,label])=><button key={id} type="button" aria-pressed={scope===id} onClick={()=>setScope(id)} className={`rounded-lg border px-4 py-2 text-sm ${scope===id?'border-cyan-500 bg-cyan-500/10 text-cyan-300':'border-slate-700 text-slate-300 hover:bg-slate-800'}`}>{label}</button>)}</div>}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">{summary.map(([label,value])=><div key={label} className="rounded-lg border border-slate-800 bg-slate-950 p-3"><p className="text-xs text-slate-400">{label}</p><p className="mt-2 text-2xl font-semibold text-cyan-300">{value}</p></div>)}</div>
      <p className="text-xs text-slate-400">Özet tüm güncel demo nesnelerini kapsar. Liste filtreleri özeti değiştirmez.</p>
      {scope==='vulnerability'&&<label className="block max-w-xs text-xs text-slate-300">CVSS ciddiyet filtresi<select value={severity} onChange={e=>setSeverity(e.target.value)} className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"><option value="all">Tüm puan durumları</option>{Object.entries(severityLabels).map(([id,label])=><option value={id} key={id}>{label}</option>)}</select></label>}
    </section>
    <ObjectExplorerPage key={`${scope}-${severity}`} page={page} allowedTypes={types} catalogRows={catalogRows} technicalMode={scope==='vulnerability'?'vulnerability':page.id==='observations'?'observation':null} title={`${options.find(x=>x[0]===scope)[1]} kataloğu`}/>
  </div>;
}

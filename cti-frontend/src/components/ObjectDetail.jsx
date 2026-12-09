import { useState } from 'react';
import { typeLabels } from '../data/objectDemo.js';
import {demoCvss, cvssSeverity, severityLabels, cveIds, technicalValue, observableTypes} from '../data/technicalDemo.js';
import { latestVersions, relatedObjects, versionsOf } from '../data/objectQueries.js';
const tabs=['Genel bilgiler','İlişkiler','Kaynaklar','Sürüm geçmişi','STIX JSON'];
const fmt = value => value ? new Date(value).toLocaleString('tr-TR',{timeZone:'UTC'})+' UTC' : '—';
export default function ObjectDetail({ row, rows, onClose }) {
  const [tab,setTab]=useState(tabs[0]);
  const [version,setVersion]=useState(row.version_id);
  const [copyStatus,setCopyStatus]=useState('');
  const versions=versionsOf(rows,row);
  const current=versions.find(v=>v.version_id===version)??row;
  const related=relatedObjects(rows,current);
  const currentObjects=new Map(latestVersions(rows).map(x=>[x.stix_id,x]));
  const names=new Map([...currentObjects].map(([id,x])=>[id,x.display_name]));
  const refs=Array.isArray(current.payload.object_refs)?[...new Set(current.payload.object_refs)]:[];
  const availableTabs=['report','note'].includes(current.object_type)?[...tabs.slice(0,2),'Nesne referansları',...tabs.slice(2)]:tabs;
  const json=JSON.stringify(current.payload,null,2);
  const fields=[['STIX kimliği',current.stix_id],['Nesne türü',current.object_type],['Sürüm kimliği',current.version_id],['STIX oluşturulma',fmt(current.payload.created)],['STIX değiştirilme',fmt(current.payload.modified)],['Sisteme alınma',fmt(current.ingested_at)],['Güven (confidence)',current.payload.confidence??'Belirtilmemiş'],['Marking referansları',current.payload.object_marking_refs?.join(', ')||'Demo kaydında belirtilmemiş']];
  const profileKeys={
    'threat-actor':[['Takma adlar','aliases'],['Aktör türleri','threat_actor_types'],['Roller','roles'],['Amaçlar','goals'],['İlk gözlem','first_seen'],['Son gözlem','last_seen'],['Yetenek düzeyi','sophistication'],['Kaynak düzeyi','resource_level'],['Birincil motivasyon','primary_motivation']],
    'intrusion-set':[['Takma adlar','aliases'],['Amaçlar','goals'],['İlk gözlem','first_seen'],['Son gözlem','last_seen'],['Kaynak düzeyi','resource_level'],['Birincil motivasyon','primary_motivation']],
    malware:[['Takma adlar','aliases'],['Zararlı yazılım türleri','malware_types'],['Yazılım ailesi mi?','is_family'],['Mimari ortamlar','architecture_execution_envs'],['İlk gözlem','first_seen'],['Son gözlem','last_seen']],
    tool:[['Takma adlar','aliases'],['Araç türleri','tool_types'],['Araç sürümü','tool_version']],
    indicator:[['Tespit deseni','pattern'],['Desen dili','pattern_type'],['Desen sürümü','pattern_version'],['Gösterge türleri','indicator_types'],['Geçerlilik başlangıcı','valid_from'],['Geçerlilik bitişi','valid_until']],
    file:[['Dosya adı','name'],['Boyut (bayt)','size']],
    report:[['Yayın tarihi','published'],['Rapor türleri','report_types']],
    note:[['Özet','abstract'],['Yazarlar','authors']],
    identity:[['Kimlik sınıfı','identity_class'],['Sektörler','sectors'],['Roller','roles']],
    location:[['Bölge','region'],['Ülke kodu','country'],['Şehir','city'],['Enlem','latitude'],['Boylam','longitude']],
    campaign:[['Takma adlar','aliases'],['İlk gözlem','first_seen'],['Son gözlem','last_seen'],['Kampanya amacı','objective']],
  };
  const profile=(profileKeys[current.object_type]??[]).map(([label,key])=>{
    const value=current.payload[key];
    return [label,value==null||(Array.isArray(value)&&!value.length)?'Belirtilmemiş':Array.isArray(value)?value.join(', '):['first_seen','last_seen','valid_from','valid_until','published'].includes(key)?fmt(value):typeof value==='boolean'?(value?'Evet':'Hayır'):String(value)];
  });
  if(current.object_type==='attack-pattern') profile.push(['ATT&CK kimliği',current.payload.external_references?.filter(r=>r.source_name==='mitre-attack').map(r=>r.external_id).filter(Boolean).join(', ')||'Belirtilmemiş'],['Taktik eşleştirmeleri',current.payload.kill_chain_phases?.map(r=>r.phase_name).join(', ')||'Belirtilmemiş']);
  if(observableTypes.includes(current.object_type)) profile.push(['Gözlemlenen değer / hash',technicalValue(current)??'Belirtilmemiş']);
  if(current.object_type==='vulnerability'){const metric=demoCvss[current.version_id];profile.push(['CVE kimliği (demo)',cveIds(current).join(', ')||'Belirtilmemiş'],['CVSS temel puanı',metric?`${metric.score}/10 · ${severityLabels[cvssSeverity(metric.score)]}`:'Belirtilmemiş'],['CVSS sürümü',metric?.version??'Belirtilmemiş'],['CVSS vektörü',metric?.vector??'Belirtilmemiş'],['Metrik kaynağı',metric?.source??'Belirtilmemiş']);}
  async function copy(){try{await navigator.clipboard.writeText(json);setCopyStatus('JSON kopyalandı.');}catch{setCopyStatus('Kopyalanamadı; metni elle seçebilirsin.');}}
  return <section aria-label="Nesne detayları" className="min-w-0 rounded-xl border border-slate-700 bg-slate-900 p-4 space-y-4">
    <div className="flex items-start justify-between gap-3"><div className="min-w-0"><p className="text-xs text-cyan-300">{typeLabels[current.object_type]??current.object_type} · Demo</p><h2 className="mt-1 break-words text-lg font-semibold">{current.display_name}</h2></div><button type="button" aria-label="Detayı kapat" onClick={onClose} className="rounded border border-slate-700 px-3 py-1 text-sm hover:bg-slate-800">Kapat</button></div>
    <div className="flex flex-wrap gap-1 border-b border-slate-700 pb-2">{availableTabs.map(t=><button type="button" key={t} aria-pressed={tab===t} onClick={()=>{setTab(t);setCopyStatus('');}} className={`rounded px-2 py-2 text-xs ${tab===t?'bg-cyan-500/15 text-cyan-300':'text-slate-300 hover:bg-slate-800'}`}>{t}</button>)}</div>
    {tab===tabs[0] && <><p className="text-sm text-slate-300">{current.object_type==='note'?(current.payload.content??'Not içeriği belirtilmemiş.'):current.payload.description??'Bu demo nesnesinin açıklama alanı yok.'}</p><dl className="space-y-3">{[...fields,...profile].map(([label,value])=><div key={label} className="border-b border-slate-800 pb-2"><dt className="text-xs text-slate-400">{label}</dt><dd className="break-all text-sm text-slate-200">{value}</dd></div>)}</dl></>}
    {tab===tabs[1] && <div className="space-y-3"><p className="text-xs text-slate-400">Katalogdaki en güncel örnek ilişki sürümleri; tarihsel ağ görünümü değildir.</p>{current.object_type==='relationship'&&<p className="break-words text-sm">{names.get(current.payload.source_ref)??current.payload.source_ref} → {current.payload.relationship_type} → {names.get(current.payload.target_ref)??current.payload.target_ref}</p>}{related.length?related.map(r=><div key={r.version_id} className="rounded border border-slate-700 p-3 text-sm break-words">{names.get(r.payload.source_ref)??r.payload.source_ref} <span className="text-cyan-300">→ {r.payload.relationship_type} →</span> {names.get(r.payload.target_ref)??r.payload.target_ref}</div>):<p className="text-sm text-slate-400">Bağlı örnek ilişki kaydı yok.</p>}</div>}
    {tab==='Nesne referansları' && <div className="space-y-3"><p className="text-xs text-slate-400">Seçili sürümün object_refs alanı. Bunlar STIX ilişki nesnesi değildir; raporun veya notun referans verdiği nesnelerdir. İsimler kataloğun güncel sürümlerinden çözülür.</p><p className="text-sm text-cyan-300">{refs.length} benzersiz referans</p>{refs.length?refs.map(ref=>{const target=currentObjects.get(ref);return <div key={ref} className="rounded-lg border border-slate-700 p-3"><p className="text-sm font-medium break-words">{target?.display_name??'Katalogda bulunmayan nesne'}</p><p className="text-xs text-cyan-300 mt-1">{target?(typeLabels[target.object_type]??target.object_type):'Tür doğrulanmadı'}</p><p className="text-xs text-slate-400 break-all mt-1">{ref}</p></div>}):<p className="text-sm text-slate-400">Nesne referansı belirtilmemiş.</p>}</div>}
    {tab===tabs[2] && <div className="space-y-2"><p className="text-xs text-slate-400">Sentetik kaynak etiketleri. Gerçek belge veya kanıt bağlantısı değildir.</p>{current.sources.map(s=><div key={s} className="rounded border border-slate-700 p-3 text-sm">{s}</div>)}</div>}
    {tab===tabs[3] && <div className="space-y-2"><p className="text-xs text-slate-400">Aynı STIX kimliğinin katalogda bulunan sürümleri. Seçim, detay panelindeki tüm sürüm alanlarını değiştirir.</p>{versions.map((v,i)=><button type="button" key={v.version_id} aria-pressed={current.version_id===v.version_id} onClick={()=>setVersion(v.version_id)} className={`w-full rounded border p-3 text-left text-sm ${current.version_id===v.version_id?'border-cyan-500 text-cyan-300':'border-slate-700 hover:bg-slate-800'}`}><span>#{v.version_id} {i===0?'· En güncel':''}</span><span className="block text-xs text-slate-400">{fmt(v.payload.modified??v.ingested_at)}</span></button>)}</div>}
    {tab===tabs[4] && <div className="space-y-2"><div className="flex flex-wrap items-center justify-between gap-2"><p className="text-xs text-slate-400">Örnek payload · STIX doğrulaması yapılmadı</p><button type="button" onClick={copy} className="rounded border border-slate-700 px-2 py-1 text-xs text-cyan-300">JSON kopyala</button></div><p role="status" className="text-xs text-slate-300">{copyStatus}</p><pre tabIndex={0} className="max-h-96 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-slate-950 p-3 font-mono text-xs text-emerald-300">{json}</pre></div>}
  </section>;
}

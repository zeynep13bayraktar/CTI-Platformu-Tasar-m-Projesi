import { useState } from 'react';
import { demoObjects, typeLabels, sourceLabels } from '../data/objectDemo.js';
import { defaultFilters, filterObjects, latestVersions, pageOf } from '../data/objectQueries.js';
import {technicalValue, cveIds, demoCvss, cvssSeverity, severityLabels} from '../data/technicalDemo.js';
import ObjectDetail from '../components/ObjectDetail.jsx';
import WorkspaceSearchResults from '../components/WorkspaceSearchResults.jsx';
const control='w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-400';
const button='rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40 disabled:cursor-not-allowed';
export default function ObjectExplorerPage({ page, searchQuery='', allowedTypes=null, title=null, catalogRows=null, technicalMode=null, onNavigate, canNavigate }) {
  const [filters,setFilters]=useState({...defaultFilters,query:searchQuery});
  const [pageNumber,setPageNumber]=useState(1);
  const [selected,setSelected]=useState(null);
  const invalidDates=Boolean(filters.from && filters.to && filters.from>filters.to);
  const base=catalogRows??demoObjects;
  const catalog=allowedTypes ? base.filter(row=>allowedTypes.includes(row.object_type)) : base;
  const rows=invalidDates?[]:filterObjects(catalog,filters);
  const view=pageOf(rows,pageNumber);
  const detail=rows.find(x=>x.version_id===selected);
  const uniqueCount=new Set(rows.map(x=>x.stix_id)).size;
  function update(key,value){setFilters(prev=>({...prev,[key]:value}));setPageNumber(1);setSelected(null);}
  function reset(){setFilters({...defaultFilters});setPageNumber(1);setSelected(null);}
  return <div className="space-y-4">
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">{[['Katalogdaki nesneler',latestVersions(catalog).length],['Katalogdaki sürümler',catalog.length],['Filtre sonucu',`${rows.length} sürüm / ${uniqueCount} nesne`]].map(([label,value])=><div key={label} className="rounded-xl border border-slate-800 bg-slate-900 p-4"><p className="text-xs text-slate-400">{label}</p><p className="mt-2 text-lg font-bold text-cyan-300">{value}</p></div>)}</div>
    <section className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3"><div><h2 className="font-semibold">{title ?? (page.id==='search'?'Platform genelinde arama':'STIX nesne kataloğu')}</h2><p className="text-xs text-slate-400 mt-1">Bağımsız demo kataloğu · gerçek veritabanına bağlı değil · tarih filtresi sisteme alınma tarihidir (UTC).</p></div><button type="button" onClick={reset} className={button}>Filtreleri temizle</button></div>
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        <label className="sm:col-span-2 text-xs text-slate-300">{page.id==='search'?'Sayfa, kayıt veya STIX nesnesi':'Anahtar kelime / STIX kimliği'}<input className={control+' mt-1'} value={filters.query} onChange={e=>update('query',e.target.value)} placeholder={page.id==='search'?'Örn. Kullanıcılar, Atlas, T1059':'Örn. Atlas, example.invalid, malware'} /></label>
        <label className="text-xs text-slate-300">Nesne türü<select className={control+' mt-1'} value={filters.type} onChange={e=>update('type',e.target.value)}><option value="">Tüm türler</option>{Object.entries(typeLabels).filter(([id])=>!allowedTypes||allowedTypes.includes(id)).map(([id,label])=><option key={id} value={id}>{label} ({id})</option>)}</select></label>
        <label className="text-xs text-slate-300">Veri kaynağı<select className={control+' mt-1'} value={filters.source} onChange={e=>update('source',e.target.value)}><option value="">Tüm kaynaklar</option>{sourceLabels.map(s=><option key={s}>{s}</option>)}</select></label>
        <label className="text-xs text-slate-300">Başlangıç tarihi<input type="date" className={control+' mt-1'} value={filters.from} onChange={e=>update('from',e.target.value)} /></label>
        <label className="text-xs text-slate-300">Bitiş tarihi<input type="date" className={control+' mt-1'} value={filters.to} onChange={e=>update('to',e.target.value)} /></label>
        <label className="text-xs text-slate-300">Sürüm kapsamı<select className={control+' mt-1'} value={filters.scope} onChange={e=>update('scope',e.target.value)}><option value="latest">Yalnızca en güncel sürüm</option><option value="all">Tüm sürümler</option></select></label>
        <label className="text-xs text-slate-300">Sıralama<select className={control+' mt-1'} value={filters.sort} onChange={e=>update('sort',e.target.value)}><option value="newest">En yeni aktarım</option><option value="oldest">En eski aktarım</option><option value="name">İsme göre A-Z</option></select></label>
      </div>
      {invalidDates&&<p role="alert" className="text-sm text-amber-300">Başlangıç tarihi bitiş tarihinden sonra olamaz.</p>}
    </section>
    {page.id==='search'&&<WorkspaceSearchResults query={filters.query} onNavigate={onNavigate} canNavigate={canNavigate}/>}
    <div className={`grid grid-cols-1 gap-4 ${detail?'2xl:grid-cols-5':''}`}>
      <section className={`min-w-0 rounded-xl border border-slate-800 bg-slate-900 p-4 ${detail?'2xl:col-span-3':''}`}>
        <div className="flex justify-between items-center gap-3 mb-3"><h2 className="font-semibold">{page.id==='search'?'STIX nesne sonuçları':'Sonuçlar'}</h2><p role="status" className="text-xs text-slate-400">{rows.length} kayıt</p></div>
        <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead className="text-slate-400 border-b border-slate-700"><tr>{['Nesne','Tür',...(technicalMode==='vulnerability'?['CVE / CVSS']:technicalMode==='observation'?['Değer / Pattern']:[]),'Kaynak','Alınma tarihi','Detay'].map(t=><th key={t} scope="col" className="px-2 py-3">{t}</th>)}</tr></thead><tbody className="divide-y divide-slate-800">{view.items.map(row=><tr key={row.version_id} className={detail?.version_id===row.version_id?'bg-cyan-500/10':'hover:bg-slate-800/50'}><td className="px-2 py-3 min-w-40"><p className="font-medium text-slate-100">{row.display_name}</p><p className="text-[10px] text-slate-500 break-all">#{row.version_id} · {row.stix_id}</p></td><td className="px-2 py-3 text-cyan-300">{typeLabels[row.object_type]??row.object_type}</td>{technicalMode==='observation'&&<td className="px-2 py-3 max-w-52 break-all font-mono text-xs text-slate-300">{technicalValue(row)??'Belirtilmemiş'}</td>}{technicalMode==='vulnerability'&&<td className="px-2 py-3 text-slate-300"><p>{cveIds(row).join(', ')||'CVE belirtilmemiş'}</p><p className="mt-1 text-xs text-cyan-300">{demoCvss[row.version_id]?`${demoCvss[row.version_id].score}/10 · ${severityLabels[cvssSeverity(demoCvss[row.version_id].score)]}`:'CVSS belirtilmemiş'}</p></td>}<td className="px-2 py-3 text-slate-300">{row.sources.join(', ')}</td><td className="px-2 py-3 whitespace-nowrap text-slate-300">{row.ingested_at.slice(0,10)}</td><td className="px-2 py-3"><button type="button" aria-label={`${row.display_name}, sürüm ${row.version_id} detayını aç`} onClick={()=>setSelected(row.version_id)} className={button}>İncele</button></td></tr>)}{view.items.length===0&&<tr><td colSpan={technicalMode?6:5} className="py-12 text-center text-slate-400">{invalidDates?'Tarih aralığını düzelt.':'Filtrelere uygun örnek nesne bulunamadı.'}</td></tr>}</tbody></table></div>
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2"><p className="text-xs text-slate-400">Sayfa {view.page} / {view.pages} · {rows.length? (view.page-1)*5+1:0}–{Math.min(view.page*5,rows.length)} / {rows.length}</p><div className="flex gap-2"><button type="button" className={button} disabled={view.page===1} onClick={()=>{setPageNumber(view.page-1);setSelected(null);}}>Önceki</button><button type="button" className={button} disabled={view.page===view.pages} onClick={()=>{setPageNumber(view.page+1);setSelected(null);}}>Sonraki</button></div></div>
      </section>
      {detail&&<div className="min-w-0 2xl:col-span-2"><ObjectDetail key={detail.version_id} row={detail} rows={demoObjects} onClose={()=>setSelected(null)} /></div>}
    </div>
  </div>;
}

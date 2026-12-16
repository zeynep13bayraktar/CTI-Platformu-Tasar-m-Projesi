import { useState } from 'react';
import { pageById } from '../config/navigation.js';
import { filterWorkspaceResults } from '../config/accessNavigation.js';
import { searchWorkspace } from '../data/workspaceSearch.js';
const button='rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-400';
function Results({items,kind,onNavigate}) {
  const [expanded,setExpanded]=useState(false);
  const isPage=kind==='page';
  const visible=expanded?items:items.slice(0,6);
  return <section className="min-w-0 rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
    <div className="flex items-center justify-between gap-3"><h2 className="font-semibold">{isPage?'Sayfalar ve modüller':'Yönetim ve işlem kayıtları'}</h2><span className="text-xs text-slate-400">{items.length} sonuç</span></div>
    {visible.map(item=><div key={isPage?item.id:item.key} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
      <div className="min-w-0 flex-1"><p className="break-words text-sm font-medium text-cyan-300">{isPage?item.label:item.title}</p><p className="mt-1 break-words text-xs text-slate-400">{isPage?`${item.group} · ${item.description}`:`${pageById[item.pageId].label} · ${item.subtitle}`}</p></div>
      {isPage&&item.id==='search'?<span className="text-xs text-slate-400">Şu an açık</span>:<button type="button" className={button} onClick={()=>onNavigate(isPage?item.id:item.pageId)}>{isPage?'Sayfayı aç':'Kataloğu aç'}</button>}
    </div>)}
    {!items.length&&<p className="py-3 text-sm text-slate-400">{isPage?'Eşleşen sayfa bulunamadı.':'Eşleşen örnek yönetim kaydı bulunamadı.'}</p>}
    {items.length>6&&<button type="button" className={button} onClick={()=>setExpanded(x=>!x)}>{expanded?'Daha az göster':`Tüm ${items.length} sonucu göster`}</button>}
  </section>;
}
export default function WorkspaceSearchResults({query,onNavigate,canNavigate}) {
  if (!query.trim()) return <p className="rounded-lg border border-slate-800 bg-slate-900 p-3 text-sm text-slate-400">Sayfa adı, e-posta, rol, kaynak, kayıt numarası, CVE veya STIX kimliği ile arayabilirsin. Örn. Kullanıcılar, analist@example.invalid, T1059.</p>;
  const result=filterWorkspaceResults(searchWorkspace(query),canNavigate);
  return <div className="space-y-3"><p className="text-xs text-slate-400">Sayfa ve yönetim sonuçları yalnızca anahtar kelimeye göre aranır. Nesne türü, kaynak, tarih ve sürüm filtreleri aşağıdaki STIX sonuçlarına uygulanır. Katalog bağlantısı ilgili ekranı açar; gerçek erişim yetkisi veya kayıt detayına otomatik seçim sağlamaz.</p><div className="grid grid-cols-1 xl:grid-cols-2 gap-3"><Results key={`pages-${query}`} items={result.pages} kind="page" onNavigate={onNavigate}/><Results key={`records-${query}`} items={result.records} kind="record" onNavigate={onNavigate}/></div></div>;
}

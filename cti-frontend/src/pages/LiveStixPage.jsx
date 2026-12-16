import { useEffect, useState } from 'react';
import LiveResearchDetail from '../components/LiveResearchDetail.jsx';
import { listStix, searchStix, readStix, stixMessage } from '../api/stix.js';
import { findLivePages } from '../data/liveWorkspaceSearch.js';
const control='w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100';
const button='rounded-lg border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800 disabled:opacity-40';
const fmt = s => new Date(s).toLocaleString('tr-TR',{timeZone:'UTC'})+' UTC';
const initial = (searchQuery='', objectType='')=>({q:searchQuery,objectType,limit:50,oldestFirst:false});
export default function LiveStixPage({page, searchQuery='', token, onUnauthorized, onNavigate, canNavigate, researchType='', researchTitle=''}) {
  const search = page.id==='search' || Boolean(researchType);
  const [draft,setDraft]=useState(()=>initial(searchQuery,researchType));
  const [request,setRequest]=useState(()=>initial(searchQuery,researchType));
  const [list,setList]=useState(null);
  const [selected,setSelected]=useState(null);
  const [detail,setDetail]=useState(null);
  useEffect(()=>{
    let active=true;
    const run=search?searchStix:listStix;
    run(token,request).then(data=>{if(active)setList({request,token,data});}).catch(error=>{if(active){setList({request,token,error});if(error.status===401)onUnauthorized();}});
    return ()=>{active=false;};
  },[request,token,search,onUnauthorized]);
  const current = list?.request===request && list.token===token ? list : null;
  const selection = selected?.request===request && selected.token===token && current?.data ? selected : null;
  useEffect(()=>{
    if(!selection)return;
    let active=true;
    readStix(token,selection.row).then(data=>{if(active)setDetail({selection,data});}).catch(error=>{if(active){setDetail({selection,error});if(error.status===401)onUnauthorized();}});
    return ()=>{active=false;};
  },[selection,token,onUnauthorized]);
  const shown=detail?.selection===selection&&selection?detail:null;
  const update=(key,value)=>setDraft(prev=>({...prev,[key]:value}));
  function submit(next){setSelected(null);setDetail(null);setList(null);setRequest({...next,...(researchType?{objectType:researchType}:{})});}
  function choose(row){setDetail(null);setSelected({row,request,token});}
  const moduleSearch=page.id==='search' && !researchType;
  const moduleResults=moduleSearch ? findLivePages(request.q,canNavigate) : [];
  return <div className="space-y-4">
    <section className="rounded-xl border border-cyan-700/50 bg-slate-900 p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2"><h2 className="font-semibold text-cyan-300">{researchType?researchTitle:search?'Gerçek STIX arama':'Gerçek STIX sürüm kataloğu'}</h2><span className="text-xs text-cyan-300">Canlı test API · RLS</span></div>
      <p className="text-xs text-slate-300">Yalnızca sunucunun bu oturuma döndürdüğü veriler gösterilir. Tüm sürümler kapsamındadır; toplam kayıt sayısı ve sunucu tarafı sayfalama henüz desteklenmiyor.</p>
      <form className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" onSubmit={e=>{e.preventDefault();submit(draft);}}>
        {search?<><label className="text-xs text-slate-300 sm:col-span-2">{moduleSearch?'Sayfa adı, nesne adı veya STIX kimliği':'Nesne adı veya STIX kimliği'}<input maxLength={200} className={control} value={draft.q} onChange={e=>update('q',e.target.value)} /></label>{researchType?<p className="text-xs text-slate-300">Sabit tür: {researchType}</p>:<label className="text-xs text-slate-300">Nesne türü (tam değer)<input maxLength={100} placeholder="attack-pattern" className={control} value={draft.objectType} onChange={e=>update('objectType',e.target.value)}/></label>}</>:<label className="text-xs text-slate-300">Sıralama<select className={control} value={String(draft.oldestFirst)} onChange={e=>update('oldestFirst',e.target.value==='true')}><option value="false">En yeni aktarım</option><option value="true">En eski aktarım</option></select></label>}
        <label className="text-xs text-slate-300">En fazla kayıt<select className={control} value={draft.limit} onChange={e=>update('limit',Number(e.target.value))}>{[1,10,25,50,100].map(n=><option key={n} value={n}>{n}</option>)}</select></label>
        <div className="flex flex-wrap gap-2 items-end sm:col-span-2"><button className={button} type="submit">{search?'Ara':'Listele'}</button><button className={button} type="button" onClick={()=>submit(request)}>Yenile</button><button className={button} type="button" onClick={()=>{const next=initial('',researchType);setDraft(next);submit(next);}}>Temizle</button><button className={button} type="button" onClick={()=>onNavigate(search?'stix':'search')}>{search?'Sürüm kataloğuna dön':'Gelişmiş arama'}</button></div>
      </form>
    </section>
    {moduleSearch && <section className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3">
      <h2 className="font-semibold">Erişilebilir sayfalar ve modüller</h2>
      <p className="text-xs text-slate-400">Yalnızca mevcut erişim profilinin izin verdiği sayfa adları ve arama takma adları. Yönetim kayıtları aranmaz; STIX türü ve kayıt sınırı yalnız aşağıdaki sunucu sorgusuna uygulanır.</p>
      {!request.q.trim()?<p className="text-sm text-slate-400">Sayfa adı aramak için bir terim girin.</p>:moduleResults.length===0?<p className="text-sm text-slate-400">Eşleşen erişilebilir sayfa yok.</p>:<ul className="space-y-2">{moduleResults.map(item=><li key={item.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 p-3"><span className="text-sm">{item.label} · <span className="text-slate-400">{item.group}</span></span>{item.id==='search'?<span className="text-xs text-slate-400">Şu an açık</span>:<button type="button" className={button} onClick={()=>{if(canNavigate?.(item.id))onNavigate(item.id);}}>Sayfayı aç</button>}</li>)}</ul>}
    </section>}
    <section className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3" aria-busy={!current}>
      <h2 className="font-semibold">{moduleSearch?"Gerçek STIX sonuçları":"Sonuçlar"}</h2>
      {!current?<p role="status">Veriler yükleniyor…</p>:current.error?<p role="alert" className="text-rose-300">{stixMessage(current.error)}</p>:<>
        <p role="status" className="text-xs text-slate-300">{current.data.count} döndürülen sürüm (istek sınırı: {request.limit}; toplam erişilebilir sayı değil)</p>
        {current.data.items.length===0?<p className="text-slate-400">Bu sorguda erişilebilir STIX sürümü bulunamadı.</p>:<div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead><tr>{[...(search?['Ad','Tür']:[]),'Sürüm ID','STIX ID','Alınma zamanı','Detay'].map(t=><th scope="col" key={t} className="p-2 text-slate-400">{t}</th>)}</tr></thead><tbody className="divide-y divide-slate-800">{current.data.items.map(row=><tr key={row.version_id}>{search&&<><td className="p-2 break-all">{row.name||'Ad belirtilmemiş'}</td><td className="p-2">{row.object_type}</td></>}<td className="p-2">{row.version_id}</td><td className="p-2 break-all">{row.stix_id}</td><td className="p-2">{fmt(row.ingested_at)}</td><td className="p-2"><button type="button" className={button} onClick={()=>choose(row)} aria-label={`Sürüm ${row.version_id} detayını aç`}>İncele</button></td></tr>)}</tbody></table></div>}
      </>}
    </section>
    {selection&&<section className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-3" aria-busy={!shown}>
      <div className="flex items-center justify-between gap-2"><h2 className="font-semibold">Sürüm #{selection.row.version_id} — detay</h2><button type="button" className={button} onClick={()=>{setSelected(null);setDetail(null);}}>Kapat</button></div>
      {!shown?<p role="status">Detay yükleniyor…</p>:shown.error?<p role="alert" className="text-rose-300">{stixMessage(shown.error)}</p>:<>
        <dl className="grid gap-2 sm:grid-cols-2 text-sm break-all">{[['STIX kimliği',shown.data.stix_id],['Tür',shown.data.object_type],['Alınma zamanı',fmt(shown.data.ingested_at)],['Ad',typeof shown.data.payload.name==='string'?shown.data.payload.name:'Belirtilmemiş']].map(([k,v])=><div key={k}><dt className="text-xs text-slate-400">{k}</dt><dd>{v}</dd></div>)}</dl>
        <LiveResearchDetail payload={shown.data.payload}/><h3 className="font-medium">Tam STIX JSON</h3><pre className="max-h-[32rem] overflow-auto whitespace-pre-wrap break-all rounded-lg bg-slate-950 p-3 text-xs text-slate-200">{JSON.stringify(shown.data.payload,null,2)}</pre>
        <p className="text-xs text-slate-400">Bu panel seçili sürümün gerçek JSON ve bağlamsal alanlarını gösterir; tam sürüm geçmişi ve kaynak ilişkileri bu panelin kapsamında değildir.</p>
      </>}
    </section>}
  </div>;
}

import {useEffect,useState} from 'react';
import {loadSourceMetadata,sourceMessage} from '../api/sourceMetadata.js';
export const labels={enabled:'Etkin',disabled:'Devre dışı',pending:'Bekliyor',running:'Çalışıyor',completed:'Tamamlandı',partial:'Kısmi',failed:'Başarısız'};
export const statusLabel=x=>labels[x]??'Çalışma yok';
export function SourceStatus({value}){return <span className={`inline-block rounded-md px-2 py-1 text-xs ${['enabled','completed'].includes(value)?'text-emerald-300 bg-emerald-500/10':value==='failed'?'text-rose-300 bg-rose-500/10':value==='partial'?'text-amber-300 bg-amber-500/10':value==='running'?'text-cyan-300 bg-cyan-500/10':'text-slate-300 bg-slate-800'}`}>{statusLabel(value)}</span>;}
export function useSourceMetadata(token,revision,onUnauthorized){
 const [result,setResult]=useState(null);
 useEffect(()=>{let active=true;loadSourceMetadata(token).then(data=>{if(active)setResult({token,revision,data});}).catch(error=>{if(active){setResult({token,revision,error});if(error.status===401)onUnauthorized();}});return()=>{active=false;};},[token,revision,onUnauthorized]);
 return result?.token===token&&result.revision===revision?result:null;
}
export default function LiveSourceSummary({token,onUnauthorized,revision}){
 const result=useSourceMetadata(token,revision,onUnauthorized);
 if(!result)return <p role="status" className="text-xs text-slate-400">Kaynaklar yükleniyor…</p>;
 if(result.error)return <p role="alert" className="text-xs text-rose-300">{sourceMessage(result.error)}</p>;
 const {totals:t,sources}=result.data;
 return <div className="space-y-3"><div className="grid grid-cols-3 gap-2">{[['Kaynak',t.sources],['Çalışma',t.runs],['Ham belge',t.documents]].map(([k,v])=><div key={k} className="rounded-lg border border-slate-700 bg-slate-950/60 p-2"><p className="text-xs text-slate-400">{k}</p><p className="text-lg font-semibold text-cyan-300">{v.toLocaleString('tr-TR')}</p></div>)}</div>{!sources.length?<p className="text-xs text-slate-400">Erişilebilir kaynak yok.</p>:sources.slice(0,6).map(s=><div key={s.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2 text-xs"><span className="break-all text-slate-200">{s.name}</span><span className="flex gap-1"><SourceStatus value={s.enabled?'enabled':'disabled'}/><SourceStatus value={s.last_status}/></span></div>)}{t.sources>6&&<p className="text-xs text-slate-400">İlk 6 kaynak gösteriliyor.</p>}<p className="text-xs text-slate-400">Tüm zamanlar · son kaydedilmiş çalışma; canlı servis sağlığı değildir.</p></div>;
}

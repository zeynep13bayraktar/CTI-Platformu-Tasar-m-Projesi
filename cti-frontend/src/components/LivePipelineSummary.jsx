import {useEffect,useState,useCallback} from 'react';
import {loadPipeline,pipelineMessage,candidateKeys} from '../api/pipeline.js';
// All state is session/profile scoped. Clear old counts on refresh, never fall back to demo.
export function usePipeline(token,access,eligible,onUnauthorized){
 const [revision,setRevision]=useState(0),[result,setResult]=useState(null);
 const refresh=useCallback(()=>setRevision(x=>x+1),[]);
 useEffect(()=>{if(!eligible)return;const timer=setInterval(refresh,30000);return()=>clearInterval(timer);},[eligible,refresh]);
 useEffect(()=>{if(!eligible){setResult(null);return;}let active=true;loadPipeline(token,{timeoutMs:20000}).then(data=>{if(active)setResult({token,access,revision,data});}).catch(error=>{if(active){setResult({token,access,revision,error});if(error.status===401)onUnauthorized();}});return()=>{active=false;};},[token,access,eligible,revision,onUnauthorized]);
 const scoped=eligible&&result?.token===token&&result.access===access?result:null;
 return {result:scoped?.revision===revision?scoped:null,allowed:Boolean(scoped?.data),eligible,refresh};
}
const labels={queued:'Kuyrukta',validated:'Doğrulandı',imported:'İçe aktarıldı',duplicate:'Tekrar',conflict:'Çakışma',rejected:'Reddedildi',failed:'Başarısız',open:'Açık',reviewing:'İnceleniyor',resolved:'Çözüldü',active:'Aktif',expired:'Süresi dolmuş'};
const color=k=>['imported','validated','resolved','active'].includes(k)?'text-emerald-300': ['rejected','failed','conflict','expired'].includes(k)?'text-rose-300':'text-amber-300';
const fmt=n=>n.toLocaleString('tr-TR');
export const total=x=>Object.values(x).reduce((a,b)=>a+b,0);
export function Metrics({values,keys}){return <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">{keys.map(k=><div key={k} className="rounded-lg border border-slate-700 bg-slate-950/60 p-3"><p className="text-xs text-slate-400">{labels[k]??k}</p><p className={`mt-1 text-xl font-semibold tabular-nums ${color(k)}`}>{fmt(values[k]??0)}</p></div>)}</div>;}
export function PipelineStatus({pipeline}){if(!pipeline?.eligible)return <p className="text-xs text-slate-400">Kaynak okuma izni yok.</p>;if(!pipeline.result)return <p role="status" className="text-xs text-slate-400">İşlem hattı yetkisi ve özeti kontrol ediliyor…</p>;if(pipeline.result.error)return <p role="status" className="text-xs text-amber-300">{pipelineMessage(pipeline.result.error)}</p>;return null;}
export default function LivePipelineSummary({pipeline}){const d=pipeline?.result?.data;return <div className="space-y-3">{d?<><p className="text-sm text-slate-300">Toplam aday: <b className="text-cyan-300">{fmt(total(d.candidate_status))}</b></p><Metrics values={d.candidate_status} keys={candidateKeys}/><p className="text-xs text-slate-400">Çakışma: {fmt(total(d.conflict_status))} · Aktif rezervasyon: {fmt(d.leases.active)} · Süresi dolmuş: {fmt(d.leases.expired)}</p><p className="text-xs text-slate-400">Tüm zamanlar · izinli operasyonel özet; canlı servis sağlığı değildir.</p></>:<PipelineStatus pipeline={pipeline}/>}{pipeline?.eligible&&<button type="button" className="text-xs text-cyan-300 hover:text-cyan-100" onClick={pipeline.refresh}>İşlem hattını yenile</button>}</div>;}

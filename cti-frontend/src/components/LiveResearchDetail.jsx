import {researchDetail} from '../data/liveResearch.js';
const asText = v => typeof v==='string'?v:JSON.stringify(v,null,2);
export default function LiveResearchDetail({payload}) {
  const detail=researchDetail(payload);
  if(!detail)return null;
  return <div className="space-y-4 border-t border-slate-800 pt-3">
    <h3 className="font-semibold text-cyan-300">Nesneye özgü bilgiler</h3>
    {detail.values.length===0?<p className="text-sm text-slate-400">Ek alan belirtilmemiş.</p>:<dl className="grid gap-3 sm:grid-cols-2">{detail.values.map(({key,label,value})=><div key={key} className="rounded-lg bg-slate-950 p-3 min-w-0"><dt className="text-xs text-slate-400">{label} ({key})</dt><dd className="text-sm whitespace-pre-wrap break-all max-h-72 overflow-auto">{asText(value)}</dd></div>)}</dl>}
    {payload.type==='vulnerability'&&<p className="text-sm">CVE: {detail.cves.length?detail.cves.join(', '):'Belirtilmemiş'} · CVSS: doğrulanmış kaynak entegrasyonu yok.</p>}
    <h3 className="font-medium">STIX referansları ({detail.references.length})</h3>
    <p className="text-xs text-slate-400">Yalnızca bu payload içinde yer alan referans kimlikleri; hedef nesnenin mevcut veya erişilebilir olduğunu göstermez. İlişki çözümleme Aşama 7'de.</p>
    {detail.references.length>0&&<ul className="text-xs space-y-1 max-h-64 overflow-auto break-all">{detail.references.map((r,i)=><li key={i}>{r.key}: {r.id}</li>)}</ul>}
    <h3 className="font-medium">Dış referanslar ({detail.external.length})</h3>
    {detail.external.length>0&&<div className="space-y-2 max-h-64 overflow-auto">{detail.external.map((r,i)=><pre key={i} className="rounded bg-slate-950 p-2 text-xs whitespace-pre-wrap break-all">{JSON.stringify(r,null,2)}</pre>)}</div>}
    <p className="text-xs text-slate-400">URL ve teknik değerler düz metindir; otomatik bağlantı veya dış sorgu yapılmaz.</p>
  </div>;
}

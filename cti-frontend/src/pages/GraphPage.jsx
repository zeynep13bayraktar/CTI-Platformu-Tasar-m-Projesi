import { useState } from 'react';
import { demoObjects,typeLabels } from '../data/objectDemo.js';
import { buildGraph,neighborhood } from '../data/graphQueries.js';
import ObjectDetail from '../components/ObjectDetail.jsx';
const graph=buildGraph(demoObjects);
const choices=[...graph.nodes].sort((a,b)=>a.display_name.localeCompare(b.display_name,'tr'));
const initial=choices.find(r=>r.display_name==='Demo Kuzey aktörü')?.stix_id??choices[0]?.stix_id;
const colors={'threat-actor':'#fb7185',campaign:'#fbbf24','intrusion-set':'#c084fc',malware:'#a78bfa',indicator:'#22d3ee','attack-pattern':'#34d399',report:'#60a5fa',note:'#60a5fa'};
const field='w-full rounded-lg border border-slate-700 bg-slate-950 p-2 text-sm text-slate-100';
export default function GraphPage(){
  const [root,setRoot]=useState(initial),[depth,setDepth]=useState(1),[mode,setMode]=useState('both'),[selected,setSelected]=useState(initial),[detail,setDetail]=useState(false);
  const view=neighborhood(graph,root,depth,mode);
  const active=view.nodes.find(r=>r.stix_id===selected)??view.nodes[0];
  const positions=new Map();
  for(let level=0;level<=depth;level++){
    const group=view.nodes.filter(r=>view.levels.get(r.stix_id)===level);
    group.forEach((r,i)=>{const angle=2*Math.PI*i/Math.max(group.length,1)-Math.PI/2; positions.set(r.stix_id,{x:360+level*100*Math.cos(angle),y:360+level*100*Math.sin(angle),number:view.nodes.indexOf(r)+1});});
  }
  const choose=id=>{setSelected(id);setDetail(false);};
  const center=id=>{setRoot(id);choose(id);};
  return <div className="space-y-4">
    <section className="rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-4">
      <h2 className="font-semibold text-lg">Bilgi grafiği · Demo katalog</h2>
      <p className="text-sm text-slate-400">Güncel nesne sürümlerinden oluşturulan yerel bağlantı ağı. Kesik çizgi nesne referansıdır; düz çizgi STIX ilişki nesnesidir. Oklar kayıt yönünü gösterir; keşif her iki yönde ilerler.</p>
      <div className="grid gap-3 md:grid-cols-3">
        <label className="text-xs text-slate-300">Merkez nesne<select className={field} value={root} onChange={e=>center(e.target.value)}>{choices.map(r=><option key={r.stix_id} value={r.stix_id}>{r.display_name} · {typeLabels[r.object_type]??r.object_type}</option>)}</select></label>
        <label className="text-xs text-slate-300">Keşif derinliği<select className={field} value={depth} onChange={e=>{setDepth(Number(e.target.value));setDetail(false);}}>{[1,2,3].map(n=><option key={n} value={n}>{n} adım</option>)}</select></label>
        <label className="text-xs text-slate-300">Bağlantı türü<select className={field} value={mode} onChange={e=>{setMode(e.target.value);setDetail(false);}}><option value="both">Tümü</option><option value="relationship">STIX ilişkileri</option><option value="reference">Nesne referansları</option></select></label>
      </div>
      <div className="grid grid-cols-3 gap-2">{[['Görünen düğüm',view.nodes.length],['STIX ilişkisi',view.edges.filter(e=>e.kind==='relationship').length],['Nesne referansı',view.edges.filter(e=>e.kind==='reference').length]].map(([label,n])=><div key={label} className="rounded-lg bg-slate-950 p-3"><p className="text-xs text-slate-400">{label}</p><p className="text-xl text-cyan-300">{n}</p></div>)}</div>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div className="min-w-0 rounded-lg bg-slate-950 border border-slate-800 overflow-auto">
          <svg viewBox="0 0 720 720" className="w-full min-w-[420px] max-h-[680px]" aria-label="Seçilebilir ilişki ağı">
            <defs><marker id="relArrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0 L8 4 L0 8 Z" fill="#94a3b8"/></marker><marker id="refArrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0 L8 4 L0 8 Z" fill="#22d3ee"/></marker></defs>
            {Array.from({length:depth},(_,i)=><circle key={i} cx="360" cy="360" r={(i+1)*100} fill="none" stroke="#1e293b" strokeDasharray="4 6"/>)}
            {view.edges.map(e=>{const a=positions.get(e.from),b=positions.get(e.to);const d=Math.hypot(b.x-a.x,b.y-a.y);const ref=e.kind==='reference';const stroke=ref?'#22d3ee':'#94a3b8';return d<1?<path key={e.id} d={`M${a.x-10} ${a.y-14} C${a.x-45} ${a.y-65},${a.x+45} ${a.y-65},${a.x+10} ${a.y-14}`} fill="none" stroke={stroke} strokeDasharray={ref?'5 4':undefined} markerEnd={`url(#${ref?'refArrow':'relArrow'})`}><title>{e.label}</title></path>:<line key={e.id} x1={a.x+(b.x-a.x)*17/d} y1={a.y+(b.y-a.y)*17/d} x2={b.x-(b.x-a.x)*22/d} y2={b.y-(b.y-a.y)*22/d} stroke={stroke} strokeWidth="1.6" strokeDasharray={ref?'5 4':undefined} markerEnd={`url(#${ref?'refArrow':'relArrow'})`}><title>{e.label}</title></line>;})}
            {view.nodes.map(r=>{const p=positions.get(r.stix_id);const color=colors[r.object_type]??'#94a3b8';return <g key={r.stix_id} role="button" tabIndex={0} aria-label={r.display_name} aria-pressed={active?.stix_id===r.stix_id} onClick={()=>choose(r.stix_id)} onKeyDown={e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();choose(r.stix_id);}}} className="cursor-pointer"><title>{r.display_name}</title><circle cx={p.x} cy={p.y} r="17" fill="#0f172a" stroke={color} strokeWidth={active?.stix_id===r.stix_id?4:2}/><text x={p.x} y={p.y+4} textAnchor="middle" fontSize="12" fill="#f1f5f9">{p.number}</text></g>;})}
          </svg>
          {view.edges.length===0&&<p className="p-3 text-sm text-slate-400">Seçili kapsamda bağlantı bulunamadı.</p>}
        </div>
        <div className="min-w-0 space-y-2"><h3 className="text-sm font-semibold">Düğüm listesi</h3><div className="max-h-72 overflow-y-auto space-y-1">{view.nodes.map((r,i)=><button key={r.stix_id} type="button" aria-pressed={active?.stix_id===r.stix_id} onClick={()=>choose(r.stix_id)} className={`w-full rounded border p-2 text-left text-sm break-words ${active?.stix_id===r.stix_id?'border-cyan-500 bg-cyan-500/10':'border-slate-800 hover:bg-slate-800'}`}><span className="text-cyan-300">{i+1}.</span> {r.display_name}<span className="block text-xs text-slate-400">{typeLabels[r.object_type]??r.object_type} · {view.levels.get(r.stix_id)} adım</span></button>)}</div>
        {active&&<div className="rounded-lg border border-slate-700 p-3 space-y-2"><h3 className="text-sm font-medium break-words">{active.display_name}</h3><button type="button" className="w-full rounded bg-cyan-500/15 text-cyan-300 p-2 text-sm" onClick={()=>center(active.stix_id)}>Merkeze al</button><button type="button" className="w-full rounded border border-slate-700 p-2 text-sm" onClick={()=>setDetail(true)}>Nesneyi incele</button></div>}</div>
      </div>
      <h3 className="text-sm font-semibold">Görünen bağlantılar</h3><div className="max-h-72 overflow-y-auto space-y-2">{view.edges.map(e=><div key={e.id} className="rounded border border-slate-800 p-2 text-sm break-words">{graph.byId.get(e.from).display_name} <span className={e.kind==='reference'?'text-cyan-300':'text-slate-300'}>→ {e.label} →</span> {graph.byId.get(e.to).display_name}<span className="block text-xs text-slate-400">{e.kind==='reference'?'Nesne referansı':'STIX ilişkisi'}</span></div>)}</div>
    </section>
    {detail&&active&&<ObjectDetail key={active.version_id} row={active} rows={demoObjects} onClose={()=>setDetail(false)}/>}
  </div>;
}

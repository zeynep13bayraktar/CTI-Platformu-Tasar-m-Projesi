import {useId,useRef,useState} from 'react';
import {graphType,layoutGraph,labelLines,shortenGraphText,zoomValue} from '../data/liveGraphLayout.js';
const button='rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 hover:border-cyan-500 disabled:opacity-40';
function Symbol({type,color,fallback}){
 const paths={
  'attack-pattern':'M0 -9 A9 9 0 1 0 0 9 A9 9 0 1 0 0 -9 M0 -4 A4 4 0 1 0 0 4 A4 4 0 1 0 0 -4 M0 -12 V-7 M0 7 V12 M-12 0 H-7 M7 0 H12',
  'intrusion-set':'M-10 8 L0 -9 L10 8 Z M0 -9 V3 M-10 8 L0 3 L10 8',
  'campaign':'M-7 10 V-10 H9 L4 -4 L9 2 H-7',
  'malware':'M-6 -7 H6 V6 Q0 12 -6 6 Z M-3 -7 V-11 M3 -7 V-11 M-6 -3 H-11 M6 -3 H11 M-6 3 H-11 M6 3 H11 M0 -6 V8',
  'tool':'M-9 9 L3 -3 M3 -3 Q-1 -10 6 -11 L4 -5 L8 -1 L12 -6 Q13 2 6 3 L-6 12 Z',
  'identity':'M0 -10 A5 5 0 1 0 0 0 A5 5 0 1 0 0 -10 M-10 10 Q-10 1 0 1 Q10 1 10 10',
  'threat-actor':'M0 -11 L11 9 H-11 Z M0 -4 V3 M0 6 V7',
  'indicator':'M-10 0 L0 -10 L10 0 L0 10 Z M0 -5 V2 M0 5 V6',
 };
 return Object.hasOwn(paths,type)?<path d={paths[type]} fill="none" stroke={color} strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" pointerEvents="none"/>:<text textAnchor="middle" y="5" fontSize="14" fontWeight="bold" fill={color}>{fallback}</text>;
}
function Node({item,central=false,selected,active,onSelect,onHover}){
 const {node,x,y,r}=item,[type,color,glyph]=graphType(node.object_type),name=node.name||node.stix_id;
 return <g transform={`translate(${x} ${y})`} role="button" tabIndex={0} aria-label={`${name} · ${type} — JSON detayını aç`} aria-pressed={selected} className="cursor-pointer outline-none" onPointerEnter={()=>onHover(item.key)} onPointerLeave={()=>onHover(null)} onFocus={()=>onHover(item.key)} onBlur={()=>onHover(null)} onClick={()=>onSelect(node)} onKeyDown={e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();onSelect(node);}}}>
  <title>{`${name} · ${type}`}</title>
  {(central||active||selected)&&<circle r={r+7} fill="none" stroke={color} strokeWidth="1.4" opacity=".5"/>}
  <circle r={r} fill={color} fillOpacity={central ? .21 : .13} stroke={selected?'#f8fafc':color} strokeWidth={central||selected?2.5:1.6}/>
  <g transform={central?'scale(1.65)':undefined}><Symbol type={node.object_type} color={color} fallback={glyph}/></g>
  {labelLines(name,central?23:18).map((line,i)=><text key={i} x="0" y={r+17+i*13} textAnchor="middle" fontSize={central?14:11.5} fontWeight={central?650:500} fill="#e2e8f0" stroke="#0a1220" strokeWidth="3" paintOrder="stroke" pointerEvents="none">{line}</text>)}
 </g>;
}
export default function LiveRelationshipGraph({graph,selected,onSelect}){
 const id=useId(),svg=useRef(null),drag=useRef(null);
 const [zoom,setZoom]=useState(1),[pan,setPan]=useState({x:0,y:0}),[hover,setHover]=useState(null),[edgeHover,setEdgeHover]=useState(null),[showLabels,setShowLabels]=useState(false);
 const {width,height,cx,cy,center,nodes,links}=layoutGraph(graph);
 const out=`${id}-out`,incoming=`${id}-in`,grid=`${id}-grid`;
 const visibleTypes=[...new Set([center,...nodes].map(n=>n.node.object_type))];
 function coords(e){const el=svg.current,m=el?.getScreenCTM();if(!m)return null;const p=el.createSVGPoint();p.x=e.clientX;p.y=e.clientY;return p.matrixTransform(m.inverse());}
 function start(e){if(e.button!==0||drag.current)return;const p=coords(e);if(!p)return;drag.current={id:e.pointerId,x:p.x,y:p.y,pan};svg.current.setPointerCapture(e.pointerId);}
 function move(e){const d=drag.current;if(!d||d.id!==e.pointerId)return;const p=coords(e);if(p)setPan({x:d.pan.x+p.x-d.x,y:d.pan.y+p.y-d.y});}
 function end(e){if(drag.current?.id===e.pointerId)drag.current=null;}
 function reset(){setZoom(1);setPan({x:0,y:0});}
 return <div className="overflow-hidden rounded-xl border border-slate-700 bg-slate-950">
  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
   <div><p className="text-xs font-semibold tracking-widest text-cyan-300">İLİŞKİ AĞI</p><p className="mt-1 text-xs text-slate-400">{nodes.length+1} nesne · {links.length} ilişki{graph.truncated?' · sınırlı görünüm':''}</p></div>
   <div className="flex flex-wrap items-center gap-1.5"><button type="button" className={button} aria-label="Uzaklaştır" disabled={zoom<=.65} onClick={()=>setZoom(v=>zoomValue(v-.2))}>−</button><span className="min-w-12 text-center text-xs tabular-nums text-slate-300">{Math.round(zoom*100)}%</span><button type="button" className={button} aria-label="Yakınlaştır" disabled={zoom>=2.5} onClick={()=>setZoom(v=>zoomValue(v+.2))}>+</button><button type="button" className={button} onClick={reset}>Sığdır</button><button type="button" className={button} aria-pressed={showLabels} onClick={()=>setShowLabels(v=>!v)}>{showLabels?'Etiketleri gizle':'Etiketleri göster'}</button></div>
  </div>
  <svg ref={svg} viewBox={`0 0 ${width} ${height}`} width="100%" style={{display:'block',height:'clamp(430px, 70vh, 820px)',touchAction:'none'}} role="group" aria-label="Yönlü STIX ilişki ağı. Arka planı sürükleyin, düğmeye tıklayarak detay açın." onPointerMove={move} onPointerUp={end} onPointerCancel={end} onLostPointerCapture={end}>
   <defs>
    <pattern id={grid} width="25" height="25" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".65" fill="#334155" opacity=".65"/></pattern>
    {[ [out,'#67e8f9'],[incoming,'#fbbf24'] ].map(([key,color])=><marker key={key} id={key} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0 L10 5 L0 10 Z" fill={color}/></marker>)}
   </defs>
   <rect width={width} height={height} fill="#0a1220" onPointerDown={start} className="cursor-grab"/><rect width={width} height={height} fill={`url(#${grid})`} pointerEvents="none"/>
   <g transform={`translate(${pan.x} ${pan.y}) translate(${cx} ${cy}) scale(${zoom}) translate(${-cx} ${-cy})`}>
    {links.map(l=>{const active=edgeHover===l.edge.stix_id||hover===l.key;const color=l.outgoing?'#67e8f9':'#fbbf24';return <g key={l.edge.stix_id} onPointerEnter={()=>setEdgeHover(l.edge.stix_id)} onPointerLeave={()=>setEdgeHover(null)}><title>{`${l.edge.relationship_type} · ${l.selfLoop?'öz ilişki':l.outgoing?'merkezden komşuya':'komşudan merkeze'}`}</title><path d={l.path} fill="none" stroke={color} strokeWidth={active?2.3:1.25} opacity={active?1:.48} markerEnd={`url(#${l.outgoing?out:incoming})`}/><path d={l.path} fill="none" stroke="transparent" strokeWidth="14"/></g>;})}
    {links.filter(l=>showLabels||hover===l.key||edgeHover===l.edge.stix_id).map(l=><text key={l.edge.stix_id} x={l.labelX} y={l.labelY-5} fontSize="10" fontWeight="500" fill={l.outgoing?'#a5f3fc':'#fde68a'} textAnchor="middle" stroke="#0a1220" strokeWidth="4" paintOrder="stroke" pointerEvents="none">{shortenGraphText(l.edge.relationship_type,22)}</text>)}
    <Node item={center} central selected={selected?.version_id===center.node.version_id} active={hover===center.key} onSelect={onSelect} onHover={setHover}/>
    {nodes.map(n=><Node key={n.key} item={n} selected={selected?.version_id===n.node.version_id} active={hover===n.key} onSelect={onSelect} onHover={setHover}/>)}
   </g>
  </svg>
  <div className="space-y-2 border-t border-slate-800 px-4 py-3 text-xs text-slate-400"><div className="flex flex-wrap gap-x-4 gap-y-2">{visibleTypes.map(t=>{const [name,color]=graphType(t);return <span key={t} className="inline-flex items-center gap-1.5"><span style={{backgroundColor:color}} className="h-2 w-2 rounded-full"/>{name}</span>;})}<span className="text-cyan-300">→ Giden</span><span className="text-amber-300">→ Gelen</span></div><p>Arka planı sürükle · Nesneye tıkla: JSON · Çizginin üzerine gel: ilişki türü. Tam adlar ve merkez değiştirme aşağıdaki listede.</p></div>
 </div>;
}

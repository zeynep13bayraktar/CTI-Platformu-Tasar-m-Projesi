// Tactic colors are categorical, not risk or detection coverage. Static Tailwind
// class strings keep the palette discoverable by the CSS compiler.
const palette = {
  rose: {card:'bg-rose-500/20 border-rose-500/40 text-rose-200 hover:border-rose-400', dot:'bg-rose-400', heading:'text-rose-300'},
  amber: {card:'bg-amber-500/20 border-amber-500/40 text-amber-200 hover:border-amber-400', dot:'bg-amber-400', heading:'text-amber-300'},
  emerald: {card:'bg-emerald-500/20 border-emerald-500/40 text-emerald-200 hover:border-emerald-400', dot:'bg-emerald-400', heading:'text-emerald-300'},
  sky: {card:'bg-sky-500/20 border-sky-500/40 text-sky-200 hover:border-sky-400', dot:'bg-sky-400', heading:'text-sky-300'},
  violet: {card:'bg-violet-500/20 border-violet-500/40 text-violet-200 hover:border-violet-400', dot:'bg-violet-400', heading:'text-violet-300'},
  cyan: {card:'bg-cyan-500/20 border-cyan-500/40 text-cyan-200 hover:border-cyan-400', dot:'bg-cyan-400', heading:'text-cyan-300'},
  fuchsia: {card:'bg-fuchsia-500/20 border-fuchsia-500/40 text-fuchsia-200 hover:border-fuchsia-400', dot:'bg-fuchsia-400', heading:'text-fuchsia-300'},
  lime: {card:'bg-lime-500/20 border-lime-500/40 text-lime-200 hover:border-lime-400', dot:'bg-lime-400', heading:'text-lime-300'},
  orange: {card:'bg-orange-500/20 border-orange-500/40 text-orange-200 hover:border-orange-400', dot:'bg-orange-400', heading:'text-orange-300'},
  teal: {card:'bg-teal-500/20 border-teal-500/40 text-teal-200 hover:border-teal-400', dot:'bg-teal-400', heading:'text-teal-300'},
  indigo: {card:'bg-indigo-500/20 border-indigo-500/40 text-indigo-200 hover:border-indigo-400', dot:'bg-indigo-400', heading:'text-indigo-300'},
  pink: {card:'bg-pink-500/20 border-pink-500/40 text-pink-200 hover:border-pink-400', dot:'bg-pink-400', heading:'text-pink-300'},
  red: {card:'bg-red-500/20 border-red-500/40 text-red-200 hover:border-red-400', dot:'bg-red-400', heading:'text-red-300'},
  blue: {card:'bg-blue-500/20 border-blue-500/40 text-blue-200 hover:border-blue-400', dot:'bg-blue-400', heading:'text-blue-300'},
  yellow: {card:'bg-yellow-500/20 border-yellow-500/40 text-yellow-200 hover:border-yellow-400', dot:'bg-yellow-400', heading:'text-yellow-300'},
  green: {card:'bg-green-500/20 border-green-500/40 text-green-200 hover:border-green-400', dot:'bg-green-400', heading:'text-green-300'},
  slate: {card:'bg-slate-800 border-slate-600 text-slate-200 hover:border-slate-400', dot:'bg-slate-400', heading:'text-slate-300'}
};
const categories = new Map(Object.entries({
  'initial-access':'rose',execution:'amber',persistence:'emerald',reconnaissance:'sky','resource-development':'violet',
  'privilege-escalation':'cyan','defense-evasion':'fuchsia','credential-access':'lime',discovery:'orange','lateral-movement':'teal',
  collection:'indigo','command-and-control':'pink',exfiltration:'blue',impact:'red',
  'evasion':'fuchsia','inhibit-response-function':'yellow','impair-process-control':'green','network-effects':'violet','remote-service-effects':'teal'
}));
export function tacticColors(shortname){return palette[categories.get(shortname)??'slate'];}
const normalize = s => s.normalize('NFKC').toLowerCase().trim();
export function filterLiveMatrix(matrix,query='',tacticId='all'){
  const q=normalize(query);
  const allIds=new Set(matrix.tactics.flatMap(t=>t.techniques.map(a=>a.stix_id)));
  const columns=matrix.tactics.filter(t=>tacticId==='all'||t.stix_id===tacticId).map(t=>({...t,techniques:t.techniques.filter(a=>!q||normalize([a.name,a.external_id,a.stix_id].join(' ')).includes(q))}));
  const visibleIds=new Set(columns.flatMap(t=>t.techniques.map(a=>a.stix_id)));
  return {columns,total:allIds.size,filtered:visibleIds.size,matches:columns.reduce((sum,t)=>sum+t.techniques.length,0)};
}

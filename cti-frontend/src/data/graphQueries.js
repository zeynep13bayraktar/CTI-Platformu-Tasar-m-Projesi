import { latestVersions } from './objectQueries.js';

// Only resolved, currently visible demo objects participate in the graph.
// Integration must enforce access on edges and both endpoints on the server.
export function buildGraph(rows) {
  const latest=latestVersions(rows);
  const nodes=latest.filter(r=>r.object_type!=='relationship');
  const byId=new Map(nodes.map(r=>[r.stix_id,r]));
  const edges=[];
  for (const row of latest) {
    const p=row.payload;
    if(row.object_type==='relationship' && byId.has(p.source_ref) && byId.has(p.target_ref)) edges.push({id:row.stix_id,from:p.source_ref,to:p.target_ref,label:p.relationship_type,kind:'relationship'});
    if(byId.has(row.stix_id)) for(const ref of new Set(p.object_refs??[])) if(byId.has(ref)) edges.push({id:`${row.stix_id}:${ref}`,from:row.stix_id,to:ref,label:'object_refs',kind:'reference'});
  }
  return {nodes,byId,edges};
}
export function neighborhood(graph,root,depth=1,mode='both') {
  if(!graph.byId.has(root)) return {nodes:[],edges:[],levels:new Map()};
  const eligible=graph.edges.filter(e=>mode==='both'||mode===e.kind);
  const levels=new Map([[root,0]]);let frontier=[root];
  for(let level=1;level<=depth;level++){
    const next=[];
    for(const id of frontier) for(const e of eligible){
      const other=e.from===id?e.to:e.to===id?e.from:null;
      if(other&&!levels.has(other)){levels.set(other,level);next.push(other);}
    }
    frontier=next;
  }
  return {nodes:[...levels.keys()].map(id=>graph.byId.get(id)),edges:eligible.filter(e=>levels.has(e.from)&&levels.has(e.to)),levels};
}
export const tactics=[{id:'initial-access',label:'Initial Access · İlk erişim'},{id:'execution',label:'Execution · Yürütme'},{id:'persistence',label:'Persistence · Kalıcılık'}];
export const attackIds=row=>(row.payload.external_references??[]).filter(r=>r.source_name==='mitre-attack').map(r=>r.external_id).filter(Boolean);
export const attackPhases=row=>[...new Set((row.payload.kill_chain_phases??[]).filter(p=>p.kill_chain_name==='mitre-attack').map(p=>p.phase_name))];
export function matrixTechniques(rows,query='',tactic='all'){
  const q=query.trim().toLocaleLowerCase('tr-TR');
  return latestVersions(rows).filter(r=>r.object_type==='attack-pattern'&&(tactic==='all'||attackPhases(r).includes(tactic))&&(!q||[r.display_name,...attackIds(r),...attackPhases(r)].join(' ').toLocaleLowerCase('tr-TR').includes(q)));
}

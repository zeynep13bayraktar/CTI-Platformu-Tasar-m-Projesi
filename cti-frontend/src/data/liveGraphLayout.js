// Deterministic radial one-hop layout. Uses only the validated graph response.
export const GRAPH_TYPES = {
  'attack-pattern': ['Teknik', '#60a5fa', 'T'],
  'intrusion-set': ['Saldırı grubu', '#c084fc', 'G'],
  'threat-actor': ['Tehdit aktörü', '#f472b6', 'A'],
  'campaign': ['Kampanya', '#fbbf24', 'K'],
  'malware': ['Zararlı yazılım', '#fb7185', 'M'],
  'tool': ['Araç', '#2dd4bf', 'U'],
  'identity': ['Kimlik', '#a3e635', 'I'],
  'indicator': ['Gösterge', '#fb923c', '!'],
  'relationship': ['İlişki', '#94a3b8', 'R'],
  'course-of-action': ['Önlem', '#34d399', 'C'],
  'vulnerability': ['Zafiyet', '#f87171', 'V'],
};
export function graphType(type) {
  return Object.hasOwn(GRAPH_TYPES,type)?GRAPH_TYPES[type]:[type||'Nesne','#94a3b8','?'];
}
export function shortenGraphText(value, limit) {
  const chars=Array.from(String(value));
  return chars.length>limit?chars.slice(0,limit-1).join('')+'…':chars.join('');
}
export function labelLines(value, limit=18) {
  const chars=Array.from(String(value));
  if(chars.length<=limit)return [chars.join('')];
  let cut=chars.slice(0,limit+1).lastIndexOf(' ');
  if(cut<Math.floor(limit/2))cut=limit;
  return [chars.slice(0,cut).join('').trim(),shortenGraphText(chars.slice(cut).join('').trim(),limit)];
}
export function zoomValue(value){return Math.max(.65,Math.min(2.5,value));}
const point=(x,y)=>({x,y});
const pstr=p=>`${p.x.toFixed(3)} ${p.y.toFixed(3)}`;
export function layoutGraph(graph) {
  const groups=new Map();
  const centerId=graph.center.stix_id;
  for(const edge of graph.edges){
    const id=edge.neighbor.stix_id;
    if(!groups.has(id))groups.set(id,[]);
    groups.get(id).push(edge);
  }
  const outer=[...groups.entries()].filter(([id])=>id!==centerId);
  // Extra room for long labels at higher degree; no random placement.
  const n=outer.length, rx=Math.max(255,n*24), ry=Math.max(185,n*17);
  const width=2*rx+224,height=2*ry+190,cx=width/2,cy=height/2;
  const center={node:graph.center,x:cx,y:cy,r:39,key:centerId};
  const nodes=outer.map(([key,edges],i)=>{
    const a=-Math.PI/2+i*2*Math.PI/Math.max(1,n);
    return {key,node:edges[0].neighbor,x:cx+rx*Math.cos(a),y:cy+ry*Math.sin(a),r:23};
  });
  const positions=new Map(nodes.map(node=>[node.key,node]));
  const links=[];
  for(const [key,edges] of groups){
    for(const [i,edge] of edges.entries()){
      const outgoing=edge.source_ref===centerId;
      if(key===centerId){
        const spread=18+i*88/Math.max(1,edges.length-1);
        const start=point(cx-25,cy-30),end=point(cx+25,cy-30);
        links.push({edge,key,outgoing,selfLoop:true,path:`M ${pstr(start)} C ${pstr(point(cx-65-spread,cy-100-spread))}, ${pstr(point(cx+65+spread,cy-100-spread))}, ${pstr(end)}`,labelX:cx,labelY:cy-86-spread*.75});
        continue;
      }
      const neighbor=positions.get(key),dx=neighbor.x-cx,dy=neighbor.y-cy,len=Math.hypot(dx,dy),ux=dx/len,uy=dy/len;
      // Parallel relationships get distinct curve offsets and boundary anchors.
      const offset=(i-(edges.length-1)/2)*17;
      const angle=Math.max(-.62,Math.min(.62,offset/95));
      const cos=Math.cos(angle),sin=Math.sin(angle);
      const a=point(cx+(center.r+3)*(ux*cos-uy*sin),cy+(center.r+3)*(uy*cos+ux*sin));
      const b=point(neighbor.x-(neighbor.r+4)*(ux*cos+uy*sin),neighbor.y-(neighbor.r+4)*(uy*cos-ux*sin));
      const control=point((cx+neighbor.x)/2-uy*offset,(cy+neighbor.y)/2+ux*offset);
      const start=outgoing?a:b,end=outgoing?b:a;
      links.push({edge,key,outgoing,selfLoop:false,path:`M ${pstr(start)} Q ${pstr(control)} ${pstr(end)}`,labelX:(a.x+b.x+2*control.x)/4,labelY:(a.y+b.y+2*control.y)/4});
    }
  }
  return {width,height,cx,cy,center,nodes,links};
}

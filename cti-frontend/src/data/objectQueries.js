import { typeLabels } from './objectDemo.js';
import { matchesSearch } from './searchText.js';
// Saf fonksiyonlar; daha sonra sunucu tarafı filtreleme ile değiştirilebilir.
export function latestVersions(rows) {
  const result = new Map();
  for (const row of rows) {
    const old = result.get(row.stix_id);
    const rank = x => x.payload.modified ?? x.ingested_at;
    if (!old || rank(row) > rank(old) || (rank(row) === rank(old) && row.version_id > old.version_id)) result.set(row.stix_id,row);
  }
  return [...result.values()];
}
export const defaultFilters = {query:'',type:'',source:'',from:'',to:'',scope:'latest',sort:'newest'};
export function filterObjects(rows, filters) {
  const f = {...defaultFilters,...filters};
  const query = f.query.trim();
  const base = f.scope==='all' ? rows : latestVersions(rows);
  return base.filter(row => (!f.type || row.object_type===f.type) && (!f.source || row.sources.includes(f.source)) && (!f.from || row.ingested_at.slice(0,10)>=f.from) && (!f.to || row.ingested_at.slice(0,10)<=f.to) && (!query || matchesSearch(query,[row.display_name,row.stix_id,row.version_id,row.object_type,typeLabels[row.object_type],JSON.stringify(row.payload),...row.sources])))
    .sort((a,b)=>f.sort==='name' ? a.display_name.localeCompare(b.display_name,'tr') || a.version_id-b.version_id : (f.sort==='oldest' ? 1 : -1)*(a.ingested_at.localeCompare(b.ingested_at) || a.version_id-b.version_id));
}
export function relatedObjects(rows, row) {
  return latestVersions(rows).filter(x=>x.object_type==='relationship' && (x.payload.source_ref===row.stix_id || x.payload.target_ref===row.stix_id));
}
export const versionsOf = (rows,row) => rows.filter(x=>x.stix_id===row.stix_id).sort((a,b)=>(b.payload.modified??b.ingested_at).localeCompare(a.payload.modified??a.ingested_at)||b.version_id-a.version_id);
export function pageOf(rows, requested, size=5) {
  const pages=Math.max(1,Math.ceil(rows.length/size));
  const page=Math.max(1,Math.min(pages,requested));
  return {page,pages,items:rows.slice((page-1)*size,page*size)};
}

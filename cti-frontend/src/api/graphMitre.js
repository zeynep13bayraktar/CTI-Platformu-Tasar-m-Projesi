import {apiRequest,ApiError} from './client.js';
const fail=()=>{throw new ApiError('unexpected-response');};
const str=x=>typeof x==='string';
const id=x=>Number.isSafeInteger(x)&&x>0;
const tokenOK=t=>str(t)&&/^[A-Za-z0-9_-]{43}$/.test(t);
function node(x){if(!x||!id(x.version_id)||!str(x.stix_id)||!x.stix_id||!str(x.object_type)||!str(x.name))fail();return {version_id:x.version_id,stix_id:x.stix_id,object_type:x.object_type,name:x.name};}
export async function loadGraph(token,versionId,limit=20,options={}){
 if(!tokenOK(token)||!id(versionId)||!Number.isInteger(limit)||limit<1||limit>30)throw new ApiError('invalid-stix-input');
 const d=await apiRequest(`/stix/graph/${versionId}?limit=${limit}`,{...options,method:'GET',token});
 const center=node(d?.center); if(center.version_id!==versionId||!Array.isArray(d.edges)||d.edges.length>limit||typeof d.truncated!=='boolean')fail();
 const seen=new Set(); const edges=d.edges.map(e=>{const n=node(e?.neighbor);if(!id(e.version_id)||!str(e.stix_id)||seen.has(e.stix_id)||!str(e.relationship_type)||!((e.source_ref===center.stix_id&&e.target_ref===n.stix_id)||(e.target_ref===center.stix_id&&e.source_ref===n.stix_id)))fail();seen.add(e.stix_id);return {version_id:e.version_id,stix_id:e.stix_id,relationship_type:e.relationship_type,source_ref:e.source_ref,target_ref:e.target_ref,neighbor:n};});
 return {center,edges,truncated:d.truncated};
}
export async function loadMitre(token,options={}){
 if(!tokenOK(token))throw new ApiError('invalid-stix-input');
 const d=await apiRequest('/stix/mitre',{...options,method:'GET',token});
 if(!d||!Array.isArray(d.matrices)||typeof d.limit_exceeded!=='boolean'||(d.limit_exceeded&&d.matrices.length))fail();
 const matrices=d.matrices.map(m=>{const n=node(m);if(n.object_type!=='x-mitre-matrix'||!Array.isArray(m.domains)||!m.domains.every(str)||!Array.isArray(m.tactics))fail();return {...n,domains:m.domains,tactics:m.tactics.map(t=>{const tn=node(t);if(tn.object_type!=='x-mitre-tactic'||!str(t.shortname)||!Array.isArray(t.techniques))fail();return {...tn,shortname:t.shortname,techniques:t.techniques.map(a=>{const an=node(a);if(an.object_type!=='attack-pattern'||!str(a.external_id)||typeof a.subtechnique!=='boolean')fail();return {...an,external_id:a.external_id,subtechnique:a.subtechnique};})};})};});
 return {matrices,limit_exceeded:d.limit_exceeded};
}

import {apiRequest,ApiError} from './client.js';
const limits={sources:100,runs:200,documents:200};
const fields={sources:['id','name','source_type','enabled','fetch_interval_minutes','redistribution_allowed','created_at','last_status'],runs:['id','source_id','source_name','started_at','finished_at','status','fetched_count','processed_count'],documents:['id','source_id','source_name','run_id','published_at','fetched_at']};
const statuses=['pending','running','completed','partial','failed'];
const shape=(x,keys)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const count=x=>Number.isSafeInteger(x)&&x>=0;
const id=x=>count(x)&&x>0;
const str=x=>typeof x==='string'&&!!x.trim();
const time=x=>typeof x==='string'&&/T.*(?:Z|[+-]\d{2}:\d{2})$/.test(x)&&Number.isFinite(Date.parse(x));
const fail=()=>{throw new ApiError('unexpected-response');};
export function validateSourceMetadata(d){
 if(!shape(d,['totals',...Object.keys(limits)]))fail();const t=d.totals;
 if(!shape(t,['sources','enabled','runs','completed','running','partial_failed','documents'])||!Object.values(t).every(count)||t.enabled>t.sources||t.completed+t.running+t.partial_failed>t.runs||(!t.sources&&(t.runs||t.documents)))fail();
 for(const [k,limit] of Object.entries(limits)){
  if(!Array.isArray(d[k])||d[k].length!==Math.min(t[k],limit))fail();const seen=new Set();
  for(const x of d[k]){if(!shape(x,fields[k])||!id(x.id)||seen.has(x.id))fail();seen.add(x.id);
   if(k==='sources'){if(!str(x.name)||!str(x.source_type)||typeof x.enabled!=='boolean'||typeof x.redistribution_allowed!=='boolean'||!(x.fetch_interval_minutes===null||id(x.fetch_interval_minutes))||!time(x.created_at)||!(x.last_status===null||statuses.includes(x.last_status)))fail();}
   else{if(!id(x.source_id)||!str(x.source_name))fail();
    if(k==='runs'&&(!statuses.includes(x.status)||!time(x.started_at)||!(x.finished_at===null||time(x.finished_at))||!count(x.fetched_count)||!count(x.processed_count)))fail();
    if(k==='documents'&&(!time(x.fetched_at)||!(x.published_at===null||time(x.published_at))||!(x.run_id===null||id(x.run_id))))fail();}
  }
 }
 return d;
}
export async function loadSourceMetadata(token,options={}){if(typeof token!=='string'||! /^[A-Za-z0-9_-]{43}$/.test(token))throw new ApiError('invalid-stix-input');return validateSourceMetadata(await apiRequest('/data/sources',{...options,method:'GET',token}));}
export function sourceMessage(error){if(error?.status===401)return 'Oturum geçersiz. Yeniden giriş yapın.';if(error?.status===403)return 'Kaynak erişim izni yok.';if(error?.kind==='timeout')return 'Kaynak sorgusu zaman aşımına uğradı.';if(error?.kind==='network'||error?.status>=500)return 'Kaynak hizmeti kullanılamıyor.';return 'API beklenen kaynak yanıtını vermedi.';}

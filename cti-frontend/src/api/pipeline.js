import {apiRequest,ApiError} from './client.js';
export const candidateKeys=['queued','validated','imported','duplicate','conflict','rejected','failed'];
export const conflictKeys=['open','reviewing','resolved','rejected'];
const events=Object.entries({collect:['queued','already_queued'],validate:['claimed','reclaimed','renewed','exhausted','validated','rejected'],import:['claimed','reclaimed','renewed','exhausted','imported','duplicate','conflict']}).flatMap(([s,es])=>es.map(e=>`${s}:${e}`));
const fields={candidate_status:candidateKeys,conflict_status:conflictKeys,service_events:events,leases:['active','expired']};
const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const fail=()=>{throw new ApiError('unexpected-response');};
export function validatePipeline(d){
 if(!object(d)||Object.keys(d).length!==4||!Object.keys(fields).every(k=>Object.hasOwn(d,k)))fail();
 for(const [k,allowed] of Object.entries(fields)){
  const v=d[k];if(!object(v)||(k==='leases'&&Object.keys(v).length!==2)||!Object.entries(v).every(([key,n])=>allowed.includes(key)&&Number.isSafeInteger(n)&&n>=0)||!Number.isSafeInteger(Object.values(v).reduce((a,b)=>a+b,0)))fail();
 }
 return d;
}
export async function loadPipeline(token,options={}){if(typeof token!=='string'||! /^[A-Za-z0-9_-]{43}$/.test(token))throw new ApiError('invalid-stix-input');return validatePipeline(await apiRequest('/data/pipeline',{...options,method:'GET',token}));}
export function pipelineMessage(error){if(error?.status===403)return 'Süreli işlem hattı okuma izni yok veya sona erdi.';if(error?.status===401)return 'Oturum geçersiz.';return 'İşlem hattı hizmeti kullanılamıyor. Yeniden deneyin.';}

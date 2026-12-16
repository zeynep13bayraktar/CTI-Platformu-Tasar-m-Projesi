import {apiRequest,ApiError} from './client.js';
export const sharingKeys=['policies','private','organization','shared','public','redistribution_allowed','embargoed','object_grants','read_grants_in_window','redistribution_grants_in_window','collection_permissions'];
export const approvalKeys=['decisions','pending','approved','denied','revoked','approved_in_window'];
const shape=(x,keys)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const count=n=>Number.isSafeInteger(n)&&n>=0;
const fail=()=>{throw new ApiError('unexpected-response');};
export function validateGovernance(d,org){
 if(!shape(d,['organization_id','sharing','approvals'])||!count(d.organization_id)||d.organization_id===0||d.organization_id!==org)fail();
 const {sharing:s,approvals:a}=d;
 if(s===null&&a===null)fail();
 if(s!==null){if(!shape(s,sharingKeys)||!Object.values(s).every(count)||s.private+s.organization+s.shared+s.public!==s.policies||Math.max(s.redistribution_allowed,s.embargoed)>s.policies||s.redistribution_grants_in_window>s.read_grants_in_window||s.read_grants_in_window>s.object_grants)fail();}
 if(a!==null){if(!shape(a,approvalKeys)||!Object.values(a).every(count)||a.pending+a.approved+a.denied+a.revoked!==a.decisions||a.approved_in_window>a.approved)fail();}
 return d;
}
export async function loadGovernance(token,org,options={}){if(typeof token!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(token)||!count(org)||!org)fail();return validateGovernance(await apiRequest('/data/sharing/summary',{...options,method:'GET',token}),org);}
export function governanceMessage(e){if(e?.status===401)return 'Oturum geçersiz. Yeniden giriş yapın.';if(e?.status===403)return 'Güncel paylaşım yönetimi izni yok.';if(e?.kind==='network'||e?.kind==='timeout'||e?.status>=500)return 'Paylaşım özeti hizmeti kullanılamıyor.';return 'API beklenen paylaşım yanıtını vermedi.';}

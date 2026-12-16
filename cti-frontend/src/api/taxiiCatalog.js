import {apiRequest,ApiError} from './client.js';
const shape=(x,keys)=>x!==null&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const count=x=>Number.isSafeInteger(x)&&x>=0;
const id=x=>count(x)&&x>0;
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x);
const text=x=>typeof x==='string'&&!!x.trim();
const stamp=x=>typeof x==='string'&&/T.*(?:Z|[+-]\d{2}:\d{2})$/.test(x)&&Number.isFinite(Date.parse(x));
const fail=()=>{throw new ApiError('unexpected-response');};
export function validateCatalog(d){
 if(!shape(d,['totals','collections','memberships'])||!shape(d.totals,['collections','memberships'])||!Object.values(d.totals).every(count))fail();
 const {totals:t,collections:c,memberships:m}=d;
 if((!t.collections&&t.memberships)||!Array.isArray(c)||!Array.isArray(m)||c.length!==Math.min(t.collections,100)||m.length!==Math.min(t.memberships,200))fail();
 const map=new Map();let sum=0;
 for(const r of c){if(!shape(r,['id','title','owner_organization_id','created_at','visible_memberships'])||!uuid(r.id)||!text(r.title)||!id(r.owner_organization_id)||!stamp(r.created_at)||!count(r.visible_memberships)||map.has(r.id))fail();map.set(r.id,r.title);sum+=r.visible_memberships;}
 if(sum>t.memberships||(c.length===t.collections&&sum!==t.memberships))fail();
 const seen=new Set();for(const r of m){if(!shape(r,['id','collection_id','collection_title','version_id','stix_id','object_type','date_added'])||!id(r.id)||!uuid(r.collection_id)||!text(r.collection_title)||!id(r.version_id)||!text(r.object_type)||typeof r.stix_id!=='string'||!r.stix_id.startsWith(r.object_type+'--')||!uuid(r.stix_id.slice(r.object_type.length+2))||!stamp(r.date_added)||seen.has(r.id))fail();if((map.has(r.collection_id)&&map.get(r.collection_id)!==r.collection_title)||(c.length===t.collections&&!map.has(r.collection_id)))fail();seen.add(r.id);}
 return d;
}
export async function loadCatalog(token,options={}){if(typeof token!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(token))throw new ApiError('invalid-token');return validateCatalog(await apiRequest('/data/taxii/catalog',{...options,method:'GET',token}));}
export function catalogMessage(e){if(e?.status===401)return 'Oturum geçersiz. Yeniden giriş yapın.';if(e?.status===403)return 'Koleksiyon erişim izni yok.';if(e?.kind==='timeout')return 'Koleksiyon sorgusu zaman aşımına uğradı.';if(e?.kind==='network'||e?.status>=500)return 'TAXII katalog hizmeti kullanılamıyor.';return 'API beklenen katalog yanıtını vermedi.';}

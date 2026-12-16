import { apiRequest, ApiError } from './client.js';
const invalid = () => new ApiError('unexpected-response');
const badInput = () => new ApiError('invalid-stix-input');
const validId = n => Number.isSafeInteger(n) && n > 0;
const nonempty = s => typeof s === 'string' && s.length > 0;
const timestamp = s => typeof s === 'string' && /(?:Z|[+-]\d{2}:\d{2})$/i.test(s) && Number.isFinite(Date.parse(s));
const record = x => x !== null && typeof x === 'object' && !Array.isArray(x);
const validToken = t => typeof t === 'string' && /^[A-Za-z0-9_-]{43}$/.test(t);
function checkToken(token) { if (!validToken(token)) throw badInput(); }
function checkLimit(limit) { if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badInput(); }
function metadata(x) {
  if (!record(x) || !validId(x.version_id) || !nonempty(x.stix_id) || !timestamp(x.ingested_at)) throw invalid();
  return { version_id: x.version_id, stix_id: x.stix_id, ingested_at: x.ingested_at };
}
function collection(data, limit, search, oldestFirst) {
  if (!record(data) || !Array.isArray(data.items) || data.count !== data.items.length || data.count > limit || (!search && (data.limit !== limit || data.oldest_first !== oldestFirst))) throw invalid();
  const seen = new Set();
  const items = data.items.map(x => {
    const m = metadata(x);
    if (seen.has(m.version_id)) throw invalid();
    seen.add(m.version_id);
    if (!search) return m;
    if (!nonempty(x.object_type) || (x.name !== null && typeof x.name !== 'string')) throw invalid();
    return {...m, object_type:x.object_type, name:x.name};
  });
  return {count:items.length, items};
}
export async function listStix(token, {limit=50, oldestFirst=false}={}, options={}) {
  checkToken(token); checkLimit(limit);
  if (typeof oldestFirst !== 'boolean') throw badInput();
  const params = new URLSearchParams({limit:String(limit),oldest_first:String(oldestFirst)});
  return collection(await apiRequest(`/stix/versions?${params}`, {...options,method:'GET',token}),limit,false,oldestFirst);
}
export async function searchStix(token, {q='', objectType='', limit=50}={}, options={}) {
  checkToken(token); checkLimit(limit);
  if (typeof q !== 'string' || q.length > 200 || typeof objectType !== 'string' || objectType.length > 100) throw badInput();
  const params = new URLSearchParams({q,object_type:objectType,limit:String(limit)});
  const result = collection(await apiRequest(`/stix/search?${params}`, {...options,method:'GET',token}),limit,true);
  if (objectType && result.items.some(x=>x.object_type!==objectType)) throw invalid();
  return result;
}
export async function readStix(token, expected, options={}) {
  checkToken(token);
  if (!record(expected) || !validId(expected.version_id) || !nonempty(expected.stix_id)) throw badInput();
  const data = await apiRequest(`/stix/versions/${expected.version_id}`, {...options,method:'GET',token});
  const m = metadata(data);
  if (m.version_id!==expected.version_id || m.stix_id!==expected.stix_id || !nonempty(data.object_type) || (expected.object_type && expected.object_type!==data.object_type) || !record(data.payload) || data.payload.id!==m.stix_id || data.payload.type!==data.object_type) throw invalid();
  return {...m,object_type:data.object_type,payload:data.payload};
}
export function stixMessage(error) {
  if (error?.status===401) return 'Oturum artık geçerli değil. Yeniden giriş yapın.';
  if (error?.status===404) return 'Sürüm bulunamadı veya erişilebilir değil.';
  if (error?.status===403) return 'Bu işlem için erişim yok.';
  if (error?.kind==='invalid-stix-input' || error?.status===422) return 'Sorgu parametrelerini kontrol edin.';
  if (error?.kind==='timeout') return 'Sorgu zaman aşımına uğradı. Yeniden deneyin.';
  if (error?.kind==='network' || error?.status>=500) return 'Veri hizmeti kullanılamıyor. API ve PostgreSQL bağlantısını kontrol edin.';
  return 'API beklenen STIX yanıtını vermedi.';
}

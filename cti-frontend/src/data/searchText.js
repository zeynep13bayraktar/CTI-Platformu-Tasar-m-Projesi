// Türkçe ve İngilizce sorgularda büyük/küçük harf ve aksan toleransı.
export const normalizeSearch = value => String(value ?? '')
  .toLocaleLowerCase('tr-TR').normalize('NFD').replace(/\p{M}/gu, '').replace(/ı/g, 'i').trim().replace(/\s+/g, ' ');
export function matchesSearch(query, fields) {
  const q = normalizeSearch(query);
  if (!q) return true;
  const haystack = normalizeSearch(fields.filter(x => x != null).join(' '));
  return q.split(' ').every(token => haystack.includes(token));
}

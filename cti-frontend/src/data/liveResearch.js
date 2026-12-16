// Live research categories: fixed STIX types, no demo records or synthetic scores.
const modes = Object.freeze({
  reports: [['report','İstihbarat raporları'],['note','Analist notları']],
  observations: [['indicator','Göstergeler'],['ipv4-addr','IPv4'],['ipv6-addr','IPv6'],['domain-name','Alan adı'],['url','URL'],['file','Dosya'],['email-addr','E-posta adresi']],
  incidents: [['incident','Olay kayıtları']],
  actors: [['threat-actor','Tehdit aktörleri']],
  campaigns: [['campaign','Kampanyalar'],['intrusion-set','Saldırı grupları (Intrusion Set)']],
  malware: [['malware','Zararlı yazılımlar'],['tool','Araçlar']],
  vulnerabilities: [['vulnerability','Zafiyetler']],
  entities: [['identity','Kimlikler ve kuruluşlar'],['location','Coğrafi konumlar']],
});
export function researchModes(pageId) {
  return Object.hasOwn(modes,pageId) ? modes[pageId].map(([type,label])=>({type,label})) : [];
}
export function isResearchPage(id) { return Object.hasOwn(modes,id); }
const common = [['description','Açıklama'],['created','Oluşturulma'],['modified','Değişiklik'],['confidence','STIX confidence'],['revoked','İptal edilmiş'],['labels','Etiketler']];
const fields = {
  report:[['report_types','Rapor türleri'],['published','Yayın tarihi']],
  note:[['abstract','Özet'],['content','Not içeriği'],['authors','Yazarlar']],
  indicator:[['indicator_types','Gösterge türleri'],['pattern','Tespit deseni'],['pattern_type','Desen dili'],['pattern_version','Desen sürümü'],['valid_from','Geçerli başlangıç'],['valid_until','Geçerli bitiş']],
  incident:[],
  'threat-actor':[['threat_actor_types','Aktör türleri'],['aliases','Takma adlar'],['roles','Roller'],['goals','Hedefler'],['primary_motivation','Birincil motivasyon'],['sophistication','Sofistikasyon'],['first_seen','İlk gözlem'],['last_seen','Son gözlem']],
  campaign:[['aliases','Takma adlar'],['objective','Amaç'],['first_seen','İlk gözlem'],['last_seen','Son gözlem']],
  'intrusion-set':[['aliases','Takma adlar'],['goals','Hedefler'],['resource_level','Kaynak seviyesi'],['primary_motivation','Birincil motivasyon'],['first_seen','İlk gözlem'],['last_seen','Son gözlem']],
  malware:[['malware_types','Zararlı yazılım türleri'],['is_family','Aile'],['aliases','Takma adlar'],['architecture_execution_envs','Mimariler'],['implementation_languages','Diller'],['capabilities','Kabiliyetler'],['first_seen','İlk gözlem'],['last_seen','Son gözlem']],
  tool:[['tool_types','Araç türleri'],['tool_version','Araç sürümü'],['aliases','Takma adlar']],
  vulnerability:[],
  identity:[['identity_class','Kimlik sınıfı'],['roles','Roller'],['sectors','Sektörler'],['contact_information','İletişim bilgisi']],
  location:[['region','Bölge'],['country','Ülke'],['administrative_area','İdari alan'],['city','Şehir'],['latitude','Enlem'],['longitude','Boylam'],['precision','Hassasiyet']],
  file:[['name','Dosya adı'],['size','Boyut (bayt)'],['mime_type','MIME türü'],['hashes','Hash değerleri']],
};
for (const t of ['ipv4-addr','ipv6-addr','domain-name','url','email-addr']) fields[t]=[['value','Gözlemlenen değer']];
const own = (obj,k)=>Object.hasOwn(obj,k);
const record = x => x!==null && typeof x==='object' && !Array.isArray(x);
function present(value) { return value!==undefined && value!==null && value!=='' && !(Array.isArray(value)&&value.length===0); }
// Do not dereference or infer access from raw IDs; every detail comes from readStix.
export function researchDetail(payload) {
  if (!record(payload)||typeof payload.type!=='string'||!own(fields,payload.type)) return null;
  const values = [...fields[payload.type],...common].filter(([k])=>own(payload,k)&&present(payload[k])).map(([key,label])=>({key,label,value:payload[key]}));
  const references = [];
  for(const [key,value] of Object.entries(payload)) {
    if(key.endsWith('_ref') && typeof value==='string' && value) references.push({key,id:value});
    if(key.endsWith('_refs') && Array.isArray(value)) for(const id of value) if(typeof id==='string'&&id) references.push({key,id});
  }
  const external = Array.isArray(payload.external_references) ? payload.external_references.filter(record).map(r=>Object.fromEntries(['source_name','external_id','description','url'].filter(k=>typeof r[k]==='string'&&r[k]).map(k=>[k,r[k]]))).filter(r=>Object.keys(r).length) : [];
  const cves = payload.type==='vulnerability' ? [...new Set(external.filter(r=>typeof r.external_id==='string'&&/^CVE-\d{4}-\d{4,}$/i.test(r.external_id)).map(r=>r.external_id.toUpperCase()))] : [];
  return {values,references,external,cves};
}

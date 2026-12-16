import { navigation } from '../config/navigation.js';
import { matchesSearch, normalizeSearch } from './searchText.js';
// Static module labels only; no demo records or server data.
const aliases = {
  dashboard:'dashboard ana sayfa istatistik kpi', search:'search global arama', reports:'report note rapor analist notu',
  observations:'indicator observable gösterge ip hash domain url gözlem', incidents:'incident olay',
  actors:'threat actor tehdit aktörü', campaigns:'campaign intrusion set saldırı grubu', malware:'malware tool zararlı yazılım araç',
  vulnerabilities:'vulnerability cve cvss zafiyet', mitre:'mitre attack att&ck taktik teknik', entities:'identity location varlık konum kuruluş', graph:'knowledge graph graf ilişki',
  stix:'stix nesne katalog sürüm', sources:'source feed kaynak besleme rss', collection:'collector collection run toplama geçmişi',
  validation:'validator importer ingestion doğrulama aday kuyruk lease rezervasyon', conflicts:'conflict error duplicate çakışma hata',
  taxii:'taxii collection koleksiyon senkronizasyon', 'sharing-policies':'sharing policy grant paylaşım lisans', approvals:'release approval onay yayın',
  users:'user users kullanıcı hesap account', organizations:'organization organisation org tenant kuruluş kurum', groups:'group groups iam grup',
  roles:'role roles permission rbac rol izin yetki', markings:'marking tlp clearance erişim kısıtlama', audit:'audit log logs denetim kayıtları',
  health:'health monitoring servis sağlık sistem', settings:'settings profile profil ayar tercih', ai:'ai yapay zeka asistan'
};
export function findLivePages(query, canNavigate) {
  if (typeof query !== 'string' || query.length > 200 || typeof canNavigate !== 'function') return [];
  const q=normalizeSearch(query);
  if (!q) return [];
  const rank=p=>normalizeSearch(p.label)===q?0:normalizeSearch(p.label).startsWith(q)?1:2;
  return navigation.flatMap(g=>g.items.map(p=>({id:p.id,label:p.label,group:g.label})))
    .filter(p=>canNavigate(p.id)===true && matchesSearch(q,[p.label,p.id,aliases[p.id]]))
    .sort((a,b)=>rank(a)-rank(b));
}

// Demo araması: yalnızca açıkça seçilmiş alanlar. Gerçek yetkilendirme değildir.
import { navigation, pageById } from '../config/navigation.js';
import { matchesSearch, normalizeSearch } from './searchText.js';
import * as iam from './iamDemo.js';
import * as ing from './ingestionDemo.js';
import * as share from './sharingDemo.js';
import * as mon from './monitoringDemo.js';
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
const pages = navigation.flatMap(g=>g.items.map(p=>({...p, group:g.label, aliases:aliases[p.id]??''})));
// No raw JSON indexing of management objects: only safe, intended display fields.
const record = (pageId,key,title,subtitle,fields=[])=>({pageId,key:`${pageId}:${key}`,title,subtitle,fields});
const records = [
  ...iam.users.map(r=>record('users',r.id,r.email,`Kullanıcı #${r.id} · ${iam.label(iam.accountStatus(r))}`,[iam.orgName(r.organization_id)])),
  ...iam.organizations.map(r=>record('organizations',r.id,r.name,`Organizasyon #${r.id} · ${r.is_active?'Etkin':'Devre dışı'}`)),
  ...iam.groups.map(r=>record('groups',r.id,r.name,`Grup #${r.id} · ${iam.orgName(r.organization_id)}`)),
  ...iam.roles.map(r=>record('roles',r.id,r.name,`Rol #${r.id}`,r.codes)),
  ...iam.permissions.map(r=>record('roles',`permission-${r.id}`,r.code,`İzin #${r.id}`,[r.description])),
  ...ing.sources.map(r=>record('sources',r.id,r.name,`Kaynak #${r.id} · ${r.source_type}`,[r.base_url])),
  ...ing.runs.map(r=>record('collection',r.id,`Çalışma #${r.id} · ${ing.sourceName(r.source_id)}`,ing.label(r.status),[r.error_message])),
  ...ing.items.map(r=>record('validation',r.id,`Aday #${r.id}`,ing.label(r.status),[r.stix_id_hint,r.object_type_hint,ing.sourceName(ing.itemSource(r))])),
  ...ing.conflicts.map(r=>record('conflicts',r.id,`Çakışma #${r.id}`,ing.label(r.status),[r.stix_id])),
  ...share.collections.map(r=>record('taxii',r.id,r.title,'TAXII koleksiyonu',[r.id])),
  ...share.roots.map(r=>record('taxii',`root-${r.id}`,r.title,`API kökü #${r.id}`,[r.path])),
  ...share.peers.map(r=>record('taxii',`peer-${r.id}`,r.name,`Uzak TAXII #${r.id}`)),
  ...share.markings.map(r=>record('sharing-policies',r.marking_ref,r.tlp_label??'Statement','Marking paylaşım kuralı',[r.marking_ref])),
  ...iam.clearances.map(r=>record('markings',`${r.user_id}-${r.marking_ref}`,r.label,`Marking erişim izni · ${iam.userName(r.user_id)}`)),
  ...share.decisions.map(r=>record('approvals',r.id,`Karar #${r.id} · ${share.objectName(r.version_id)}`,share.label(r.decision),[share.orgName(r.recipient_organization_id)])),
  ...mon.auditLogs.map(r=>record('audit',r.id,`Denetim #${r.id} · ${r.action}`,`${mon.actorName(r)} · ${mon.statusLabels[r.event_status]}`,[r.target_type,r.target_id,r.request_id,mon.orgLabel(r.organization_id)])),
];
export function searchWorkspace(query) {
  const q=normalizeSearch(query);
  if (!q) return {pages:[],records:[]};
  const rank=p=>normalizeSearch(p.label)===q?0:normalizeSearch(p.label).startsWith(q)?1:matchesSearch(q,[p.label,p.aliases])?2:3;
  return {
    pages:pages.filter(p=>matchesSearch(q,[p.label,p.description,p.id,p.aliases])).sort((a,b)=>rank(a)-rank(b)),
    records:records.filter(r=>matchesSearch(q,[r.title,r.subtitle,...r.fields,pageById[r.pageId].label])),
  };
}

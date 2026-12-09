// Bağımsız, sentetik katalog. Dashboard sayıları veya gerçek VT kayıtları değildir.
export const typeLabels = {
  'threat-actor': 'Tehdit aktörü', 'intrusion-set': 'Saldırı grubu', campaign: 'Kampanya', malware: 'Zararlı yazılım', tool: 'Araç', indicator: 'Gösterge', vulnerability: 'Zafiyet', 'attack-pattern': 'Saldırı tekniği', identity: 'Kimlik', location: 'Konum', report: 'Rapor', note: 'Analist notu', incident: 'Olay', relationship: 'İlişki', 'domain-name': 'Alan adı', 'ipv4-addr': 'IPv4', 'ipv6-addr': 'IPv6', url: 'URL', file: 'Dosya', 'email-addr': 'E-posta adresi',
};
export const sourceLabels = ['Demo OSINT akışı', 'Demo TAXII koleksiyonu', 'Demo ATT&CK paketi', 'Demo CVE beslemesi'];
const id = (type, n) => `${type}--00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const timestamp = day => `2026-12-${String(day).padStart(2,'0')}T10:00:00.000Z`;
function make(n, type, name, day, source, fields={}, revision=1) {
  const stix_id = id(type,n);
  const sco = ['domain-name','ipv4-addr','ipv6-addr','url','file','email-addr'].includes(type);
  const created = timestamp(revision===2 ? 1 : Math.min(day, 2));
  const payload = { type, spec_version:'2.1', id:stix_id, ...(sco ? {} : {created, modified:timestamp(day)}), ...(!sco && !['relationship','note'].includes(type) ? {name, description:`${name}: yalnızca arayüz geliştirmek için oluşturulmuş sentetik kayıt.`} : {}), ...fields };
  return {version_id:n*10+revision, stix_id, object_type:type, ingested_at:timestamp(day), payload, sources:[source], display_name:name};
}
const a=id('threat-actor',1), m=id('malware',2), t=id('attack-pattern',3), i=id('indicator',4), c=id('campaign',5), d=id('domain-name',6);
export const demoObjects = [
  make(1,'threat-actor','Demo Kuzey aktörü',1,sourceLabels[0],{threat_actor_types:['unknown']}),
  make(1,'threat-actor','Demo Kuzey aktörü',8,sourceLabels[0],{threat_actor_types:['unknown'],aliases:['Demo Kuzey'],first_seen:timestamp(1),last_seen:timestamp(8),goals:['Demo istihbarat toplama amacı'],primary_motivation:'organizational-gain',resource_level:'organization',sophistication:'intermediate'},2),
  make(2,'malware','Demo Atlas yazılımı',4,sourceLabels[1],{is_family:true,malware_types:['unknown'],aliases:['Demo Atlas'],architecture_execution_envs:['x86-64'],first_seen:timestamp(2)}),
  make(3,'attack-pattern','Demo betik yürütme tekniği',5,sourceLabels[2],{external_references:[{source_name:'mitre-attack',external_id:'T1059'}],kill_chain_phases:[{kill_chain_name:'mitre-attack',phase_name:'execution'}]}),
  make(4,'indicator','Demo alan adı göstergesi',7,sourceLabels[0],{pattern:"[domain-name:value = 'example.invalid']",pattern_type:'stix',pattern_version:'2.1',valid_from:timestamp(7)}),
  make(5,'campaign','Demo Ufuk kampanyası',3,sourceLabels[0],{aliases:['Demo Ufuk'],first_seen:timestamp(1),last_seen:timestamp(3),objective:'Demo araştırma verilerine erişim'}),
  make(6,'domain-name','example.invalid',6,sourceLabels[0],{value:'example.invalid'}),
  make(7,'vulnerability','Demo zafiyet kaydı',5,sourceLabels[3]),
  make(8,'tool','Demo analiz aracı',2,sourceLabels[1],{tool_types:['unknown'],tool_version:'1.0-demo',aliases:['Demo analiz']}),
  make(9,'intrusion-set','Demo Doğu grubu',4,sourceLabels[1],{aliases:['Demo Doğu'],first_seen:timestamp(2),last_seen:timestamp(4),goals:['Demo erişim amacı'],resource_level:'team',primary_motivation:'unknown'}),
  make(10,'identity','Demo araştırma kuruluşu',2,sourceLabels[0],{identity_class:'organization',sectors:['education'],roles:['research']}),
  make(11,'location','Demo konum kaydı',3,sourceLabels[0],{region:'europe',country:'TR'}),
  make(12,'report','Demo haftalık rapor',8,sourceLabels[0],{published:timestamp(8),report_types:['threat-report'],object_refs:[a,m,i]}),
  make(13,'incident','Demo olay kaydı',6,sourceLabels[1],{description:'Sentetik olay kaydı: örnek teknik gözlemlerin incelenmesi. Gerçek bir saldırı veya olay tespiti değildir.'}),
  make(14,'ipv4-addr','192.0.2.10',6,sourceLabels[0],{value:'192.0.2.10'}),
  make(15,'relationship','Aktör → yazılım',7,sourceLabels[1],{relationship_type:'uses',source_ref:a,target_ref:m}),
  make(16,'relationship','Yazılım → teknik',8,sourceLabels[2],{relationship_type:'uses',source_ref:m,target_ref:t}),
  make(17,'relationship','Gösterge → yazılım',8,sourceLabels[0],{relationship_type:'indicates',source_ref:i,target_ref:m}),
  make(18,'relationship','Kampanya → aktör',7,sourceLabels[0],{relationship_type:'attributed-to',source_ref:c,target_ref:a}),
  make(19,'relationship','Gösterge → alan adı',8,sourceLabels[0],{relationship_type:'related-to',source_ref:i,target_ref:d}),
  make(20,'threat-actor','Demo Güney aktörü',6,sourceLabels[1],{threat_actor_types:['unknown'],aliases:['Demo Güney'],primary_motivation:'personal-gain'}),
  make(21,'campaign','Demo Mercek kampanyası',7,sourceLabels[1],{first_seen:timestamp(5),objective:'Demo varlık inceleme amacı'}),
  make(22,'intrusion-set','Demo Batı grubu',6,sourceLabels[0],{aliases:['Demo Batı'],resource_level:'unknown'}),
  make(23,'relationship','Grup → aktör',8,sourceLabels[1],{relationship_type:'attributed-to',source_ref:id('intrusion-set',9),target_ref:id('threat-actor',20)}),
  make(24,'relationship','Grup → yazılım',8,sourceLabels[1],{relationship_type:'uses',source_ref:id('intrusion-set',9),target_ref:m}),
  make(25,'relationship','Kampanya → grup',8,sourceLabels[0],{relationship_type:'attributed-to',source_ref:id('campaign',21),target_ref:id('intrusion-set',22)}),
  make(26,'indicator','Demo IPv4 göstergesi',8,sourceLabels[0],{pattern:"[ipv4-addr:value = '192.0.2.10']",pattern_type:'stix',pattern_version:'2.1',valid_from:timestamp(6),confidence:65,indicator_types:['malicious-activity']}),
  make(27,'ipv6-addr','2001:db8::10',7,sourceLabels[0],{value:'2001:db8::10'}),
  make(28,'url','https://example.invalid/demo',7,sourceLabels[0],{value:'https://example.invalid/demo'}),
  make(29,'file','demo.txt',7,sourceLabels[0],{name:'demo.txt',hashes:{'SHA-256':'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'},size:0}),
  make(30,'email-addr','analist@example.invalid',7,sourceLabels[0],{value:'analist@example.invalid'}),
  make(31,'malware','Demo Yelken yazılımı',6,sourceLabels[1],{is_family:false,malware_types:['unknown']}),
  make(32,'tool','Demo envanter aracı',6,sourceLabels[1],{tool_types:['unknown'],tool_version:'2.0-demo'}),
  make(33,'vulnerability','Demo ağ bileşeni zafiyeti',7,sourceLabels[3],{external_references:[{source_name:'cve',external_id:'CVE-2099-900001'}]}),
  make(34,'vulnerability','Demo uygulama zafiyeti',8,sourceLabels[3],{external_references:[{source_name:'cve',external_id:'CVE-2099-900002'}]}),
  make(35,'relationship','IPv4 göstergesi → yazılım',8,sourceLabels[0],{relationship_type:'indicates',source_ref:id('indicator',26),target_ref:m}),
  make(36,'relationship','Grup → araç',8,sourceLabels[1],{relationship_type:'uses',source_ref:id('intrusion-set',9),target_ref:id('tool',8)}),
  make(37,'report','Demo zafiyet değerlendirme raporu',8,sourceLabels[3],{published:timestamp(8),report_types:['vulnerability'],object_refs:[id('vulnerability',33),id('vulnerability',34)]}),
  make(38,'note','Demo gösterge analiz notu',8,sourceLabels[0],{abstract:'Demo gösterge analiz notu',content:'Örnek IP göstergesi ile gözlemlenebilir IP nesnesi birbirinden ayrılmalıdır. Bu not bir saldırıyı doğrulamaz.',authors:['Demo analist'],object_refs:[id('indicator',26),id('ipv4-addr',14)]}),
  make(39,'note','Demo rapor inceleme notu',8,sourceLabels[1],{abstract:'Demo rapor inceleme notu',content:'Sentetik haftalık rapordaki nesne referansları inceleme için listelenmiştir. Herhangi bir gerçek tehdit atfı yapılmamıştır.',authors:['Demo analist'],object_refs:[id('report',12)]}),
  make(40,'incident','Demo teknik inceleme olayı',8,sourceLabels[0],{description:'Arayüz testi için oluşturulan ikinci örnek olay kaydı. Doğrulanmış olay veya canlı tespit değildir.'}),
  make(41,'identity','Demo teknoloji kuruluşu',7,sourceLabels[0],{identity_class:'organization',sectors:['technology'],roles:['research']}),
  make(42,'identity','Demo analiz ekibi',7,sourceLabels[1],{identity_class:'group',roles:['analyst']}),
  make(43,'location','Demo bölge kaydı',7,sourceLabels[0],{region:'asia'}),
  make(44,'relationship','Olay → gösterge',8,sourceLabels[0],{relationship_type:'related-to',source_ref:id('incident',13),target_ref:id('indicator',26)}),
  make(45,'relationship','Kampanya → kuruluş',8,sourceLabels[0],{relationship_type:'targets',source_ref:c,target_ref:id('identity',41)}),
  make(46,'attack-pattern','Demo kimlik avı tekniği',8,sourceLabels[2],{external_references:[{source_name:'mitre-attack',external_id:'T1566'}],kill_chain_phases:[{kill_chain_name:'mitre-attack',phase_name:'initial-access'}]}),
  make(47,'attack-pattern','Demo geçerli hesaplar tekniği',8,sourceLabels[2],{external_references:[{source_name:'mitre-attack',external_id:'T1078'}],kill_chain_phases:[{kill_chain_name:'mitre-attack',phase_name:'initial-access'},{kill_chain_name:'mitre-attack',phase_name:'persistence'}]}),
  make(48,'relationship','Kampanya → teknik',8,sourceLabels[2],{relationship_type:'uses',source_ref:c,target_ref:id('attack-pattern',46)}),
];

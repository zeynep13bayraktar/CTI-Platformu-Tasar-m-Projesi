// Salt okunur, bağımsız sentetik paylaşım senaryosu. Yetki veya yayın uygunluğu hesaplamaz.
import {demoObjects} from './objectDemo.js';
export const snapshot='2026-12-08T11:05:00Z';
const at=(day,time='10:00')=>`2026-12-${String(day).padStart(2,'0')}T${time}:00Z`;
const uuid=n=>`00000000-0000-4000-8000-${String(n).padStart(12,'0')}`;
export const orgs=[{id:901,name:'Demo yayıncı kuruluş'},{id:902,name:'Demo alıcı kuruluş'},{id:903,name:'Demo araştırma ortağı'}];
export const orgName=id=>orgs.find(o=>o.id===id)?.name??`#${id}`;
export const objectName=id=>demoObjects.find(o=>o.version_id===id)?.display_name??`Sürüm #${id}`;
export const roots=[{id:501,path:'/demo/intelligence/',title:'Demo istihbarat kökü',enabled:true},{id:502,path:'/demo/archive/',title:'Demo arşiv kökü',enabled:false}];
export const collections=[{id:uuid(501),api_root_id:501,owner_organization_id:901,title:'Demo ortak istihbarat',description:'Sentetik paylaşım kayıtları; erişilebilir TAXII hizmeti değildir.',enabled:true,created_at:at(1)},{id:uuid(502),api_root_id:501,owner_organization_id:901,title:'Demo teknik göstergeler',description:'Sentetik gösterge koleksiyonu.',enabled:true,created_at:at(2)},{id:uuid(503),api_root_id:502,owner_organization_id:901,title:'Demo arşiv',description:'Devre dışı örnek koleksiyon.',enabled:false,created_at:at(3)}];
export const collectionName=id=>collections.find(c=>c.id===id)?.title??id;
export const membership=[{id:511,collection_id:uuid(501),version_id:12,date_added:at(8),removed_at:null},{id:512,collection_id:uuid(501),version_id:21,date_added:at(4),removed_at:null},{id:513,collection_id:uuid(502),version_id:41,date_added:at(7),removed_at:null},{id:514,collection_id:uuid(503),version_id:121,date_added:at(8),removed_at:at(8,'10:30')}];
export const peers=[{id:521,owner_organization_id:901,name:'Demo uzak TAXII A',remote_api_root:'https://taxii-a.example.invalid/demo/',enabled:true,created_at:at(1)},{id:522,owner_organization_id:901,name:'Demo uzak TAXII B',remote_api_root:'https://taxii-b.example.invalid/demo/',enabled:false,created_at:at(1)}];
export const sync=[{id:531,peer_id:521,remote_collection_id:uuid(601),added_after_cursor:at(7),last_success_at:at(7,'11:00'),last_error:null},{id:532,peer_id:522,remote_collection_id:uuid(602),added_after_cursor:null,last_success_at:null,last_error:'Demo: uzak sunucu zaman aşımı.'}];
export const policies=[{version_id:12,owner_organization_id:901,visibility:'shared',redistribution_allowed:true,embargo_until:null},{version_id:21,owner_organization_id:901,visibility:'shared',redistribution_allowed:false,embargo_until:at(10)},{version_id:41,owner_organization_id:901,visibility:'organization',redistribution_allowed:false,embargo_until:null},{version_id:121,owner_organization_id:901,visibility:'private',redistribution_allowed:false,embargo_until:null}];
export const grants=[{version_id:12,organization_id:902,can_read:true,can_redistribute:false,granted_by_user_id:801,granted_at:at(8,'09:00'),expires_at:at(20),v2_grant_revision:uuid(701)},{version_id:21,organization_id:902,can_read:true,can_redistribute:false,granted_by_user_id:801,granted_at:at(4),expires_at:null,v2_grant_revision:uuid(702)},{version_id:12,organization_id:903,can_read:true,can_redistribute:false,granted_by_user_id:801,granted_at:at(8,'10:00'),expires_at:at(8,'10:50'),v2_grant_revision:uuid(703)}];
// Sentetik referanslar; gerçek TLP marking kimlikleri değildir.
export const markings=['CLEAR','GREEN','AMBER','AMBER+STRICT','RED'].map((s,i)=>({marking_ref:`marking-definition--${uuid(801+i)}`,marking_kind:'tlp',tlp_label:`TLP:${s}`,cross_org_allowed:i===0,reviewed_by_user_id:i===0?801:null,reviewed_at:i===0?at(2):null,notes:i===0?'Demo: inceleme kaydı; tek başına yayın yetkisi değildir.':'Demo: kurumlar arası paylaşım açılmamış.'})).concat([{marking_ref:`marking-definition--${uuid(806)}`,marking_kind:'statement',tlp_label:null,cross_org_allowed:false,reviewed_by_user_id:null,reviewed_at:null,notes:'Demo lisans bildirimi: inceleme bekliyor.'}]);
const checks=(a,b,c,d)=>({tlp_reviewed:a,granular_reviewed:b,source_license_reviewed:c,provenance_reviewed:d});
const base={tlp_audience_basis:'unverified',tlp_audience_evidence:null,tlp_audience_verified_at:null,tlp_audience_reviewer_id:null,approved_by_user_id:null,approved_at:null,expires_at:null,v2_review_request_id:null,v2_grant_revision:null};
export const decisions=[
 {...base,id:541,collection_id:uuid(501),version_id:21,recipient_organization_id:902,decision:'pending',...checks(true,true,false,false),created_at:at(8),decision_note:'Demo: lisans ve kaynak geçmişi incelemesi bekleniyor.'},
 {...base,id:542,collection_id:uuid(501),version_id:12,recipient_organization_id:902,decision:'approved',...checks(true,true,true,true),approved_by_user_id:801,approved_at:at(8,'10:30'),expires_at:at(15),v2_review_request_id:uuid(901),v2_grant_revision:uuid(701),created_at:at(8),decision_note:'Sentetik geçmiş karar. Güncel yayın uygunluğu doğrulanmadı.'},
 {...base,id:543,collection_id:uuid(502),version_id:41,recipient_organization_id:902,decision:'denied',...checks(false,false,false,false),created_at:at(8),decision_note:'Demo: kurum içi görünürlük politikası.'},
 {...base,id:544,collection_id:uuid(503),version_id:121,recipient_organization_id:902,decision:'revoked',...checks(true,true,true,true),approved_by_user_id:801,approved_at:at(8,'10:05'),expires_at:at(15),v2_review_request_id:uuid(904),v2_grant_revision:uuid(704),created_at:at(8),decision_note:'Demo: koleksiyondan çıkarıldıktan sonra karar geri çekildi.'},
 {...base,id:545,collection_id:uuid(501),version_id:12,recipient_organization_id:903,decision:'approved',...checks(true,true,true,true),approved_by_user_id:801,approved_at:at(8,'10:10'),expires_at:at(8,'10:50'),v2_review_request_id:uuid(905),v2_grant_revision:uuid(703),created_at:at(8),decision_note:'Demo: süresi geçmiş onay kaydı.'},
];
export const expired=(record)=>Boolean(record.expires_at&&Date.parse(record.expires_at)<=Date.parse(snapshot));
export const labels={enabled:'Etkin',disabled:'Devre dışı',active:'Koleksiyonda',removed:'Çıkarılmış',shared:'Paylaşımlı',private:'Özel',organization:'Kurum içi',public:'Herkese açık',pending:'Bekliyor',approved:'Onaylandı',denied:'Reddedildi',revoked:'Geri çekildi',expired:'Süresi dolmuş',current:'Süresi dolmamış',allowed:'İzinli',blocked:'İzin yok',success:'Son başarı var',error:'Hata kayıtlı'};
export const label=v=>labels[v]??v;
export function filterSharing(rows,{query='',status='all',organization='all'}={}){
 const q=query.trim().toLocaleLowerCase('tr-TR');
 return rows.filter(r=>(status==='all'||r.status===status)&&(organization==='all'||r.orgIds.includes(Number(organization)))&&(!q||r.search.toLocaleLowerCase('tr-TR').includes(q)));
}

export const collectionPermissions=[{collection_id:uuid(501),organization_id:902,can_read:true,can_write:false},{collection_id:uuid(501),organization_id:903,can_read:true,can_write:false},{collection_id:uuid(502),organization_id:902,can_read:false,can_write:false}];

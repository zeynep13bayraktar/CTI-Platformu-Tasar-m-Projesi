// Bağımsız, sentetik IAM senaryosu. Etkin yetki hesaplamaz; API erişimi yok.
import { demoObjects } from './objectDemo.js';
export const snapshot='2026-12-08T11:05:00Z';
const at=(d,t='10:00')=>`2026-12-${String(d).padStart(2,'0')}T${t}:00Z`;
const uuid=n=>`00000000-0000-4000-8000-${String(n).padStart(12,'0')}`;
export const organizations=[{id:901,name:'Demo yayıncı kuruluş',is_active:true,v2_platform_owner:true},{id:902,name:'Demo alıcı kuruluş',is_active:true,v2_platform_owner:false},{id:903,name:'Demo araştırma ortağı',is_active:false,v2_platform_owner:false}].map(o=>({...o,created_at:at(1)}));
export const users=[{id:801,organization_id:901,email:'inceleyen@example.invalid',is_active:true,v2_offboarded:false},{id:802,organization_id:901,email:'analist@example.invalid',is_active:true,v2_offboarded:false},{id:803,organization_id:901,email:'onaylayan@example.invalid',is_active:true,v2_offboarded:false},{id:804,organization_id:902,email:'gozlemci@example.invalid',is_active:true,v2_offboarded:false},{id:805,organization_id:902,email:'pasif@example.invalid',is_active:false,v2_offboarded:false},{id:806,organization_id:903,email:'ayrilan@example.invalid',is_active:false,v2_offboarded:true}].map(u=>({...u,created_at:at(1)}));
export const memberships=[{user_id:801,organization_id:901,enabled:true,expires_at:null},{user_id:802,organization_id:901,enabled:true,expires_at:at(20)},{user_id:803,organization_id:901,enabled:true,expires_at:null},{user_id:804,organization_id:902,enabled:true,expires_at:null},{user_id:802,organization_id:902,enabled:true,expires_at:at(7)},{user_id:805,organization_id:902,enabled:false,expires_at:null},{user_id:806,organization_id:903,enabled:false,expires_at:null}];
export const roles=[
{id:601,name:'CTI v2 Viewer',kind:'basic',codes:['stix.object.read']},
{id:602,name:'CTI v2 Analyst',kind:'basic',codes:['source.document.read','stix.object.read','taxii.collection.read']},
{id:603,name:'CTI v2 Marking Manager',kind:'privileged',codes:['marking.clearance.manage']},
{id:604,name:'CTI v2 IAM Manager',kind:'privileged',codes:['tenant.role.assign.basic']},
{id:605,name:'CTI v2 Org Administrator',kind:'privileged',codes:['source.document.read','stix.object.members.manage','stix.object.publish','stix.object.read','stix.object.share','taxii.collection.read','taxii.export.approve']},
{id:606,name:'CTI v2 Membership Manager',kind:'privileged',codes:['tenant.membership.manage.basic']},
{id:607,name:'CTI v2 Group Manager',kind:'privileged',codes:['tenant.group.manage.basic']},
{id:608,name:'CTI v2 Role Catalog Manager',kind:'privileged',codes:['tenant.role.catalog.manage']},
{id:609,name:'Demo kaynak okuyucu',kind:'custom',v2_custom_org:901,v2_custom_label:'Demo kaynak okuyucu',v2_custom_revision:uuid(609),v2_custom_retired:false,codes:['source.document.read']},
{id:610,name:'Demo eski okuyucu',kind:'custom',v2_custom_org:901,v2_custom_label:'Demo eski okuyucu',v2_custom_revision:uuid(610),v2_custom_retired:true,codes:['stix.object.read']}
];
const descriptions={'stix.object.read':'STIX nesnesi okuma','source.document.read':'Kaynak belgesi okuma','taxii.collection.read':'TAXII koleksiyonu okuma','marking.clearance.manage':'Marking erişim izni yönetimi','tenant.role.assign.basic':'Temel rol atama','tenant.membership.manage.basic':'Temel üyelik yönetimi','tenant.group.manage.basic':'Temel grup yönetimi','tenant.role.catalog.manage':'Rol kataloğu yönetimi','stix.object.members.manage':'Nesne yetkili üyelerini yönetme','stix.object.publish':'Nesne yayınlama','stix.object.share':'Nesne paylaşma','taxii.export.approve':'TAXII dış yayın onayı'};
export const permissions=[...new Set(roles.flatMap(r=>r.codes))].sort().map((code,i)=>({id:701+i,code,description:descriptions[code]}));
export const groups=[{id:611,organization_id:901,name:'Demo analiz grubu',enabled:true,v2_review_revision:uuid(611)},{id:612,organization_id:902,name:'Demo gözlem grubu',enabled:true,v2_review_revision:uuid(612)},{id:613,organization_id:901,name:'Demo arşiv grubu',enabled:false,v2_review_revision:uuid(613)}];
export const groupUsers=[{group_id:611,organization_id:901,user_id:802},{group_id:611,organization_id:901,user_id:803},{group_id:612,organization_id:902,user_id:804}];
export const groupRoles=[{group_id:611,role_id:602},{group_id:611,role_id:609},{group_id:612,role_id:601},{group_id:613,role_id:601}];
const reqBase={organization_id:901,requested_by:801,created_at:at(8,'10:00'),request_until:at(8,'10:15'),grant_until:at(15),approved_by:null,approved_at:null,ended_at:null,end_reason:null,reason:'Sentetik inceleme kaydı.'};
export const requests=[{...reqBase,id:uuid(641),target_user:802,role_id:604,status:'pending'},{...reqBase,id:uuid(642),target_user:802,role_id:603,status:'approved',approved_by:803,approved_at:at(8,'10:10')},{...reqBase,id:uuid(643),target_user:802,role_id:607,status:'revoked',approved_by:803,approved_at:at(8,'10:10'),ended_at:at(8,'10:30'),end_reason:'Demo: geri çekildi.'},{...reqBase,id:uuid(644),target_user:802,role_id:606,status:'invalidated',ended_at:at(8,'10:12'),end_reason:'Demo: inceleme geçersizleşti.'}].map(r=>({...r,role_codes:roles.find(x=>x.id===r.role_id).codes}));
export const assignments=[{user_id:801,organization_id:901,role_id:601,v2_privileged_request_id:null},{user_id:802,organization_id:901,role_id:601,v2_privileged_request_id:null},{user_id:802,organization_id:901,role_id:603,v2_privileged_request_id:uuid(642)},{user_id:804,organization_id:902,role_id:601,v2_privileged_request_id:null}];
export const authorities=[{user_id:801,organization_id:901,can_request:true,can_approve:false,can_revoke:false,valid_from:at(1),valid_until:at(20)},{user_id:803,organization_id:901,can_request:false,can_approve:true,can_revoke:true,valid_from:at(1),valid_until:at(20)}];
export const proposals=[{id:uuid(651),organization_id:901,target_user:802,requested_by:801,approved_by:null,action:'grant',can_request:true,can_approve:false,can_revoke:false,authority_until:at(20),created_at:at(8,'11:00'),request_until:at(8,'11:15'),reason:'Demo yetkili inceleyici önerisi.',status:'pending',ended_at:null,end_reason:null}];
export const clearances=[{user_id:802,organization_id:901,marking_ref:`marking-definition--${uuid(831)}`,label:'TLP:AMBER',expires_at:at(18)},{user_id:804,organization_id:902,marking_ref:`marking-definition--${uuid(832)}`,label:'TLP:AMBER+STRICT',expires_at:at(7)}];
export const restrictions=[{version_id:12,enabled:true,changed_by:801,changed_at:at(8)},{version_id:21,enabled:false,changed_by:801,changed_at:at(8)}];
export const authorizedMembers=[{id:661,version_id:12,member_kind:'user',member_id:802,expires_at:at(20),granted_by:801,granted_at:at(8),group_review_revision:null,foreign_consent_id:null},{id:662,version_id:12,member_kind:'group',member_id:611,expires_at:null,granted_by:801,granted_at:at(8),group_review_revision:uuid(611),foreign_consent_id:null},{id:663,version_id:12,member_kind:'organization',member_id:902,expires_at:at(9),granted_by:801,granted_at:at(8),group_review_revision:null,foreign_consent_id:null}];
export const consents=[{id:uuid(671),version_id:12,source_org:901,target_org:902,group_id:612,requested_by:801,requested_at:at(8),expires_at:at(15),status:'pending',group_revision:null,approved_by:null,approved_at:null,revoked_by:null,revoked_at:null}];
export const orgName=id=>organizations.find(o=>o.id===id)?.name??`#${id}`;
export const userName=id=>users.find(u=>u.id===id)?.email??(id==null?'Belirtilmemiş':`#${id}`);
export const groupName=id=>groups.find(g=>g.id===id)?.name??`#${id}`;
export const roleName=id=>roles.find(r=>r.id===id)?.name??`#${id}`;
export const objectName=id=>demoObjects.find(o=>o.version_id===id)?.display_name??`Sürüm #${id}`;
export const expired=d=>Boolean(d&&Date.parse(d)<=Date.parse(snapshot));
export const accountStatus=u=>u.v2_offboarded?'offboarded':u.is_active?'active':'inactive';
export const membershipStatus=m=>!m.enabled?'disabled':expired(m.expires_at)?'expired':'enabled';
export const labels={active:'Etkin',inactive:'Pasif',offboarded:'İlişiği kesilmiş',enabled:'Etkin',disabled:'Devre dışı',expired:'Süresi dolmuş',current:'Süresi dolmamış',basic:'Temel',privileged:'Ayrıcalıklı',custom:'Özel',retired:'Emekliye ayrılmış',pending:'Bekliyor',approved:'Onaylandı',revoked:'Geri çekildi',invalidated:'Geçersizleşti',cancelled:'İptal edildi',user:'Kullanıcı',group:'Grup',organization:'Organizasyon'};
export const label=s=>labels[s]??s;
export function filterIam(rows,{query='',status='all',org='all'}={}){const q=query.trim().toLocaleLowerCase('tr-TR');return rows.filter(r=>(status==='all'||r.status===status)&&(org==='all'||r.orgIds.includes(Number(org)))&&(!q||r.search.toLocaleLowerCase('tr-TR').includes(q)));}

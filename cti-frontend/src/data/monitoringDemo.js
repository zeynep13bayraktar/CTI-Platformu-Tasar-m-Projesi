// Sentetik audit senaryosu; gerçek audit verisi veya etkin izin hesabı değildir.
import {orgName, userName} from './iamDemo.js';
import {snapshot, events, items, leases, runs, sources, latestRun, label} from './ingestionDemo.js';
export {snapshot};
const uuid=n=>`00000000-0000-4000-8000-${String(n).padStart(12,'0')}`;
const audit=(id,actor_user_id,organization_id,actor_kind,action,target_type,target_id,event_status,occurred_at,metadata={},req=id)=>({id,actor_user_id,organization_id,actor_kind,action,target_type,target_id:String(target_id),event_status,occurred_at,metadata,request_id:req==null?null:uuid(req),retention_until:'2027-01-08T00:00:00Z'});
export const auditLogs=[
 audit(1201,801,901,'user','iam.privileged.request','privileged_request',uuid(642),'success','2026-12-08T10:00:00Z',{reason:'Demo rol talebi',role_id:603,target_user:802},2201),
 audit(1202,803,901,'user','iam.privileged.approve','privileged_request',uuid(642),'success','2026-12-08T10:10:00Z',{reason:'Demo inceleme',role_id:603,target_user:802},2202),
 audit(1203,null,901,'service','iam.account.create','user',802,'success','2026-12-01T09:00:00Z',{reason:'Demo hesap oluşturma'},2203),
 audit(1204,801,901,'user','taxii.export.approve','stix_version',12,'success','2026-12-08T10:30:00Z',{reason:'Demo dış yayın incelemesi'},2204),
 audit(1205,804,902,'user','taxii.export.approve','stix_version',21,'denied','2026-12-08T10:40:00Z',{reason:'Demo: gerekli yetki yok'},2205),
 audit(1206,802,902,'user','iam.privileged.request','privileged_request',uuid(641),'denied','2026-12-08T10:45:00Z',{reason:'Demo: üyelik süresi dolmuş'},2206),
 audit(1207,null,null,'service','demo.api.operation','service','api','failure','2026-12-08T10:50:00Z',{reason:'Demo: işlem tamamlanamadı'},2207),
 audit(1208,null,null,'system','demo.audit.event','system','demo','unknown','2026-12-07T08:00:00Z',{reason:'Demo: sonuç bilgisi bulunmuyor'},null),
];
export const statusLabels={success:'Başarılı',failure:'Başarısız',denied:'Reddedildi',unknown:'Bilinmiyor'};
export const actorLabels={user:'Kullanıcı',service:'Servis',system:'Sistem',unknown:'Bilinmiyor'};
export const actorName=r=>r.actor_user_id==null?actorLabels[r.actor_kind]:userName(r.actor_user_id);
export const orgLabel=id=>id==null?'Belirtilmemiş':orgName(id);
export function filterAudit({query='',status='all',actor='all',org='all',from='',to='',sort='newest'}={}){
 if(from&&to&&from>to)return [];
 const q=query.trim().toLocaleLowerCase('tr-TR');
 return auditLogs.filter(r=>(status==='all'||r.event_status===status)&&(actor==='all'||r.actor_kind===actor)&&(org==='all'||String(r.organization_id??'none')===org)&&(!from||r.occurred_at.slice(0,10)>=from)&&(!to||r.occurred_at.slice(0,10)<=to)&&(!q||[r.id,r.action,r.target_type,r.target_id,r.request_id,actorName(r),orgLabel(r.organization_id),statusLabels[r.event_status]].join(' ').toLocaleLowerCase('tr-TR').includes(q))).sort((a,b)=>(sort==='oldest'?1:-1)*(a.occurred_at.localeCompare(b.occurred_at)||a.id-b.id));
}
export const auditCounts=Object.fromEntries(Object.keys(statusLabels).map(s=>[s,auditLogs.filter(r=>r.event_status===s).length]));
export const stages=[['collect','Collector'],['validate','Validator'],['import','Importer']].map(([stage,name])=>{const list=events.filter(e=>e.stage===stage).sort((a,b)=>b.occurred_at.localeCompare(a.occurred_at));return {stage,name,count:list.length,last:list[0]??null};});
export const components=['FastAPI','PostgreSQL','Collector','Validator','Importer','TAXII'].map(name=>({name,status:'not_checked'}));
export const queueCounts=Object.fromEntries(['queued','validated','imported','duplicate','rejected','conflict','failed'].map(s=>[s,items.filter(i=>i.status===s).length]));
export const sourceHistory=sources.map(s=>({id:s.id,name:s.name,enabled:s.enabled,last:latestRun(s.id)??null}));
export const runCounts=Object.fromEntries(['completed','running','partial','failed'].map(s=>[s,runs.filter(r=>r.status===s).length]));
export const leaseHistory=leases.map(l=>({...l,expired:Date.parse(l.expires_at)<=Date.parse(snapshot)}));
export {label};

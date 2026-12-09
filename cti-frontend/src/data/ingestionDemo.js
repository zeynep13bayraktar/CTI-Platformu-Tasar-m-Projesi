// Sentetik, salt okunur çalışma örneği. Dashboard toplamlarının tamamını temsil etmez.
import { demoSources } from './dashboardDemo.js';
import { demoObjects } from './objectDemo.js';
export const snapshot = '2026-12-08T11:05:00Z';
const at = (time, day='08') => `2026-12-${day}T${time}:00Z`;
export const sources = demoSources.map((s,i)=>({id:i+1,name:s.name,source_type:s.type,enabled:s.enabled,base_url:`https://source-${i+1}.example.invalid/`,fetch_interval_minutes:[1440,60,30,15,null][i],license_info:i===4?null:'Sentetik lisans notu; gerçek kullanım izni değildir.',redistribution_allowed:false,created_at:at('08:00','01')}));
export const runs = [
  {id:101,source_id:1,started_at:at('09:00'),finished_at:at('09:20'),status:'completed',fetched_count:1,processed_count:1,error_message:null},
  {id:102,source_id:2,started_at:at('10:20'),finished_at:at('10:40'),status:'partial',fetched_count:2,processed_count:1,error_message:'Demo: bir belge işlenemedi.'},
  {id:103,source_id:3,started_at:at('11:00'),finished_at:null,status:'running',fetched_count:1,processed_count:0,error_message:null},
  {id:104,source_id:4,started_at:at('08:45'),finished_at:at('08:50'),status:'failed',fetched_count:0,processed_count:0,error_message:'Demo: kaynak zaman aşımı.'},
  {id:105,source_id:4,started_at:at('08:00','07'),finished_at:at('08:05','07'),status:'completed',fetched_count:1,processed_count:1,error_message:null},
];
export const documents = [
  {id:201,source_id:1,run_id:101,title:'Demo ATT&CK belgesi',fetched_at:at('09:10')},
  {id:202,source_id:2,run_id:102,title:'Demo CVE belgesi',fetched_at:at('10:25')},
  {id:203,source_id:3,run_id:103,title:'Demo TAXII belgesi',fetched_at:at('11:01')},
  {id:204,source_id:4,run_id:105,title:'Demo OSINT belgesi',fetched_at:at('08:02','07')},
];
const obj = id => demoObjects.find(r=>r.version_id===id);
const candidate = (id,doc,index,status,version,received,validated,processed,attempts,issues=[],conflict=null) => ({id,document_id:doc,item_index:index,status,stix_id_hint:version?.stix_id??null,object_type_hint:version?.object_type??null,received_at:received,validated_at:validated,processed_at:processed,attempts,validation_issues:issues,imported_version_id:['imported','duplicate'].includes(status)?version.version_id:null,conflict_id:conflict});
export const items = [
  candidate(301,201,0,'imported',obj(31),at('09:10'),at('09:12'),at('09:15'),1),
  candidate(302,201,1,'duplicate',obj(31),at('09:10'),at('09:12'),at('09:16'),1),
  candidate(303,202,0,'imported',obj(71),at('10:25'),at('10:26'),at('10:30'),1),
  candidate(304,202,1,'rejected',null,at('10:25'),null,at('10:28'),1,[{code:'DEMO_REQUIRED_FIELD',message:'Demo: zorunlu alan eksik.'}]),
  candidate(305,203,0,'queued',obj(81),at('11:01'),null,null,0),
  candidate(306,203,1,'validated',obj(21),at('11:01'),at('11:03'),null,1),
  candidate(307,204,0,'conflict',obj(11),at('08:02','07'),at('08:03','07'),at('08:04','07'),1,[],401),
  candidate(308,204,1,'failed',null,at('08:02','07'),null,at('08:05','07'),3,[]),
];
// Çakışma: aynı STIX kimliği ve sürüm anahtarı, farklı içerik. Katalog değiştirilmez.
const existing=obj(11);
export const conflicts = [{id:401,existing_version_id:existing.version_id,stix_id:existing.stix_id,version_key:existing.payload.modified,document_id:204,detected_at:at('08:04','07'),status:'open',resolution_note:null,existing_payload:existing.payload,incoming_payload:{...existing.payload,description:'Demo: aynı sürüm anahtarına sahip farklı açıklama.'}}];
const event=(id,stage,event,item_id,document_id,claim_count,occurred_at)=>({id,stage,event,item_id,document_id,claim_count,occurred_at});
export const events=[event(501,'collect','queued',null,203,null,at('11:01')),event(502,'validate','claimed',306,null,1,at('11:02')),event(503,'validate','validated',306,null,1,at('11:03')),event(504,'import','claimed',306,null,1,at('11:04')),event(505,'validate','reclaimed',308,null,3,at('08:04','07')),event(506,'validate','exhausted',308,null,3,at('08:05','07')),event(507,'import','conflict',307,null,1,at('08:04','07'))];
// Rezervasyon token'ı istemciye gönderilmez.
export const leases=[{item_id:306,stage:'import',claim_count:1,claimed_at:at('11:04'),expires_at:at('11:09')}];
export const sourceName=id=>sources.find(s=>s.id===id)?.name??'Belirtilmemiş';
export const itemSource=item=>documents.find(d=>d.id===item.document_id)?.source_id;
export const latestRun=id=>runs.filter(r=>r.source_id===id).sort((a,b)=>b.started_at.localeCompare(a.started_at))[0];
export const labels={completed:'Tamamlandı',partial:'Kısmi',running:'Çalışıyor',failed:'Başarısız',pending:'Bekliyor',queued:'Kuyrukta',validated:'Doğrulandı / bekliyor',imported:'İçe aktarıldı',duplicate:'Tekrar kayıt',conflict:'Çakışma',rejected:'Reddedildi',open:'Açık',reviewing:'İnceleniyor',resolved:'Çözüldü',enabled:'Etkin',disabled:'Devre dışı',collect:'Collector',validate:'Validator',import:'Importer',claimed:'Rezerve edildi',reclaimed:'Yeniden rezerve edildi',renewed:'Süre uzatıldı',exhausted:'Deneme sınırı doldu',already_queued:'Zaten kuyrukta'};
export const label=v=>labels[v]??v??'Belirtilmemiş';
export function filterRows(rows,{query='',status='all',source='all'}={}){
  const q=query.trim().toLocaleLowerCase('tr');
  return rows.filter(r=>(status==='all'||r.filterStatus===status)&&(source==='all'||String(r.sourceId)===source)&&(!q||r.search.toLocaleLowerCase('tr').includes(q)));
}

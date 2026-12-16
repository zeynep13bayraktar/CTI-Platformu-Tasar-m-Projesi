import {useEffect,useState} from 'react';
import {ShieldCheck} from 'lucide-react';
import {validateAccess} from '../api/access.js';
import {loadIAM,iamMessage,sectionLabels} from '../api/iamSummary.js';
const panel='rounded-xl border border-slate-800 bg-slate-900 p-4';
const pages={users:['membership'],organizations:['membership'],groups:['groups'],roles:['catalog','assignments'],markings:['clearances','restrictions']};
const permissions={membership:'tenant.membership.manage.basic',groups:'tenant.group.manage.basic',catalog:'tenant.role.catalog.manage',assignments:'tenant.role.assign.basic',clearances:'marking.clearance.manage',restrictions:'stix.object.members.manage'};
const titles={membership:'Hesap ve üyelik özeti',groups:'Grup özeti',catalog:'Rol kataloğu',assignments:'Doğrudan rol atamaları',clearances:'Marking clearance',restrictions:'Nesne erişim kısıtlamaları'};
export default function LiveIAMSummaryPage({token,identity,page,onUnauthorized,access}){
 const [rev,setRev]=useState(0),[result,setResult]=useState(null);const org=identity?.organization_id;
 let allowed=[];try{allowed=validateAccess(access,identity).effective_permissions;}catch{/* fail closed */}
 const accessKey=JSON.stringify(allowed.slice().sort());
 useEffect(()=>{let active=true;loadIAM(token,org).then(data=>{if(active)setResult({token,org,rev,accessKey,data});}).catch(error=>{if(active){setResult({token,org,rev,accessKey,error});if(error.status===401)onUnauthorized();}});return()=>{active=false;};},[token,org,rev,accessKey,onUnauthorized]);
 useEffect(()=>{const timer=setInterval(()=>setRev(v=>v+1),30000);return()=>clearInterval(timer);},[]);
 const r=result?.token===token&&result.org===org&&result.rev===rev&&result.accessKey===accessKey?result:null;
 return <div className="space-y-4"><section className={`${panel} space-y-3`}><div className="flex items-start justify-between gap-3"><div className="flex gap-3"><ShieldCheck className="h-6 w-6 shrink-0 text-cyan-400"/><div><p className="text-xs uppercase tracking-wider text-cyan-300">Yönetim ve güvenlik · Canlı API · Salt okunur</p><h2 className="text-xl font-semibold">{page.label}</h2><p className="text-sm text-slate-400">Yalnız ana organizasyon ve güncel yönetim izinleri.</p></div></div><button className="rounded-lg border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800" onClick={()=>setRev(v=>v+1)}>Yenile</button></div><p className="text-sm text-amber-200">Kayıtlı atamalar, grup üyelikleri ve clearance zaman pencereleri etkin yetki garantisi değildir. Hesap işlemleri, ayrıcalıklı rol talepleri, global marking kuralları ve tekil kayıt ayrıntıları bu özette yoktur.</p></section>{!r?<p className={panel} role="status">Gerçek özet doğrulanıyor…</p>:r.error?<p className={panel} role="alert">{iamMessage(r.error)}</p>:(pages[page.id]||[]).map(k=><section key={k} className="space-y-3"><h3 className="text-sm font-semibold text-slate-300">{titles[k]}</h3>{(!allowed.includes(permissions[k])||r.data[k]===null)?<p className={panel}>Bu bölüm için güncel izin yok.</p>:<div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">{Object.entries(sectionLabels[k]).map(([field,label])=><div key={field} className={panel}><p className="text-xs text-slate-400">{label}</p><p className="mt-2 text-2xl font-semibold text-cyan-300">{r.data[k][field].toLocaleString('tr-TR')}</p></div>)}</div>}</section>)}</div>;
}

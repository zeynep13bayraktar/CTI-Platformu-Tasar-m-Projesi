import { useEffect, useState } from 'react';
import { Activity, ArrowRight, Database, Network, Clock, Layers, Rss, ListChecks, FileText, ShieldCheck, Calendar, Info } from 'lucide-react';
import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, Legend, PieChart, Pie, Cell } from 'recharts';
import {loadDashboard, dashboardPeriods} from '../api/dashboard.js';
import {dashboardDistribution} from '../data/liveDashboard.js';
import LivePipelineSummary from '../components/LivePipelineSummary.jsx';
import LiveSourceSummary from '../components/LiveSourceSummary.jsx';
import {stixMessage} from '../api/stix.js';

const format = n => new Intl.NumberFormat('tr-TR').format(n);
const shortDate = date => date.slice(8, 10) + '.' + date.slice(5, 7);
const tooltipStyle = { backgroundColor: '#0f172a', borderColor: '#334155', color: '#e2e8f0', borderRadius: 8 };
function Panel({ title, caption, icon: Icon, action, children, className = '' }) {
  return <section className={`min-w-0 rounded-xl border border-slate-800 bg-slate-900/80 p-4 sm:p-5 ${className}`}>
    <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0"><h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><Icon className="h-4 w-4 shrink-0 text-cyan-400" />{title}</h2>{caption && <p className="mt-1 text-xs leading-relaxed text-slate-400">{caption}</p>}</div>{action}
    </div>{children}
  </section>;
}
function Go({ onNavigate, canNavigate, to, children }) {
  if (!canNavigate(to)) return null;
  return <button type="button" onClick={() => onNavigate(to)} className="inline-flex items-center gap-1 rounded text-xs font-medium text-cyan-300 hover:text-cyan-100 focus-visible:outline-2 focus-visible:outline-cyan-400">{children}<ArrowRight className="h-3.5 w-3.5" /></button>;
}
function Stat({ title, value, note, icon: Icon }) {
  return <div className="rounded-xl border border-slate-800 bg-slate-900 p-4"><div className="flex items-center justify-between gap-2"><p className="text-xs font-medium text-slate-400">{title}</p><div className="rounded-lg bg-slate-800 p-2"><Icon className="h-4 w-4 text-cyan-300" /></div></div><p className="mt-3 text-2xl font-bold tabular-nums text-white">{format(value)}</p><p className="mt-1 text-xs text-slate-400">{note}</p></div>;
}
export default function LiveDashboardPage({token,onUnauthorized,onNavigate,canNavigate,pipeline}) {
 const [request,setRequest]=useState({days:7});
 const [result,setResult]=useState(null);
 useEffect(()=>{let active=true;loadDashboard(token,request.days).then(data=>{if(active)setResult({token,request,data});}).catch(error=>{if(active){setResult({token,request,error});if(error.status===401)onUnauthorized();}});return()=>{active=false;};},[token,request,onUnauthorized]);
 const current=result?.token===token&&result.request===request?result:null;
 const data=current?.data;
 const distribution=data?dashboardDistribution(data.distribution):[];
 const select=days=>{setResult(null);setRequest({days});};
 return <div className="space-y-5">
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div><p className="flex items-center gap-2 text-sm font-semibold text-slate-100"><Calendar className="h-4 w-4 text-cyan-400" />İstihbarat görünümü</p><p className="mt-1 text-xs text-slate-400">{data?`${data.start} – ${data.end} · UTC · ${new Date(data.as_of).toLocaleString('tr-TR')}`:'Canlı test API · UTC günleri'} · Yalnız erişilebilir kayıtlar</p></div>
      <div role="group" aria-label="Tarih aralığı" className="flex flex-wrap gap-1 rounded-lg border border-slate-700 bg-slate-950 p-1">
        {dashboardPeriods.map(n => <button key={n} type="button" aria-pressed={request.days===n} onClick={()=>select(n)} className={`rounded-md px-3 py-1.5 text-xs font-medium focus-visible:outline-2 focus-visible:outline-cyan-400 ${request.days===n?'bg-cyan-500/20 text-cyan-200':'text-slate-400 hover:bg-slate-800 hover:text-white'}`}>Son {n} gün</button>)}
        <button type="button" onClick={()=>select(request.days)} className="rounded-md px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-slate-800">Yenile</button>
      </div>
    </div>
    {!current?<p role="status" className="rounded-xl border border-slate-800 bg-slate-900 p-4 text-sm">Gerçek istatistikler yükleniyor…</p>:current.error?<p role="alert" className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-200">{stixMessage(current.error)}</p>:<>
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <Stat title="Erişilebilir STIX sürümleri" value={data.total_visible} note="Tüm zamanlar · tarih filtresinden bağımsız" icon={Layers}/>
      <Stat title="İçe aktarılan STIX sürümleri" value={data.period_versions} note="Seçili dönemde · şu an görünür" icon={Database}/>
      <Stat title="İlişki sürümleri" value={data.period_relationships} note="Dönem sürümlerinin alt kümesi" icon={Network}/>
      <Stat title="Benzersiz STIX nesneleri" value={data.period_objects} note="Seçili dönemde farklı STIX kimlikleri" icon={Clock}/>
    </div>
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-5">
      <Panel title="Veri toplama aktivitesi" caption="Günlük görünür STIX sürüm aktarımı · UTC; aday sayıları henüz bağlı değil" icon={Activity} className="xl:col-span-3" action={<Go canNavigate={canNavigate} onNavigate={onNavigate} to="collection">Toplama geçmişi</Go>}>
        <div className="h-64 min-w-0 sm:h-72"><ResponsiveContainer width="100%" height="100%"><AreaChart data={data.activity} margin={{top:8,right:8,left:-15,bottom:0}}><defs><linearGradient id="liveDashImported" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#34d399" stopOpacity={0.28}/><stop offset="100%" stopColor="#34d399" stopOpacity={0.02}/></linearGradient></defs><CartesianGrid vertical={false} stroke="#253247" strokeDasharray="3 3"/><XAxis dataKey="date" tickFormatter={shortDate} tick={{fill:'#94a3b8',fontSize:11}} minTickGap={20}/><YAxis allowDecimals={false} tick={{fill:'#94a3b8',fontSize:11}}/><Tooltip contentStyle={tooltipStyle} labelStyle={{color:'#e2e8f0'}} labelFormatter={shortDate} formatter={v=>format(v)}/><Legend wrapperStyle={{fontSize:12}}/><Area type="monotone" dataKey="count" name="İçe aktarılan görünür sürüm" stroke="#34d399" fill="url(#liveDashImported)" strokeWidth={2} isAnimationActive={false}/></AreaChart></ResponsiveContainer></div>
      </Panel>
      <Panel title="STIX türü dağılımı" caption="Seçili dönemdeki görünür sürümler" icon={Layers} className="xl:col-span-2" action={<Go canNavigate={canNavigate} onNavigate={onNavigate} to="stix">Nesneler</Go>}>
        {distribution.length===0?<p className="py-12 text-center text-sm text-slate-400">Bu dönemde erişilebilir sürüm bulunamadı.</p>:<><div className="h-44 min-w-0"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={distribution} dataKey="count" nameKey="label" innerRadius="57%" outerRadius="85%" stroke="#0f172a" paddingAngle={2} isAnimationActive={false}>{distribution.map(item=><Cell key={item.type} fill={item.color}/>)}</Pie><Tooltip contentStyle={tooltipStyle} itemStyle={{color:'#e2e8f0'}} formatter={v=>format(v)}/></PieChart></ResponsiveContainer></div><div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-1 2xl:grid-cols-2">{distribution.map(item=><div key={item.type} className="flex items-center gap-2 text-xs"><span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{backgroundColor:item.color}}/><span className="min-w-0 flex-1 break-words text-slate-300">{item.label}</span><span className="font-medium tabular-nums text-slate-100">{format(item.count)}</span></div>)}</div></>}
      </Panel>
    </div>
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
      <Panel title="Veri işleme ve kalite" caption="Tüm zamanlar · süreli işlem hattı yetkisine göre" icon={ListChecks} action={<Go canNavigate={canNavigate} onNavigate={onNavigate} to="validation">Doğrulama</Go>}>
        <div className="mb-4 grid grid-cols-1 gap-2 sm:grid-cols-3">{[['Collector','Ham veriyi alır'],['Validator','Adayı doğrular'],['Importer','Sürümü aktarır']].map(([name,desc],i)=><div key={name} className="rounded-lg border border-slate-700 bg-slate-950/60 p-3"><p className="text-xs font-medium text-cyan-300">0{i+1} · {name}</p><p className="mt-1 text-xs text-slate-400">{desc}</p></div>)}</div><LivePipelineSummary pipeline={pipeline}/>
      </Panel>
      <Panel title="İstihbarat kaynakları" caption="Tüm zamanlar · kaynak erişim politikalarına göre" icon={Rss} action={<Go canNavigate={canNavigate} onNavigate={onNavigate} to="sources">Kaynaklar</Go>}>{canNavigate("sources")?<LiveSourceSummary token={token} onUnauthorized={onUnauthorized} revision={request}/>:<p className="text-xs text-slate-400">Kaynak okuma izni yok.</p>}</Panel>
    </div>
    <Panel title="Son eklenen istihbaratlar" caption="Seçili dönemdeki son 10 görünür sürüm" icon={FileText} action={<Go canNavigate={canNavigate} onNavigate={onNavigate} to="stix">Tüm nesneler</Go>}>
      {!data.recent.length?<p className="text-sm text-slate-400">Erişilebilir kayıt bulunamadı.</p>:<div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead className="text-slate-400"><tr className="border-b border-slate-800">{['Nesne','STIX türü','Kaynak','Eklenme zamanı'].map(label=><th key={label} scope="col" className="whitespace-nowrap px-2 py-3 font-medium">{label}</th>)}</tr></thead><tbody>{data.recent.map(item=><tr key={item.version_id} className="border-b border-slate-800/70 last:border-0"><td className="px-2 py-3 font-medium text-slate-100 break-all">{item.name||item.stix_id}<span className="block text-slate-400">#{item.version_id}</span></td><td className="px-2 py-3"><span className="rounded bg-slate-800 px-2 py-1 text-cyan-200">{item.object_type}</span></td><td className="px-2 py-3 text-slate-400">Henüz bağlı değil</td><td className="whitespace-nowrap px-2 py-3 text-slate-400">{new Date(item.ingested_at).toLocaleString('tr-TR')}</td></tr>)}</tbody></table></div>}
    </Panel></>}
    <Panel title="Hızlı erişim" caption="Çalışma alanına geçiş · bazı modüller henüz taslak" icon={ShieldCheck}>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">{[['observations','Gözlemleri incele',Database],['graph','İlişki ağına geç',Network],['mitre','MITRE matrisini aç',Layers],['conflicts','Çakışma kayıtları',ListChecks]].filter(([id])=>canNavigate(id)).map(([id,label,Icon])=><button key={id} type="button" onClick={()=>onNavigate(id)} className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-950/60 p-3 text-left text-xs text-slate-200 hover:border-cyan-500/50 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-400"><Icon className="h-4 w-4 shrink-0 text-cyan-400"/><span className="flex-1">{label}</span><ArrowRight className="h-4 w-4 text-slate-400"/></button>)}</div>
    </Panel>
    <div className="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-xs leading-relaxed text-slate-400"><Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400"/><span>Canlı STIX istatistikleri mevcut erişim politikalarına göre hesaplanır. Aktarım tarihi saldırı tarihi değildir; ilişki sayısı grafik uçları doğrulanmış bağlantı sayısı değildir. Risk tahmini veya servis sağlığı ölçümü değildir. Günler UTC, görüntülenen saatler tarayıcının yerel saatidir.</span></div>
  </div>;
}

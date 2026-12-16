import { useMemo, useState } from 'react';
import { Activity, ArrowRight, Database, Network, Clock, Layers, Rss, ListChecks, FileText, ShieldCheck, Calendar, Info } from 'lucide-react';
import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, Legend, PieChart, Pie, Cell } from 'recharts';
import { demoSources, demoRecent, periodOptions, summarizeDashboard } from '../data/dashboardDemo.js';

const format = n => new Intl.NumberFormat('tr-TR').format(n);
const shortDate = date => date.slice(8, 10) + '.' + date.slice(5, 7);
const tooltipStyle = { backgroundColor: '#0f172a', borderColor: '#334155', color: '#e2e8f0', borderRadius: 8 };
const runLabels = { completed: 'Tamamlandı', partial: 'Kısmi', running: 'Çalışıyor', failed: 'Başarısız', pending: 'Bekliyor' };
const runColors = { completed: 'text-emerald-300', partial: 'text-amber-300', running: 'text-cyan-300', failed: 'text-rose-300', pending: 'text-slate-300' };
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
export default function DashboardPage({ onNavigate, canNavigate }) {
  const [days, setDays] = useState(7);
  const data = useMemo(() => summarizeDashboard(days), [days]);
  return <div className="space-y-5">
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div><p className="flex items-center gap-2 text-sm font-semibold text-slate-100"><Calendar className="h-4 w-4 text-cyan-400" />İstihbarat görünümü</p><p className="mt-1 text-xs text-slate-400">{shortDate(data.start)} – {shortDate(data.end)}.2026 · Sabit demo senaryosu</p></div>
      <div role="group" aria-label="Tarih aralığı" className="flex flex-wrap gap-1 rounded-lg border border-slate-700 bg-slate-950 p-1">
        {periodOptions.map(n => <button key={n} type="button" aria-pressed={days === n} onClick={() => setDays(n)} className={`rounded-md px-3 py-1.5 text-xs font-medium focus-visible:outline-2 focus-visible:outline-cyan-400 ${days === n ? 'bg-cyan-500/20 text-cyan-200' : 'text-slate-400 hover:bg-slate-800 hover:text-white'}`}>Son {n} gün</button>)}
      </div>
    </div>
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <Stat title="Alınan aday kayıtlar" value={data.received} note="Dönem içinde alınan adaylar" icon={Layers} />
      <Stat title="İçe aktarılan STIX sürümleri" value={data.imported} note="Benzersiz nesne sayısı değildir" icon={Database} />
      <Stat title="İlişki sürümleri" value={data.relationships} note="İçe aktarılan sürümlerin alt kümesi" icon={Network} />
      <Stat title="İşlem bekleyen adaylar" value={data.pending} note="Kuyrukta + doğrulanmış" icon={Clock} />
    </div>
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-5">
      <Panel title="Veri toplama aktivitesi" caption="Günlük alınan adaylar ve bunlardan içe aktarılanlar (senaryo sonu)" icon={Activity} className="xl:col-span-3" action={<Go canNavigate={canNavigate} onNavigate={onNavigate} to="collection">Toplama geçmişi</Go>}>
        <div className="h-64 min-w-0 sm:h-72"><ResponsiveContainer width="100%" height="100%"><AreaChart data={data.activity} margin={{ top: 8, right: 8, left: -15, bottom: 0 }}><defs><linearGradient id="dashReceived" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#22d3ee" stopOpacity={0.28}/><stop offset="100%" stopColor="#22d3ee" stopOpacity={0.02}/></linearGradient></defs><CartesianGrid vertical={false} stroke="#253247" strokeDasharray="3 3"/><XAxis dataKey="date" tickFormatter={shortDate} tick={{fill:'#94a3b8',fontSize:11}} minTickGap={20}/><YAxis allowDecimals={false} tick={{fill:'#94a3b8',fontSize:11}}/><Tooltip contentStyle={tooltipStyle} labelStyle={{color:'#e2e8f0'}} labelFormatter={shortDate} formatter={v => format(v)}/><Legend wrapperStyle={{fontSize:12}}/><Area type="monotone" dataKey="received" name="Alınan aday" stroke="#22d3ee" fill="url(#dashReceived)" strokeWidth={2} isAnimationActive={false}/><Area type="monotone" dataKey="imported" name="İçe aktarılan" stroke="#34d399" fill="#34d399" fillOpacity={0.07} strokeWidth={2} isAnimationActive={false}/></AreaChart></ResponsiveContainer></div>
      </Panel>
      <Panel title="STIX türü dağılımı" caption="Seçili dönemde içe aktarılan sürümler" icon={Layers} className="xl:col-span-2" action={<Go canNavigate={canNavigate} onNavigate={onNavigate} to="stix">Nesneler</Go>}>
        <div className="h-44 min-w-0"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={data.distribution} dataKey="count" nameKey="label" innerRadius="57%" outerRadius="85%" stroke="#0f172a" paddingAngle={2} isAnimationActive={false}>{data.distribution.map(item => <Cell key={item.type} fill={item.color}/>)}</Pie><Tooltip contentStyle={tooltipStyle} itemStyle={{color:'#e2e8f0'}} formatter={v => format(v)}/></PieChart></ResponsiveContainer></div>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-1 2xl:grid-cols-2">{data.distribution.map(item => <div key={item.type} className="flex items-center gap-2 text-xs"><span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{backgroundColor:item.color}}/><span className="min-w-0 flex-1 text-slate-300">{item.label}</span><span className="font-medium tabular-nums text-slate-100">{format(item.count)}</span></div>)}</div>
      </Panel>
    </div>
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
      <Panel title="Veri işleme ve kalite" caption="Dönemde alınan adayların senaryo sonundaki durumları" icon={ListChecks} action={<Go canNavigate={canNavigate} onNavigate={onNavigate} to="validation">Doğrulama</Go>}>
        <div className="mb-4 grid grid-cols-1 gap-2 sm:grid-cols-3">{[['Collector','Ham veriyi alır'],['Validator','Adayı doğrular'],['Importer','Sürümü aktarır']].map(([name,desc],i) => <div key={name} className="rounded-lg border border-slate-700 bg-slate-950/60 p-3"><p className="text-xs font-medium text-cyan-300">0{i+1} · {name}</p><p className="mt-1 text-xs text-slate-400">{desc}</p></div>)}</div>
        <div className="flex h-3 overflow-hidden rounded-full bg-slate-800" aria-hidden="true">{data.states.map(s => <div key={s.key} style={{width:`${100*s.count/data.received}%`,backgroundColor:s.color}}/>)}</div>
        <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2">{data.states.map(s => <div key={s.key} className="flex items-center gap-2 text-xs"><span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{backgroundColor:s.color}}/><span className="flex-1 text-slate-300">{s.label}</span><span className="font-medium tabular-nums text-slate-100">{format(s.count)}</span></div>)}</div>
        <div className="mt-4 flex items-center justify-between border-t border-slate-800 pt-3 text-xs"><span className="text-slate-400">Toplam aday</span><span className="font-semibold text-slate-100">{format(data.received)}</span></div>
        <p className="mt-3 text-xs text-slate-400">Tekrar kayıt, hata değildir. Bekleyen ve başarısız adaylar ayrı gösterilir.</p>
      </Panel>
      <Panel title="İstihbarat kaynakları" caption="Son toplama çalışması · sabit demo anlık görünümü" icon={Rss} action={<Go canNavigate={canNavigate} onNavigate={onNavigate} to="sources">Kaynaklar</Go>}>
        <p className="mb-3 text-xs text-slate-400"><span className="font-semibold text-slate-100">{demoSources.filter(s=>s.enabled).length}/{demoSources.length}</span> kaynak etkin · etkin olmak başarılı senkronizasyon demek değildir.</p>
        <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead className="text-slate-400"><tr className="border-b border-slate-800"><th scope="col" className="py-2 pr-3 font-medium">Kaynak</th><th scope="col" className="py-2 pr-3 font-medium">Etkinlik</th><th scope="col" className="py-2 font-medium">Son çalışma</th></tr></thead><tbody>{demoSources.map(s => <tr key={s.id} className="border-b border-slate-800/70 last:border-0"><td className="py-3 pr-3"><span className="block text-slate-100">{s.name}</span><span className="text-slate-400">{s.type}</span></td><td className="py-3 pr-3 text-slate-300">{s.enabled?'Etkin':'Devre dışı'}</td><td className="py-3"><span className={`block ${runColors[s.runStatus]??'text-slate-400'}`}>{runLabels[s.runStatus]??'Çalışma yok'}</span><span className="whitespace-nowrap text-slate-400">{s.time??'—'}</span></td></tr>)}</tbody></table></div>
      </Panel>
    </div>
    <Panel title="Son eklenen istihbaratlar" caption="Sentetik STIX kayıtları · senaryonun son günü" icon={FileText} action={<Go canNavigate={canNavigate} onNavigate={onNavigate} to="stix">Tüm nesneler</Go>}>
      <div className="overflow-x-auto"><table className="w-full text-left text-xs"><thead className="text-slate-400"><tr className="border-b border-slate-800">{['Nesne','STIX türü','Kaynak','Eklenme zamanı'].map(label=><th key={label} scope="col" className="whitespace-nowrap px-2 py-3 font-medium">{label}</th>)}</tr></thead><tbody>{demoRecent.map(item=><tr key={item.id} className="border-b border-slate-800/70 last:border-0"><td className="px-2 py-3 font-medium text-slate-100">{item.name}</td><td className="px-2 py-3"><span className="rounded bg-slate-800 px-2 py-1 text-cyan-200">{item.type}</span></td><td className="px-2 py-3 text-slate-300">{item.source}</td><td className="whitespace-nowrap px-2 py-3 text-slate-400">{item.time}</td></tr>)}</tbody></table></div>
    </Panel>
    <Panel title="Hızlı erişim" caption="Çalışma alanına geçiş · bazı modüller henüz taslak" icon={ShieldCheck}>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">{[['observations','Gözlemleri incele',Database],['graph','İlişki ağına geç',Network],['mitre','MITRE matrisini aç',Layers],['conflicts','Çakışma kayıtları',ListChecks]].filter(([id])=>canNavigate(id)).map(([id,label,Icon])=><button key={id} type="button" onClick={()=>onNavigate(id)} className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-950/60 p-3 text-left text-xs text-slate-200 hover:border-cyan-500/50 hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-cyan-400"><Icon className="h-4 w-4 shrink-0 text-cyan-400"/><span className="flex-1">{label}</span><ArrowRight className="h-4 w-4 text-slate-400"/></button>)}</div>
    </Panel>
    <div className="flex items-start gap-2 rounded-lg border border-slate-800 bg-slate-900/60 p-3 text-xs leading-relaxed text-slate-400"><Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400"/><span>Bu ekran gerçek saldırı tespiti, risk tahmini veya servis sağlığı ölçümü sunmaz. Tüm sayılar demo amaçlıdır. Kaynak tablosu ve son kayıtlar sabit anlık görünüm; tarih filtresi KPI, aktivite, tür dağılımı ve aday durumlarını değiştirir. Gerçek değerler entegrasyonda kullanıcı yetkileri kapsamında hesaplanacaktır.</span></div>
  </div>;
}

import { Shield, Activity, Search, Eye, Network, Grid, Bot, Database, Lock, FileText, AlertTriangle, Users, Target, Bug, ShieldAlert, MapPin, Layers, Rss, Download, ListChecks, FileWarning, Share2, ClipboardCheck, UserRound, Building2, UsersRound, KeyRound, ClipboardList, HeartPulse, Settings } from "lucide-react";
import ApiConnectionCheck from "./ApiConnectionCheck.jsx";
const icons = { workspace: Activity, intelligence: Eye, data: Database, sharing: Network, admin: Lock, future: Bot };
const pageIcons = {
  dashboard: Activity, search: Search, reports: FileText, observations: Eye,
  incidents: AlertTriangle, actors: Users, campaigns: Target, malware: Bug,
  vulnerabilities: ShieldAlert, mitre: Grid, entities: MapPin, graph: Network,
  stix: Layers, sources: Rss, collection: Download, validation: ListChecks, conflicts: FileWarning,
  taxii: Network, "sharing-policies": Share2, approvals: ClipboardCheck,
  users: UserRound, organizations: Building2, groups: UsersRound, roles: KeyRound,
  markings: Lock, audit: ClipboardList, health: HeartPulse, settings: Settings, ai: Bot,
};
export default function Sidebar({ groups, activeId, onNavigate, openGroups, onToggleGroup, apiResult, onCheckApi, identity }) {
  return (
    <aside className="w-full lg:w-72 lg:shrink-0 bg-slate-900 border-b lg:border-b-0 lg:border-r border-slate-800 flex flex-col lg:h-screen lg:sticky lg:top-0">
      <div className="flex items-center gap-3 px-5 py-5 border-b border-slate-800">
        <div className="p-2 rounded-xl border border-cyan-500/30 bg-cyan-500/10"><Shield className="w-6 h-6 text-cyan-400" /></div>
        <div><p className="font-bold tracking-wide text-white">CTI Platform</p><p className="text-xs text-slate-400">STIX 2.1 / TAXII 2.1</p></div>
      </div>
      <nav aria-label="Ana navigasyon" className="cti-nav flex-1 min-h-0 overflow-y-auto p-3 space-y-3 max-h-[50vh] lg:max-h-none">
        {groups.map(group => {
          const Icon = icons[group.id];
          const containsActive = group.items.some(item => item.id === activeId);
          const expanded = openGroups[group.id] ?? false;
          return <section key={group.id}>
            <button type="button" aria-expanded={expanded} aria-controls={`nav-${group.id}`} onClick={() => onToggleGroup(group.id)} className={`flex w-full items-center gap-2 rounded-md px-2 py-2 text-left text-xs font-semibold uppercase tracking-wide hover:bg-slate-800 ${containsActive ? "text-cyan-300" : "text-slate-400"}`}>
              <Icon className="w-4 h-4 shrink-0" /> <span className="flex-1">{group.label}</span><span aria-hidden="true">{expanded ? "−" : "+"}</span>
            </button>
            <div id={`nav-${group.id}`} hidden={!expanded} className="mt-1 ml-3 border-l border-slate-800 pl-2 space-y-1">
              {group.items.map(item => {
                const PageIcon = pageIcons[item.id];
                const active = item.id === activeId;
                return <button key={item.id} type="button" aria-current={active ? "page" : undefined} onClick={() => onNavigate(item.id)} className={`w-full flex items-center gap-2 px-2.5 py-2 rounded-md text-left text-sm transition focus-visible:outline-2 focus-visible:outline-cyan-400 ${active ? "bg-cyan-500/15 text-cyan-300" : "text-slate-300 hover:bg-slate-800"}`}>
                  <PageIcon aria-hidden="true" className="w-4 h-4 shrink-0" />
                  <span className="flex-1">{item.label}</span>
                  {item.status === "planned" && <span title="Henüz geliştirilmedi" aria-label="Planlanan ekran" className="text-[10px] text-slate-500">○</span>}
                  {item.status === "deferred" && <span className="text-[10px] text-slate-400">2. D.</span>}
                </button>;
              })}
            </div>
          </section>;
        })}
      </nav>
      <div className="border-t border-slate-800 p-4 text-xs text-slate-400"><p className="mb-2">API bağlantısı · Son kontrol</p><ApiConnectionCheck result={apiResult} onCheck={onCheckApi} /><p className="mt-1 text-slate-500">{identity ? "Test API oturumu · Örnek veriler" : "Demo ortamı"} · AI ikinci dönem</p></div>
    </aside>
  );
}

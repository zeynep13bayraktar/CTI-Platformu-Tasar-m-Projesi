import { Search, LogOut, Menu, UserRound } from "lucide-react";
import { useState } from "react";
export default function WorkspaceHeader({ onSearch, onLogout, sidebarOpen, onToggleSidebar, onProfile }) {
  const [query, setQuery] = useState("");
  return <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-slate-900/80 px-4 sm:px-6 py-3">
    <button type="button" aria-controls="workspace-navigation" aria-expanded={sidebarOpen} aria-label={sidebarOpen?"Menüyü gizle":"Menüyü aç"} title={sidebarOpen?"Menüyü gizle":"Menüyü aç"} onClick={onToggleSidebar} className="rounded-lg border border-slate-700 p-2 hover:bg-slate-800"><Menu className="w-5 h-5"/></button>
    <form className="flex flex-1 min-w-0 gap-2 max-w-xl" onSubmit={event => { event.preventDefault(); onSearch(query); }}>
      <div className="relative flex-1 min-w-0"><Search className="absolute left-3 top-3 w-4 h-4 text-slate-400" />
        <input aria-label="Sayfa, kayıt veya STIX nesnesi ara" value={query} onChange={event => setQuery(event.target.value)} placeholder="Sayfa, kayıt veya STIX nesnesi ara..." className="w-full rounded-lg bg-slate-950 border border-slate-700 pl-9 pr-3 py-2 text-sm focus:outline-none focus:border-cyan-500" />
      </div><button type="submit" className="px-3 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm">Ara</button>
    </form>
    <div className="flex items-center gap-3 text-xs"><span className="text-amber-300">Demo oturumu</span><button type="button" onClick={onProfile} className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 hover:bg-slate-800"><UserRound className="w-4 h-4"/> Profil</button><button type="button" onClick={onLogout} className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 hover:bg-slate-800"><LogOut className="w-4 h-4" /> Çıkış Yap</button></div>
  </header>;
}

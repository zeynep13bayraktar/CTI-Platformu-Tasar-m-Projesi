import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { AlertTriangle } from "lucide-react";
import Sidebar from "./components/Sidebar.jsx";
import WorkspaceHeader from "./components/WorkspaceHeader.jsx";
import { navigation, pageById } from "./config/navigation.js";
import { pageLoaders } from "./config/pageRegistry.js";
import LoadBoundary, { LoadingView } from "./components/LoadBoundary.jsx";
import "./workspacePreferences.css";
const pages = Object.fromEntries(Object.entries(pageLoaders).map(([id, load]) => [id, lazy(load)]));
const groupForPage = id => navigation.find(group => group.items.some(item => item.id === id))?.id;
function initialOpenGroups(id) {
  const groups = { workspace: true, intelligence: true, data: false, sharing: false, admin: false, future: false };
  const groupId = groupForPage(id);
  if (groupId) groups[groupId] = true;
  return groups;
}
export default function Workspace({ onLogout, preferences, onPreferencesChange, saveStatus }) {
  const [activeId, setActiveId] = useState(preferences.startPage);
  const [openGroups, setOpenGroups] = useState(() => initialOpenGroups(preferences.startPage));
  const [sidebarOpen, setSidebarOpen] = useState(preferences.sidebar === "open");
  const mainRef = useRef(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchRevision, setSearchRevision] = useState(0);
  const page = pageById[activeId];
  const Page = pages[activeId];
  const pageKey = activeId === "search" ? `${activeId}-${searchRevision}` : activeId;
  useEffect(() => { if (mainRef.current) mainRef.current.scrollTop = 0; }, [activeId, searchRevision]);
  function navigate(id) {
    if (!Object.hasOwn(pageById, id) || id === activeId) return;
    setActiveId(id);
    const groupId = groupForPage(id);
    if (groupId) setOpenGroups(prev => prev[groupId] ? prev : { ...prev, [groupId]: true });
  }
  function toggleGroup(groupId) {
    setOpenGroups(prev => ({ ...prev, [groupId]: !prev[groupId] }));
  }
  return <div data-density={preferences.density} data-reduced-motion={preferences.reducedMotion} className="cti-workspace min-h-screen bg-slate-950 text-slate-100 flex flex-col lg:flex-row font-sans">
    <a href="#workspace-content" onClick={event => { event.preventDefault(); document.getElementById("workspace-content")?.focus(); }} className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:bg-slate-800 focus:p-3 focus:rounded">Ana içeriğe geç</a>
    <div id="workspace-navigation" hidden={!sidebarOpen} className="lg:shrink-0">
      <Sidebar activeId={activeId} onNavigate={navigate} openGroups={openGroups} onToggleGroup={toggleGroup} />
    </div>
    <main ref={mainRef} className="flex-1 min-w-0 lg:h-screen lg:overflow-y-auto">
      <WorkspaceHeader sidebarOpen={sidebarOpen} onToggleSidebar={()=>setSidebarOpen(v=>!v)} onProfile={()=>navigate("settings")} onLogout={onLogout} onSearch={query => { setSearchQuery(query); setSearchRevision(value => value + 1); navigate("search"); }} />
      <div id="workspace-content" tabIndex={-1} className="cti-content p-4 sm:p-6 space-y-6">
        <div>
          <p className="text-xs text-slate-400">{page.group} / {page.label}</p>
          <h1 className="mt-2 text-2xl font-bold text-white">{page.label}</h1>
          <p className="mt-1 text-sm text-slate-400">{page.description}</p>
        </div>
        <div role="status" className="flex items-start gap-2 rounded-lg border border-amber-500/25 bg-amber-500/10 p-3 text-sm text-amber-200">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" /><span>Frontend önizleme: mevcut veriler örnektir. Gerçek kimlik doğrulama, tehdit tespiti veya API bağlantısı yapılmamaktadır.</span>
        </div>
        <LoadBoundary key={pageKey} onExit={() => navigate("dashboard")} exitLabel="Genel Bakışa dön" showExit={activeId !== "dashboard"}><Suspense fallback={<LoadingView />}><Page key={pageKey} page={page} searchQuery={activeId === "search" ? searchQuery : ""} onNavigate={navigate} preferences={preferences} onPreferencesChange={onPreferencesChange} saveStatus={saveStatus} /></Suspense></LoadBoundary>
      </div>
    </main>
  </div>;
}

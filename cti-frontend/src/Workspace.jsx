import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { AlertTriangle } from "lucide-react";
import Sidebar from "./components/Sidebar.jsx";
import WorkspaceHeader from "./components/WorkspaceHeader.jsx";
import { createNavigationAccess } from "./config/accessNavigation.js";
import { profileView } from "./data/profileView.js";
import { usePipeline } from "./components/LivePipelineSummary.jsx";
import { isResearchPage } from "./data/liveResearch.js";
import { navigation, pageById } from "./config/navigation.js";
import { pageLoaders } from "./config/pageRegistry.js";
import LoadBoundary, { LoadingView } from "./components/LoadBoundary.jsx";
import "./workspacePreferences.css";
const LiveMonitoringPage = lazy(() => import("./pages/LiveMonitoringPage.jsx"));
const LiveIAMSummaryPage = lazy(() => import("./pages/LiveIAMSummaryPage.jsx"));
const LiveSharingGovernancePage = lazy(() => import("./pages/LiveSharingGovernancePage.jsx"));
const LiveTaxiiCatalogPage = lazy(() => import("./pages/LiveTaxiiCatalogPage.jsx"));
const LivePipelinePage = lazy(() => import("./pages/LivePipelinePage.jsx"));
const LiveSourceMetadataPage = lazy(() => import("./pages/LiveSourceMetadataPage.jsx"));
const LiveDashboardPage = lazy(() => import("./pages/LiveDashboardPage.jsx"));
const LiveGraphMitrePage = lazy(() => import("./pages/LiveGraphMitrePage.jsx"));
const LiveResearchPage = lazy(() => import("./pages/LiveResearchPage.jsx"));
const LiveStixPage = lazy(() => import("./pages/LiveStixPage.jsx"));
const pages = Object.fromEntries(Object.entries(pageLoaders).map(([id, load]) => [id, lazy(load)]));
const groupForPage = id => navigation.find(group => group.items.some(item => item.id === id))?.id;
function initialOpenGroups(id) {
  const groups = { workspace: true, intelligence: true, data: false, sharing: false, admin: false, future: false };
  const groupId = groupForPage(id);
  if (groupId) groups[groupId] = true;
  return groups;
}
export default function Workspace({ onLogout, preferences, onPreferencesChange, saveStatus, apiResult, onCheckApi, identity, expiresAt, access, token, onDataUnauthorized }) {
  const [requestedId, setRequestedId] = useState(preferences.startPage);
  const sourceAllowed = Boolean(identity) && createNavigationAccess(identity, access, apiResult.state).canNavigate("sources");
  const pipeline = usePipeline(token, access, sourceAllowed, onDataUnauthorized);
  const {canNavigate, groups, resolvePage} = createNavigationAccess(identity, access, apiResult.state, pipeline.allowed);
  const activeId = resolvePage(requestedId);
  const [openGroups, setOpenGroups] = useState(() => initialOpenGroups(preferences.startPage));
  const [sidebarOpen, setSidebarOpen] = useState(preferences.sidebar === "open");
  const mainRef = useRef(null);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchRevision, setSearchRevision] = useState(0);
  const searchAllowed = canNavigate("search");
  const verifiedEmail = profileView(identity,access,apiResult.state).profile?.email;
  useEffect(()=>{if(identity && !searchAllowed && apiResult.state !== "checking")setSearchQuery("");},[identity,searchAllowed,apiResult.state]);
  const page = pageById[activeId];
  const liveStix = Boolean(identity) && ["stix", "search"].includes(activeId);
  const liveResearch = Boolean(identity) && isResearchPage(activeId);
  const liveGraphMitre = Boolean(identity) && ["graph", "mitre"].includes(activeId);
  const liveDashboard = Boolean(identity) && activeId === "dashboard";
  const liveSources = Boolean(identity) && ["sources", "collection"].includes(activeId);
  const livePipeline = Boolean(identity) && ["validation", "conflicts"].includes(activeId);
  const liveTaxii = Boolean(identity) && activeId === "taxii";
  const liveGovernance = Boolean(identity) && ["sharing-policies", "approvals"].includes(activeId);
  const liveIAM = Boolean(identity) && ["users","organizations","groups","roles","markings"].includes(activeId);
  const liveMonitoring = Boolean(identity) && ["audit","health"].includes(activeId);
  const Page = liveMonitoring ? LiveMonitoringPage : liveIAM ? LiveIAMSummaryPage : liveGovernance ? LiveSharingGovernancePage : liveTaxii ? LiveTaxiiCatalogPage : livePipeline ? LivePipelinePage : liveSources ? LiveSourceMetadataPage : liveDashboard ? LiveDashboardPage : liveGraphMitre ? LiveGraphMitrePage : liveStix ? LiveStixPage : liveResearch ? LiveResearchPage : pages[activeId];
  const pageKey = activeId === "search" ? `${activeId}-${searchRevision}` : activeId;
  useEffect(() => { if (mainRef.current) mainRef.current.scrollTop = 0; }, [activeId, searchRevision]);
  function navigate(id) {
    if (!canNavigate(id)) return;
    setRequestedId(id);
    const groupId = groupForPage(id);
    if (groupId) setOpenGroups(prev => prev[groupId] ? prev : { ...prev, [groupId]: true });
  }
  function toggleGroup(groupId) {
    setOpenGroups(prev => ({ ...prev, [groupId]: !prev[groupId] }));
  }
  return <div data-density={preferences.density} data-reduced-motion={preferences.reducedMotion} className="cti-workspace min-h-screen bg-slate-950 text-slate-100 flex flex-col lg:flex-row font-sans">
    <a href="#workspace-content" onClick={event => { event.preventDefault(); document.getElementById("workspace-content")?.focus(); }} className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:bg-slate-800 focus:p-3 focus:rounded">Ana içeriğe geç</a>
    <div id="workspace-navigation" hidden={!sidebarOpen} className="lg:shrink-0">
      <Sidebar groups={groups} identity={identity} apiResult={apiResult} onCheckApi={onCheckApi} activeId={activeId} onNavigate={navigate} openGroups={openGroups} onToggleGroup={toggleGroup} />
    </div>
    <main ref={mainRef} className="flex-1 min-w-0 lg:h-screen lg:overflow-y-auto">
      <WorkspaceHeader canSearch={searchAllowed} identity={identity} verifiedEmail={verifiedEmail} sidebarOpen={sidebarOpen} onToggleSidebar={()=>setSidebarOpen(v=>!v)} onProfile={()=>navigate("settings")} onLogout={onLogout} onSearch={query => { if (!canNavigate("search")) return; setSearchQuery(query); setSearchRevision(value => value + 1); navigate("search"); }} />
      <div id="workspace-content" tabIndex={-1} className="cti-content p-4 sm:p-6 space-y-6">
        <div>
          <p className="text-xs text-slate-400">{page.group} / {page.label}</p>
          <h1 className="mt-2 text-2xl font-bold text-white">{page.label}</h1>
          <p className="mt-1 text-sm text-slate-400">{liveStix && activeId === "search" ? "Erişilebilir sayfalar ve gerçek STIX nesne adı/kimliği arama" : liveResearch ? "Nesne türüne göre canlı STIX sürümleri ve bağlamsal/teknik detaylar" : page.description}</p>
        </div>
        <div role="status" className="flex items-start gap-2 rounded-lg border border-amber-500/25 bg-amber-500/10 p-3 text-sm text-amber-200">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" /><span>{identity ? "Test API hesabı. STIX Nesneleri, Gelişmiş Arama, sekiz bağlamsal/teknik araştırma ekranı, MITRE, İlişki Ağı, Profil ve Dashboard STIX istatistikleri gerçek API verilerini kullanır. Yetkili kaynak ve toplama metaverileri de canlıdır; ek süreli yetkiyle işlem hattı özetleri canlıdır; yetkili TAXII koleksiyon kataloğu canlıdır, yetkili paylaşım ve yayın karar özetleri salt okunurdur, dış yayın kapalıdır; yetkili IAM özetleri salt okunurdur; sistem sağlığı sınırlı canlı ölçüm, yetkili denetim görünümü salt okunurdur; diğer tamamlanmamış ekranlar sentetiktir. Menü kontrolü güvenlik sınırı değildir." : "Frontend önizleme: mevcut veriler örnektir. Demo oturumu kimlik doğrulaması veya yetkilendirme sağlamaz."}</span>
        </div>
        {requestedId !== activeId && <p role="status" className="rounded-lg border border-slate-700 p-3 text-sm text-slate-300">İstenen ekran şu anda erişilebilir değil. Erişim profilini kontrol edin.</p>}
        {identity && apiResult.state === "unavailable" && <p role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-200">{apiResult.message}</p>}
        <LoadBoundary key={pageKey} onExit={() => navigate("settings")} exitLabel="Profile dön" showExit={activeId !== "settings"}><Suspense fallback={<LoadingView />}><Page {...((liveStix || liveResearch || liveGraphMitre || liveDashboard || liveSources || liveTaxii || liveGovernance || liveIAM || liveMonitoring) ? {token, onUnauthorized:onDataUnauthorized} : {})} key={pageKey} pipeline={pipeline} page={page} searchQuery={activeId === "search" ? searchQuery : ""} onNavigate={navigate} canNavigate={canNavigate} preferences={preferences} onPreferencesChange={onPreferencesChange} saveStatus={saveStatus} identity={identity} access={access} expiresAt={expiresAt} apiResult={apiResult} onCheckApi={onCheckApi} /></Suspense></LoadBoundary>
      </div>
    </main>
  </div>;
}

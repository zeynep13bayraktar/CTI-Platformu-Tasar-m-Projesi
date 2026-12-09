// Explicit dynamic imports: Vite splits each page module on demand.
const SettingsPage = () => import("../pages/SettingsPage.jsx");
const MonitoringPage = () => import("../pages/MonitoringPage.jsx");
const IamPage = () => import("../pages/IamPage.jsx");
const SharingPage = () => import("../pages/SharingPage.jsx");
const DataManagementPage = () => import("../pages/DataManagementPage.jsx");
const ContextResearchPage = () => import("../pages/ContextResearchPage.jsx");
const ThreatResearchPage = () => import("../pages/ThreatResearchPage.jsx");
const DashboardPage = () => import("../pages/DashboardPage.jsx");
const TechnicalResearchPage = () => import("../pages/TechnicalResearchPage.jsx");
const GraphPage = () => import("../pages/GraphPage.jsx");
const MitrePage = () => import("../pages/MitrePage.jsx");
const AiPage = () => import("../pages/AiPage.jsx");
const ObjectExplorerPage = () => import("../pages/ObjectExplorerPage.jsx");
export const pageLoaders = Object.freeze({ settings: SettingsPage, audit: MonitoringPage, health: MonitoringPage, users: IamPage, organizations: IamPage, groups: IamPage, roles: IamPage, markings: IamPage, taxii: SharingPage, "sharing-policies": SharingPage, approvals: SharingPage, sources: DataManagementPage, collection: DataManagementPage, validation: DataManagementPage, conflicts: DataManagementPage, reports: ContextResearchPage, incidents: ContextResearchPage, entities: ContextResearchPage, actors: ThreatResearchPage, campaigns: ThreatResearchPage, dashboard: DashboardPage, observations: TechnicalResearchPage, malware: TechnicalResearchPage, vulnerabilities: TechnicalResearchPage, graph: GraphPage, mitre: MitrePage, ai: AiPage, stix: ObjectExplorerPage, search: ObjectExplorerPage });

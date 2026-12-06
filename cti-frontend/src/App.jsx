import React, { useState } from "react";
import {
  Shield, Activity, Search, Network, Grid, Bot,
  AlertTriangle, Globe, FileCode2, Send, Eye
} from "lucide-react";
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip
} from "recharts";
import {
  kpiStats, activityTrend, targetSectors, stixIndicators,
  mitreMatrix, graphNodes, graphEdges
} from "./data/mockStix";

export default function App() {
  const [activeTab, setActiveTab] = useState("dashboard");
  const [searchQuery, setSearchQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState("Tümü");
  const [selectedIoC, setSelectedIoC] = useState(stixIndicators[0]);
  const [selectedNode, setSelectedNode] = useState(graphNodes[0]);
  const [chatInput, setChatInput] = useState("");
  const [messages, setMessages] = useState([
    {
      role: "assistant",
      text: "Merhaba Fatima! Ben CTI Yapay Zeka Asistanı. STIX 2.1 verilerini özetleyebilir, IoC analizi yapabilir veya YARA/SQL tehdit avcılığı kuralı üretebilirim."
    }
  ]);

  const filteredIndicators = stixIndicators.filter((item) => {
    const matchesType = typeFilter === "Tümü" || item.type === typeFilter;
    const matchesSearch =
      item.value.toLowerCase().includes(searchQuery.toLowerCase()) ||
      item.threatActor.toLowerCase().includes(searchQuery.toLowerCase()) ||
      item.cve.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesType && matchesSearch;
  });

  const handleSendChat = (e) => {
    e.preventDefault();
    if (!chatInput.trim()) return;
    const userMsg = chatInput;
    setChatInput("");

    let reply = "STIX 2.1 veritabanı tarandı: Son 24 saatte 64 kritik gösterge doğrulandı. Özellikle CVE-2024-3400 ve 185.220.101.42 adresi üzerinde APT29 aktivitesi yoğunlaşıyor.";
    if (userMsg.toLowerCase().includes("yara")) {
      reply = 'rule Detect_APT29_C2 {\n  meta:\n    author = "CTI-AI"\n    severity = "critical"\n  strings:\n    $ip = "185.220.101.42"\n    $dom = "update-security-kernel.net"\n  condition:\n    any of them\n}';
    } else if (userMsg.toLowerCase().includes("özet")) {
      reply = "Günlük İstihbarat Özeti: Unit 42, MISP ve PhishTank kaynaklarından 1.482 varlık çekildi. Finans (%38) ve Kamu (%27) sektörleri birincil hedef konumunda.";
    }

    setMessages((prev) => [
      ...prev,
      { role: "user", text: userMsg },
      { role: "assistant", text: reply }
    ]);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex font-sans">
      <aside className="w-64 bg-slate-900 border-r border-slate-800 flex flex-col justify-between p-4">
        <div>
          <div className="flex items-center gap-3 px-2 py-3 mb-6 border-b border-slate-800">
            <div className="p-2 bg-cyan-500/10 border border-cyan-500/30 rounded-lg">
              <Shield className="w-6 h-6 text-cyan-400" />
            </div>
            <div>
              <h1 className="font-bold text-base tracking-wide text-white">CyberIntel AI</h1>
              <p className="text-xs text-slate-400">STIX 2.1 / TAXII Platform</p>
            </div>
          </div>

          <nav className="space-y-1.5">
            {[
              { id: "dashboard", label: "Genel Bakış", icon: Activity },
              { id: "observations", label: "Gözlemler (IoC)", icon: Eye },
              { id: "graph", label: "İlişki Ağı (Graph)", icon: Network },
              { id: "mitre", label: "MITRE ATT&CK", icon: Grid },
              { id: "ai", label: "AI Asistan Paneli", icon: Bot }
            ].map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                    active
                      ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                      : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
                  }`}
                >
                  <Icon className="w-4 h-4" />
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-3 bg-slate-950/80 border border-slate-800 rounded-lg text-xs text-slate-400 space-y-1">
          <div className="flex items-center justify-between">
            <span>PostgreSQL + STIX</span>
            <span className="text-emerald-400 font-semibold">● Hazır</span>
          </div>
          <p className="text-[11px] text-slate-500">Modül: Kullanıcı Arayüzü v1.0</p>
        </div>
      </aside>

      <main className="flex-1 flex flex-col overflow-hidden">
        <header className="h-16 bg-slate-900/60 border-b border-slate-800 px-6 flex items-center justify-between">
          <div className="relative w-96">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                if (activeTab !== "observations") setActiveTab("observations");
              }}
              placeholder="IP, Domain, Hash, CVE veya APT grubu ara..."
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-sm text-slate-200 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div className="flex items-center gap-3 text-xs">
            <span className="px-3 py-1.5 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              STIX 2.1 Şema Doğrulaması Aktif
            </span>
          </div>
        </header>

        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {activeTab === "dashboard" && (
            <>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                {kpiStats.map((kpi) => (
                  <div key={kpi.id} className="bg-slate-900 border border-slate-800 rounded-xl p-4">
                    <p className="text-xs text-slate-400">{kpi.title}</p>
                    <div className="flex items-end justify-between mt-2">
                      <span className="text-2xl font-bold text-white">{kpi.value}</span>
                      <span
                        className={`text-xs px-2 py-0.5 rounded ${
                          kpi.level === "critical"
                            ? "bg-rose-500/15 text-rose-400"
                            : "bg-cyan-500/15 text-cyan-400"
                        }`}
                      >
                        {kpi.change}
                      </span>
                    </div>
                  </div>
                ))}
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
                  <h2 className="text-sm font-semibold text-slate-200 mb-4 flex items-center gap-2">
                    <Activity className="w-4 h-4 text-cyan-400" />
                    Haftalık Toplanan Varlık (IoC) ve Kritik Tehdit Trendi
                  </h2>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={activityTrend}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="gun" stroke="#64748b" fontSize={12} />
                        <YAxis stroke="#64748b" fontSize={12} />
                        <Tooltip
                          contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }}
                        />
                        <Area type="monotone" dataKey="ioc" stroke="#06b6d4" fill="#06b6d4" fillOpacity={0.2} name="Toplam IoC" />
                        <Area type="monotone" dataKey="kritik" stroke="#f43f5e" fill="#f43f5e" fillOpacity={0.25} name="Kritik Tehdit" />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-200 mb-4 flex items-center gap-2">
                      <Globe className="w-4 h-4 text-cyan-400" />
                      Hedef Sektör Dağılımı
                    </h2>
                    <div className="space-y-4">
                      {targetSectors.map((item) => (
                        <div key={item.sektor}>
                          <div className="flex justify-between text-xs mb-1">
                            <span className="text-slate-300">{item.sektor}</span>
                            <span className="text-cyan-400 font-semibold">%{item.oran}</span>
                          </div>
                          <div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
                            <div className="bg-cyan-500 h-full rounded-full" style={{ width: `${item.oran}%` }} />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                  <div className="mt-6 p-3 rounded-lg bg-rose-500/10 border border-rose-500/20 text-xs text-rose-300 flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>Son 24 saatte APT29 kaynaklı CVE-2024-3400 taramalarında %21 artış saptandı.</span>
                  </div>
                </div>
              </div>
            </>
          )}

          {activeTab === "observations" && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
                  <h2 className="text-sm font-semibold text-white">Sızma Göstergeleri (Observations / IoC)</h2>
                  <div className="flex gap-1.5">
                    {["Tümü", "IPv4", "Domain", "URL", "File Hash", "CVE"].map((t) => (
                      <button
                        key={t}
                        onClick={() => setTypeFilter(t)}
                        className={`px-2.5 py-1 rounded text-xs ${
                          typeFilter === t
                            ? "bg-cyan-500 text-slate-950 font-semibold"
                            : "bg-slate-800 text-slate-300 hover:bg-slate-700"
                        }`}
                      >
                        {t}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-2.5 px-2">Tür</th>
                        <th className="py-2.5 px-2">Gösterge Değeri</th>
                        <th className="py-2.5 px-2">Tehdit Aktörü</th>
                        <th className="py-2.5 px-2">Risk Skoru</th>
                        <th className="py-2.5 px-2">Kaynak</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {filteredIndicators.map((item) => (
                        <tr
                          key={item.id}
                          onClick={() => setSelectedIoC(item)}
                          className={`cursor-pointer transition ${
                            selectedIoC.id === item.id ? "bg-cyan-500/10" : "hover:bg-slate-800/50"
                          }`}
                        >
                          <td className="py-3 px-2">
                            <span className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300 font-mono">
                              {item.type}
                            </span>
                          </td>
                          <td className="py-3 px-2 font-mono text-slate-200 max-w-[200px] truncate">
                            {item.value}
                          </td>
                          <td className="py-3 px-2 text-slate-300">{item.threatActor}</td>
                          <td className="py-3 px-2">
                            <span
                              className={`px-2 py-0.5 rounded font-bold ${
                                item.score >= 90
                                  ? "bg-rose-500/20 text-rose-400"
                                  : "bg-amber-500/20 text-amber-400"
                              }`}
                            >
                              {item.score}/100
                            </span>
                          </td>
                          <td className="py-3 px-2 text-slate-400">{item.source}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-cyan-400 flex items-center gap-2">
                  <FileCode2 className="w-4 h-4" />
                  STIX 2.1 Nesne Önizlemesi
                </h3>
                <p className="text-xs text-slate-300">{selectedIoC.description}</p>
                <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-[11px] text-emerald-400 overflow-x-auto font-mono">
                  {JSON.stringify(
                    {
                      type: "indicator",
                      spec_version: "2.1",
                      id: selectedIoC.id,
                      pattern: selectedIoC.pattern,
                      pattern_type: "stix",
                      confidence: selectedIoC.score,
                      labels: [selectedIoC.threatActor, selectedIoC.cve]
                    },
                    null,
                    2
                  )}
                </pre>
              </div>
            </div>
          )}

          {activeTab === "graph" && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
                <h2 className="text-sm font-semibold text-white mb-2">
                  Bilgi Grafiği (Knowledge Graph) — Düğümlere Tıklayarak İncele
                </h2>
                <svg viewBox="0 0 760 300" className="w-full h-72 bg-slate-950 rounded-lg border border-slate-800">
                  {graphEdges.map((edge, idx) => {
                    const s = graphNodes.find((n) => n.id === edge.from);
                    const t = graphNodes.find((n) => n.id === edge.to);
                    return (
                      <g key={idx}>
                        <line x1={s.x} y1={s.y} x2={t.x} y2={t.y} stroke="#334155" strokeWidth="2" />
                        <text
                          x={(s.x + t.x) / 2}
                          y={(s.y + t.y) / 2 - 6}
                          fill="#94a3b8"
                          fontSize="11"
                          textAnchor="middle"
                        >
                          {edge.label}
                        </text>
                      </g>
                    );
                  })}
                  {graphNodes.map((node) => (
                    <g
                      key={node.id}
                      onClick={() => setSelectedNode(node)}
                      className="cursor-pointer"
                    >
                      <circle
                        cx={node.x}
                        cy={node.y}
                        r={selectedNode.id === node.id ? 26 : 21}
                        fill={node.color}
                        fillOpacity="0.25"
                        stroke={node.color}
                        strokeWidth="2.5"
                      />
                      <text x={node.x} y={node.y + 38} fill="#e2e8f0" fontSize="11" textAnchor="middle">
                        {node.label}
                      </text>
                    </g>
                  ))}
                </svg>
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
                <span className="text-xs px-2.5 py-1 rounded bg-cyan-500/15 text-cyan-300">
                  {selectedNode.type}
                </span>
                <h3 className="text-base font-bold text-white">{selectedNode.label}</h3>
                <p className="text-xs text-slate-300 leading-relaxed">{selectedNode.detail}</p>
              </div>
            </div>
          )}

          {activeTab === "mitre" && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
              <div className="flex items-center justify-between mb-4">
                <h2 className="text-sm font-semibold text-white">MITRE ATT&CK Taktik & Teknik Isı Haritası</h2>
                <div className="flex items-center gap-3 text-xs text-slate-400">
                  <span className="flex items-center gap-1"><span className="w-3 h-3 rounded bg-emerald-500/30 inline-block" /> Düşük</span>
                  <span className="flex items-center gap-1"><span className="w-3 h-3 rounded bg-amber-500/30 inline-block" /> Orta</span>
                  <span className="flex items-center gap-1"><span className="w-3 h-3 rounded bg-rose-500/30 inline-block" /> Yüksek Yoğunluk</span>
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                {mitreMatrix.map((col) => (
                  <div key={col.tactic} className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-2.5">
                    <h3 className="text-xs font-bold text-cyan-400 uppercase tracking-wider border-b border-slate-800 pb-2">
                      {col.tactic}
                    </h3>
                    {col.techniques.map((tech) => {
                      const style =
                        tech.level === "high"
                          ? "bg-rose-500/20 border-rose-500/40 text-rose-200"
                          : tech.level === "medium"
                          ? "bg-amber-500/20 border-amber-500/40 text-amber-200"
                          : "bg-emerald-500/20 border-emerald-500/40 text-emerald-200";
                      return (
                        <div key={tech.code} className={`p-2.5 rounded border text-xs ${style}`}>
                          <div className="flex justify-between font-mono text-[11px] opacity-80">
                            <span>{tech.code}</span>
                            <span>{tech.hits} tespit</span>
                          </div>
                          <div className="font-medium mt-1">{tech.name}</div>
                        </div>
                      );
                    })}
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTab === "ai" && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 max-w-3xl mx-auto flex flex-col h-[460px]">
              <h2 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                <Bot className="w-4 h-4 text-cyan-400" />
                Yapay Zeka Tehdit Avcılığı & Rapor Özetleme Asistanı
              </h2>
              <div className="flex-1 overflow-y-auto space-y-3 p-3 bg-slate-950 rounded-lg border border-slate-800 mb-3">
                {messages.map((m, i) => (
                  <div
                    key={i}
                    className={`p-3 rounded-lg text-xs whitespace-pre-wrap max-w-[85%] ${
                      m.role === "user"
                        ? "bg-cyan-500/20 text-cyan-100 ml-auto border border-cyan-500/30"
                        : "bg-slate-900 text-slate-200 border border-slate-800"
                    }`}
                  >
                    {m.text}
                  </div>
                ))}
              </div>
              <form onSubmit={handleSendChat} className="flex gap-2">
                <input
                  type="text"
                  value={chatInput}
                  onChange={(e) => setChatInput(e.target.value)}
                  placeholder="Örn: 'Günlük tehdit özeti ver' veya 'APT29 için YARA kuralı yaz'..."
                  className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                />
                <button
                  type="submit"
                  className="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold rounded-lg text-xs flex items-center gap-1.5"
                >
                  <Send className="w-3.5 h-3.5" />
                  Gönder
                </button>
              </form>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}

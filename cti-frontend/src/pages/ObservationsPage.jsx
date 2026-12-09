import { useState } from "react";
import { FileCode2 } from "lucide-react";
import { stixIndicators } from "../data/mockStix.js";

export default function ObservationsPage({ searchQuery }) {
  const [typeFilter, setTypeFilter] = useState("Tümü");
  const [selectedIoCId, setSelectedIoCId] = useState(stixIndicators[0]?.id);
  const query = searchQuery.trim().toLowerCase();
  const filteredIndicators = stixIndicators.filter(item =>
    (typeFilter === "Tümü" || item.type === typeFilter) &&
    [item.value, item.threatActor, item.cve].some(value => String(value ?? "").toLowerCase().includes(query))
  );
  const selectedIoC = filteredIndicators.find(item => item.id === selectedIoCId) ?? filteredIndicators[0];
  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      <div className="min-w-0 lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <h2 className="text-sm font-semibold text-white">Sızma Göstergeleri (Observations / IoC)</h2>
          <div className="flex flex-wrap gap-1.5">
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
                    {filteredIndicators.length === 0 && <tr><td colSpan={5} className="p-6 text-center text-slate-400">Aramanıza uygun örnek kayıt yok.</td></tr>}
              {filteredIndicators.map((item) => (
                <tr
                  key={item.id}
                  onClick={() => setSelectedIoCId(item.id)}
                              onKeyDown={event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); setSelectedIoCId(item.id); } }}
                              tabIndex={0}
                  className={`cursor-pointer transition ${
                    selectedIoC?.id === item.id ? "bg-cyan-500/10" : "hover:bg-slate-800/50"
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

      <div className="min-w-0 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
        <h3 className="text-sm font-semibold text-cyan-400 flex items-center gap-2">
          <FileCode2 className="w-4 h-4" />
          Örnek STIX alanları (doğrulanmamış)
        </h3>
        {selectedIoC ? <>
            <p className="text-xs text-slate-300">{selectedIoC.description}</p>
        <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-[11px] text-emerald-400 overflow-x-auto font-mono">
          {JSON.stringify(
            {
              type: "indicator",
              spec_version: "2.1",
              id: selectedIoC.id,
              pattern: selectedIoC.pattern,
              pattern_type: "stix",
              labels: [selectedIoC.threatActor, selectedIoC.cve]
            },
            null,
            2
          )}
        </pre>
            </> : <p className="text-sm text-slate-400">Görüntülenecek kayıt yok.</p>}
      </div>
    </div>
  );
}

import { FileCode2 } from "lucide-react";
export default function PlannedPage({ page, onNavigate }) {
  return <section className="rounded-xl border border-dashed border-slate-700 bg-slate-900 p-6 sm:p-10 max-w-4xl">
    <FileCode2 className="w-8 h-8 text-slate-400 mb-4" />
    <h2 className="text-lg font-semibold">Bu ekran henüz geliştirilmedi</h2>
    <p className="mt-2 text-sm text-slate-300">{page.description}.</p>
    <p className="mt-2 text-sm text-slate-400">Frontend geliştirme planı: Aşama {page.stage}. Şimdilik yalnızca navigasyon kaydı mevcut; veri veya işlem sunulmuyor.</p>
    <button type="button" onClick={() => onNavigate("dashboard")} className="mt-6 rounded-lg border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800">Genel Bakışa Dön</button>
  </section>;
}

import { Shield, Network, Database, Lock, ArrowRight, Eye, EyeOff } from "lucide-react";
import { useState } from "react";
import ApiConnectionCheck from "../components/ApiConnectionCheck.jsx";

export default function LoginPage({ onDemo, apiResult, onCheckApi, onLogin, busy, notice }) {
  const [showPassword, setShowPassword] = useState(false);

  function handleSubmit(event) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const email = String(data.get("email")).trim();
    const password = String(data.get("password"));
    form.elements.namedItem("password").value = "";
    setShowPassword(false);
    void onLogin(email, password);
  }

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 lg:grid lg:grid-cols-2 font-sans">
      <section className="relative overflow-hidden border-b border-slate-800 bg-gradient-to-br from-slate-900 via-slate-950 to-cyan-950/40 p-8 sm:p-12 lg:border-b-0 lg:border-r lg:p-16 flex flex-col justify-between gap-12">
        <div className="flex items-center gap-3">
          <div className="rounded-xl border border-cyan-400/30 bg-cyan-400/10 p-3"><Shield className="h-8 w-8 text-cyan-400" /></div>
          <div><h1 className="font-bold text-xl tracking-wide">CTI PLATFORM</h1><p className="text-xs text-slate-400">CYBER THREAT INTELLIGENCE</p></div>
        </div>
        <div className="max-w-xl">
          <p className="text-xs tracking-widest font-semibold text-cyan-400 mb-5">İSTİHBARAT · ANALİZ · BAĞLAM</p>
          <h2 className="text-4xl sm:text-5xl font-bold leading-tight">Tehdit verilerinden<br/><span className="text-cyan-300">anlamlı istihbarata.</span></h2>
          <p className="mt-6 text-slate-400 leading-relaxed">STIX 2.1 ve TAXII tabanlı tehdit istihbaratı yönetimi. Gözlemler, tehditler, zafiyetler ve ilişkiler için merkezi çalışma alanı.</p>
          <div className="grid gap-4 mt-10">
            {[[Network, "İlişkisel istihbarat", "Tehditleri ve bağlantılarını keşfet"], [Database, "Yapılandırılmış veri", "STIX nesneleri ve kaynak bilgileri"], [Lock, "Erişim yönetimi", "Rol ve organizasyon temelli güvenlik hedefi"]].map(([Icon, title, detail]) => (
              <div key={title} className="flex gap-3 items-center"><div className="rounded-lg bg-slate-800/70 p-3"><Icon className="w-5 h-5 text-cyan-400" /></div><div><p className="text-sm font-medium">{title}</p><p className="text-xs text-slate-400">{detail}</p></div></div>
            ))}
          </div>
        </div>
        <p className="text-xs text-slate-500">STIX 2.1 / TAXII 2.1 · Geliştirme sürümü</p>
      </section>
      <section className="flex items-center justify-center p-6 sm:p-12">
        <div className="w-full max-w-md">
          <div className="text-xs text-amber-300 border border-amber-500/25 bg-amber-500/10 inline-block rounded-md px-3 py-1.5 mb-6">Geliştirme API’si · Test hesabı</div>
          <div className="mb-6"><ApiConnectionCheck result={apiResult} onCheck={onCheckApi} /></div>
          <h2 className="text-3xl font-bold">Oturum açın</h2>
          <p className="text-sm text-slate-400 mt-2 mb-6">Güvenli çalışma alanınıza erişin.</p>
          <form onSubmit={handleSubmit} className="space-y-5" autoComplete="on">
            <p className="text-xs text-slate-400">Yalnızca daha önce oluşturulan test uygulaması hesabını kullanın. PostgreSQL parolanızı girmeyin.</p>
            <div>
              <label htmlFor="email" className="block text-sm font-medium mb-2">E-posta adresi</label>
              <input id="email" name="email" type="email" autoComplete="username" required maxLength={254} placeholder="demo@example.invalid" className="w-full rounded-lg border border-slate-700 bg-slate-900 p-3 text-sm outline-none focus:border-cyan-400" disabled={busy} />
            </div>
            <div>
              <label htmlFor="password" className="block text-sm font-medium mb-2">Parola</label>
              <div className="relative">
                <input id="password" name="password" autoComplete="current-password" required maxLength={128} type={showPassword ? "text" : "password"} placeholder="••••••••••••" className="w-full rounded-lg border border-slate-700 bg-slate-900 p-3 pr-12 text-sm outline-none focus:border-cyan-400" disabled={busy} />
                <button type="button" onClick={() => setShowPassword(v => !v)} aria-label={showPassword ? "Parolayı gizle" : "Parolayı göster"} className="absolute right-3 top-3 text-slate-400"><span className="sr-only">{showPassword ? "Gizle" : "Göster"}</span>{showPassword ? <EyeOff className="w-5 h-5"/> : <Eye className="w-5 h-5"/>}</button>
              </div>
            </div>
            <button type="submit" disabled={busy} className="w-full rounded-lg bg-cyan-400 py-3 text-sm font-semibold text-slate-950 disabled:opacity-50">{busy ? "İşlem sürüyor…" : "Giriş yap"}</button>
            {notice && <p role="status" className="text-sm text-amber-300">{notice}</p>}
          </form>
          <div className="flex items-center gap-3 my-6 text-xs text-slate-500"><span className="flex-1 h-px bg-slate-800"/>TASARIM ÖNİZLEMESİ<span className="flex-1 h-px bg-slate-800"/></div>
          <button type="button" onClick={onDemo} disabled={busy} className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 py-3 font-semibold text-sm text-slate-950 focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-cyan-400">Demo arayüzünü aç <ArrowRight className="w-4 h-4"/></button>
          <p className="mt-4 text-xs text-slate-500 leading-relaxed">Demo modu yalnızca örnek verileri gösterir. Kimlik doğrulaması veya yetkilendirme sağlamaz.</p>
        </div>
      </section>
    </main>
  );
}

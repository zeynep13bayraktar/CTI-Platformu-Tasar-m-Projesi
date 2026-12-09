import { Component } from "react";

export function LoadingView({ full = false }) {
  return <div role="status" aria-live="polite" className={`${full ? "min-h-screen" : "min-h-40"} flex items-center justify-center bg-slate-950 text-slate-300 rounded-lg p-6`}><span>Çalışma alanı yükleniyor…</span></div>;
}

// Failed lazy imports are cached by React; a reload requests a fresh application.
export default class LoadBoundary extends Component {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (!this.state.failed) return this.props.children;
    return <section role="alert" className="rounded-lg border border-rose-500/30 bg-slate-900 text-slate-100 p-6 space-y-3">
      <h2 className="text-lg font-semibold">Ekran yüklenemedi</h2>
      <p className="text-sm text-slate-300">Sayfayı yeniden yükleyebilirsin. Demo oturumu kapanır, yerel görünüm tercihleri korunur.</p>
      <div className="flex flex-wrap gap-2"><button type="button" onClick={() => window.location.reload()} className="rounded-lg bg-cyan-700 px-3 py-2 text-sm">Sayfayı yenile</button>
      {this.props.showExit !== false && this.props.onExit && <button type="button" onClick={this.props.onExit} className="rounded-lg border border-slate-600 px-3 py-2 text-sm">{this.props.exitLabel ?? "Giriş ekranına dön"}</button>}</div>
    </section>;
  }
}

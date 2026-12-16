import { useState } from 'react';
import { UserRound, Settings, Shield, Monitor, Database } from 'lucide-react';
import { defaults, startPages } from '../data/preferences.js';
import { profileView } from '../data/profileView.js';
const panel='rounded-xl border border-slate-800 bg-slate-900 p-4 sm:p-5 space-y-4';
const selectClass='w-full mt-2 rounded-lg border border-slate-700 bg-slate-950 p-2.5 text-sm text-slate-100';
const button='rounded-lg border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800';
export default function SettingsPage({preferences,onPreferencesChange,saveStatus,onNavigate,canNavigate,identity,expiresAt,apiResult,access,onCheckApi}) {
  const [tab,setTab]=useState('profile');
  const [confirmReset,setConfirmReset]=useState(false);
  const view = profileView(identity,access,apiResult?.state);
  const currentAccess = view.profile;
  const accessStatus = currentAccess ? 'Sunucudan doğrulandı' : view.kind === 'demo' ? 'Demo — doğrulanmadı' : view.kind === 'checking' ? 'Kontrol ediliyor…' : 'Doğrulanamadı';
  const profileName = currentAccess?.email ?? (view.kind === 'demo' ? 'Demo ziyaretçi' : 'Profil doğrulaması bekleniyor');
  const change=(key,value)=>onPreferencesChange({...preferences,[key]:value});
  return <div className="space-y-4">
    <div className="flex flex-wrap gap-2" role="group" aria-label="Ayar kategorileri">
      {[['profile','Profil',UserRound],['preferences','Arayüz tercihleri',Settings],['security','Oturum ve güvenlik',Shield]].map(([id,label,Icon])=><button key={id} type="button" aria-pressed={tab===id} onClick={()=>{setTab(id);setConfirmReset(false);}} className={`${button} flex items-center gap-2 ${tab===id?'bg-cyan-500/15 text-cyan-300 border-cyan-500/40':'text-slate-300'}`}><Icon className="w-4 h-4"/>{label}</button>)}
    </div>
    {tab==='profile'&&<section className={panel}>
      <div className="flex items-center gap-4"><div className="rounded-xl bg-cyan-500/10 border border-cyan-500/30 p-4"><UserRound className="w-8 h-8 text-cyan-300"/></div><div><h2 className="text-xl font-semibold">{profileName}</h2><p className="text-sm text-amber-300">{currentAccess ? "Doğrulanmış test API hesabı" : accessStatus}</p></div></div>
      <dl className="grid sm:grid-cols-2 gap-3">{[['Görüntülenen profil',currentAccess ? `Kullanıcı #${currentAccess.user_id}` : view.kind === 'demo' ? 'Demo ziyaretçi' : 'Doğrulanmadı'],['E-posta',currentAccess?.email ?? 'Doğrulanmış bilgi yok'],['Organizasyon',currentAccess ? `${currentAccess.organization_name} (#${currentAccess.organization_id})` : 'Doğrulanmadı'],['Rol ve etkin izinler',accessStatus],['Oturum türü',identity ? 'Test API oturumu' : 'Yerel frontend önizlemesi'],['API erişim profili',accessStatus]].map(([label,value])=><div key={label} className="rounded-lg border border-slate-800 bg-slate-950 p-3"><dt className="text-xs text-slate-400">{label}</dt><dd className="mt-2 text-sm break-words">{value}</dd></div>)}</dl>
      <p className="text-sm text-slate-400">{identity ? "Kimlik /auth/me, rol ve izinler /auth/access yanıtından alınır. Profil birincil organizasyonu gösterir; atanmış roller ile etkin izinler aynı şey değildir. Yönetim ekranları yetkiye göre salt okunur özetler sunar. Menü görünürlüğü sunucu yetkilendirmesinin yerine geçmez." : "Bu profil gerçek bir IAM hesabını temsil etmez. Yönetim ekranlarındaki kullanıcı kayıtları örnektir."}</p>
      {currentAccess && <div className="grid sm:grid-cols-2 gap-3">
        {[['Atanmış roller',currentAccess.assigned_roles],['Etkin izinler',currentAccess.effective_permissions]].map(([label,values])=><div key={label} className="rounded-lg border border-slate-800 bg-slate-950 p-3"><h3 className="text-sm font-semibold">{label} ({values.length})</h3>{values.length ? <ul className="mt-2 space-y-1 text-sm text-cyan-300">{values.map(value=><li key={value} className="break-words">{value}</li>)}</ul> : <p className="mt-2 text-sm text-slate-400">Kayıt yok.</p>}</div>)}
      </div>}
      {identity && <button type="button" className={button} disabled={apiResult?.state === 'checking'} onClick={onCheckApi}>Erişim profilini yenile</button>}
      {canNavigate("users") && <button className={button} onClick={()=>onNavigate('users')}>{identity ? 'Kullanıcı ve üyelik özeti →' : 'Kullanıcılar kataloğu →'}</button>}
    </section>}
    {tab==='preferences'&&<>
      <section className={panel}><div className="flex gap-2 items-center"><Monitor className="w-5 h-5 text-cyan-300"/><h2 className="font-semibold">Görünüm ve çalışma alanı</h2></div>
        <p className="text-sm text-slate-400">Koyu renk paleti korunur. Yoğunluk, çalışma alanının dış boşluklarını ve navigasyon satırlarını değiştirir.</p>
        <div className="grid md:grid-cols-2 gap-4">
          <label className="text-sm">Görünüm yoğunluğu<select className={selectClass} value={preferences.density} onChange={e=>change('density',e.target.value)}><option value="standard">Standart</option><option value="compact">Kompakt</option></select></label>
          <label className="text-sm">Başlangıç sayfası<select className={selectClass} value={preferences.startPage} onChange={e=>change('startPage',e.target.value)}>{startPages.map(([id,label])=><option key={id} value={id} disabled={!canNavigate(id)}>{label}{!canNavigate(id)?" (şu anda erişilemez)":""}</option>)}</select><span className="block mt-1 text-xs text-slate-400">Bir sonraki girişte uygulanır.</span></label>
          <label className="text-sm">Başlangıçta sol menü<select className={selectClass} value={preferences.sidebar} onChange={e=>change('sidebar',e.target.value)}><option value="open">Açık</option><option value="closed">Gizli</option></select><span className="block mt-1 text-xs text-slate-400">Bir sonraki girişte uygulanır.</span></label>
          <label className="flex items-start gap-3 rounded-lg border border-slate-700 p-3 text-sm"><input type="checkbox" className="accent-cyan-400 mt-1" checked={preferences.reducedMotion} onChange={e=>change('reducedMotion',e.target.checked)}/><span>CSS hareketlerini azalt<span className="block mt-1 text-xs text-slate-400">CSS animasyonları ve geçişleri azaltır. Grafik kütüphanesinin JavaScript animasyonlarını kapsamaz. Sistem tercihi de dikkate alınır.</span></span></label>
        </div>
      </section>
      <section className={panel}><div className="flex items-center gap-2"><Database className="w-5 h-5 text-cyan-300"/><h2 className="font-semibold">Yerel tercihlerin saklanması</h2></div><p className="text-sm text-slate-400">Yalnızca dört görünüm ve navigasyon tercihi bu tarayıcıda saklanır. Parola, token, gerçek profil veya rol kaydı saklanmaz. Bu ayarlar hesaplar veya cihazlar arasında eşitlenmez.</p>
        {saveStatus!==null&&<p role="status" className={saveStatus?'text-emerald-300 text-sm':'text-amber-300 text-sm'}>{saveStatus?'Tercihler bu tarayıcıya kaydedildi.':'Tarayıcı depolaması kullanılamadı. Tercihler yalnızca bu sayfa oturumunda geçerli.'}</p>}
        {!confirmReset?<button className={button} onClick={()=>setConfirmReset(true)}>Varsayılan ayarlara dön</button>:<div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 space-y-3"><p className="text-sm text-amber-200">Dört arayüz tercihi varsayılana döndürülsün mü? İstihbarat kayıtları ve oturum etkilenmez.</p><div className="flex gap-2"><button className={button} onClick={()=>{onPreferencesChange(defaults);setConfirmReset(false);}}>Sıfırla</button><button className={button} onClick={()=>setConfirmReset(false)}>Vazgeç</button></div></div>}
      </section>
    </>}
    {tab==='security'&&<section className={panel}><h2 className="font-semibold">Oturum ve erişim durumu</h2><div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-200">{identity ? "Test API oturumu; tam IAM ve üretim güvenliği henüz tamamlanmadı." : "Demo oturumu gerçek kimlik doğrulama veya yetkilendirme sağlamaz."}</div><dl className="grid sm:grid-cols-2 gap-3">{[['Kimlik doğrulama',identity ? (apiResult?.message ?? 'Test API hesabı') : 'Demo — doğrulanmadı'],['Oturum tokenı',identity ? 'Yalnızca bellekte tutulur' : 'Oluşturulmuyor'],['Yerel oturum bitişi',identity ? new Date(expiresAt).toLocaleString('tr-TR') : 'Uygulanmaz'],['Gerçek rol ve izinler',accessStatus],['Parola değiştirme','Kullanılamıyor'],['Çok faktörlü doğrulama','Bu test entegrasyonunda yok'],['Sayfa yenileme','Yerel oturum sonlanır']].map(([label,value])=><div key={label} className="rounded-lg bg-slate-950 p-3"><dt className="text-xs text-slate-400">{label}</dt><dd className="mt-1 text-sm">{value}</dd></div>)}</dl>{canNavigate("health") && <button className={button} onClick={()=>onNavigate('health')}>Sistem Sağlığı →</button>}</section>}
  </div>;
}

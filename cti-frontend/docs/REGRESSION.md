# Aşama 14 — Regresyon ve güncelleme

## Güncelleme

Aşama 13 başarıyla tamamlanmış çalışma kopyasını yedekleyin. Aşama 14 ZIP içeriğini **proje köküne** birleştirin; `src`, `public`, `docs`, `tests`, `package.json`, `.gitignore`, `index.html`, `README.md` bu seviyededir. Mevcut `node_modules` ve `package-lock.json` korunabilir. ZIP birleştirme eski dosyaları otomatik silmez.

Aşağıdaki dosyalar birleştirilmiş aşama 13 kodunun import/referans kontrolünde kullanılmayan eski bileşenler veya şablon varlıklarıdır. Kendi eklediğiniz kod bunları kullanmıyorsa yedekten sonra kaldırın:

- `src/pages/ObservationsPage.jsx`
- `src/pages/PlannedPage.jsx`
- `src/data/mockStix.js`
- `src/App.css`
- `src/assets/hero.png`
- `src/assets/react.svg`
- `src/assets/vite.svg`
- `public/icons.svg`

`src/index.css`, `src/workspacePreferences.css`, `src/main.jsx` ve `public/favicon.svg` silinmemeli. `assets` klasörü boş kalabilir. `public/favicon.svg` yeni platform simgesi ile güncellenmiştir. Tam temiz kaynak ZIP'i bu eski dosyaları içermez.

## Terminal testleri

```powershell
npm.cmd test
npm.cmd run build
npm.cmd run lint
npm.cmd run preview
```

`npm.cmd test`: 39 test; Node yerleşik test runner. Bunlar veri, navigasyon, filtreleme ve hesaplama testleridir, tarayıcı veya güvenlik testi değildir. Build ve lint bu ortamda çalıştırılmamıştır; bağımlılıklar yoktur. Önce build çıktısını ve özellikle minified chunk uyarısını kontrol edin. Code splitting uyarının kesin olarak kaybolacağını garanti etmez. Uyarı sınırı bilinçli olarak değiştirilmemiştir. Lint mevcut yapılandırmaya göre sonuç üretir; uyarı/hata varsa ayrı incelenmelidir.

## Tarayıcı kontrolü (derlenmiş sürüm)

- Login ekranı ve demo giriş, çıkış, sayfa yenileme; gerçek parola/token üretilmediği.
- Tüm 6 navigasyon grubundaki 29 ekran (28 preview ve 1 ertelenmiş AI).
- Dashboard 7/14/30 gün, arama ve filtreler, nesne detay sekmeleri ve eski sürüm.
- 29 sayfanın ikonları; global aramada Kullanıcılar/KULLANICILAR/kullanicilar, e-posta, rol, kaynak, kayıt numarası ve STIX araması. Katalog bağlantıları ilgili ekranı açar, kaydı otomatik seçmez.
- IoC, zafiyet CVSS filtreleri, rapor referansları, Graph 1/2/3 adım, MITRE renkleri.
- Veri yönetimi, paylaşım, IAM, audit ve health sekmeleri, sayfalama, detay panelleri.
- Profil ayarları, görünüm yoğunluğu, menü, başlangıç sayfası, sıfırlama ve kalıcılık.
- F12 Network → JS, önbellek devre dışı: sayfayı yenile, ilk açılış istekleri ile demo giriş ve ilk modül geçişlerindeki yeni istekleri karşılaştır. Vite ortak chunk'ları tekrar kullanılabilir.
- İsteğe bağlı hata testi: yeni bir modülün JS isteğini tarayıcı geliştirici araçlarıyla engelle, hata panelini kontrol et; engeli kaldırıp sayfayı yenile. Giriş ekranından tekrar başla. Bunu normal kullanımda yapma.
- Mobil görünüm ve klavye ile ana içeriğe geçiş; büyük ekran ve kompakt görünüm.

## GitHub

Kendi çalışma kopyanı test et. Önceki klon duruyorsa yeniden klonlama gerekmez. Kaynak dosyalar, lockfile, testler ve dokümantasyonu mevcut repo içindeki frontend dizinine aktar. `.gitignore` kurallarını repo kökündeki mevcut kurallarla birleştir; eskisini silme. Değişiklikleri ve hassas bilgi bulunmadığını kontrol et, commit/push. `node_modules`, `dist`, DPAPI, gerçek parola/token veya veritabanı yedeklerini yükleme. Bu paket git geçmişi içermez; mevcut `.git` klasörüne dokunma.

# CTI Platform — Frontend

STIX 2.1 / TAXII 2.1 odaklı tehdit istihbaratı platformunun React arayüzü. Bu sürüm, birinci dönem için hazırlanmış **salt okunur frontend önizlemesidir**; gerçek API bağlantısı, oturum doğrulama, erişim yetkisi, yayınlama ve canlı sağlık ölçümü sağlamaz. AI modülü ikinci dönem için ayrılmıştır.

## Kurulum (Windows PowerShell)

Node.js sürümü kilit dosyasındaki Vite 8.4.1 ile uyumlu olmalıdır: `^20.19.0 || >=22.12.0`. Node.js ve npm kurulu olmalıdır.

```powershell
node -v
npm.cmd -v
npm.cmd ci
npm.cmd test
npm.cmd run build
npm.cmd run dev
```

Terminalde bildirilen yerel URL'yi açın (genellikle http://localhost:5173). Demo arayüzünü aç butonunu kullanın. Gerçek hesap veya parola kullanmayın. Derlenmiş sürümü denemek için `npm.cmd run preview` (varsayılan port genellikle 4173) kullanın. Mevcut kurulum üzerine güncelleme yaparken bağımlılıklar değişmemişse `npm.cmd ci` tekrar gerekmez.

## Mimari

- `src/App.jsx`: demo oturumu ve görünüm tercihleri; çalışma alanını dinamik yükler.
- `src/Workspace.jsx`: menü, başlık, sayfa seçimi ve arama.
- `src/config/navigation.js`: merkezi navigasyon tanımları (29 ekran; AI ertelenmiş).
- Gelişmiş Arama: sayfa/modül, seçili demo yönetim kayıtları ve STIX sonuçları; nesne filtreleri yalnızca STIX sonuçlarına uygulanır.
- `src/config/pageRegistry.js`: sayfa kimlikleri ve dinamik import'lar (13 çalışma alanı modülü).
- `src/pages/`: araştırma, yönetim ve ayar ekranları.
- `src/components/`: ortak nesne detayları, menü, başlık ve yükleme/hata bileşeni.
- `src/data/`: sentetik senaryolar, filtreleme, graf ve görünüm tercihleri.
- `tests/regression.test.js`: bağımlılık gerektirmeyen Node testleri (39 test).
- `docs/INTEGRATION.md`: mevcut API ve önerilen entegrasyon yol haritası.
- `docs/REGRESSION.md`: güncelleme, temizlik ve tarayıcı doğrulaması.

React.lazy ve Suspense ile çalışma alanı ve sayfa modülleri ihtiyaç duyuldukça yüklenir. Ortak bağımlılıklar Vite tarafından ortak parçalara ayrılabilir. Gerçek derleme boyutu ve ilk yükleme davranışı yerel ortamda ölçülmelidir.

## Veri ve güvenlik sınırları

Demo kataloğu 48 benzersiz nesne, 49 sürüm içerir. Dashboard dönemsel özetleri ve yönetim senaryoları aynı eksiksiz veri kümesini temsil etmez. Sistem sağlığı ekranı veri işleme demosunu paylaşır. Demo tarihi 8 Aralık 2026'dır; canlı ölçüm değildir. STIX örnekleri resmi doğrulayıcıdan geçirilmemiştir. Gerçek risk skoru ve saldırı tespiti gösterilmez. Yalnızca dört görsel tercih localStorage'da saklanır. Demo oturumu sayfa yenilenince kapanır.

API entegrasyonu öncesi gerçek parola, token, DPAPI dosyası, `.env`, veritabanı yedeği veya özel anahtar repoya konmamalıdır. `node_modules` ve `dist` yeniden üretilebilir; kaynak repoya eklenmemelidir. `npm.cmd run lint` mevcut Oxlint yapılandırmasını kullanır; bu sürümde lint ve Vite derlemesi yerel ortamda ayrıca doğrulanmalıdır.

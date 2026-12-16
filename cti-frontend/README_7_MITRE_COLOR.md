# Aşama 7 — Canlı MITRE renkli matris restorasyonu

Kullanıcı önceki renkli MITRE tasarımını tercih ediyor. Canlı API bağlantısı sırasında düz listeye dönüşen görünüm, eski `src/pages/MitrePage.jsx` tasarımı temel alınarak geri getirildi; demo sayfası değiştirilmedi. Initial Access rose, Execution amber, Persistence emerald korunur. Diğer bilinen taktikler shortname ile kategorik renklendirilir; bilinmeyenler slate. Renkler risk/tespit/kapsama değildir; bazı kategoriler aynı rengi kullanabilir.

## Kurulum
React'i durdur; yerel değişiklik varsa `src/pages/LiveGraphMitrePage.jsx` yedeğini al. ZIP'i radyal grafik paketi uygulanmış `cti-frontend` köküne çıkar. Yeni npm bağımlılığı yok. PG 55432 ve optimize API 8003 açık kalır. Backend, grafik bileşeni ve yerleşim, RLS, DPAPI ve API istemcisi değişmez.

```powershell
node --test tests/*.test.js
npm.cmd run build
npm.cmd run dev -- --host 127.0.0.1
```

154/154 Node test (146 önceki +8 yeni) gerçekten geçti; iki JSX TypeScript parser kontrolü geçti. Gerçek Vite build ve tarayıcı görünümü henüz doğrulanmadı.

## Değişiklikler
- `src/components/LiveMitreMatrix.jsx`: eski renkli kartlara benzer matris, gerçek taktik sütunları, isim/ATT&CK ID/STIX ID arama, taktik filtresi, gerçek matris sayaçları, alt teknik etiketi, seçili kart vurgusu.
- `src/data/liveMitreMatrix.js`: sabit taktik renkleri, istemci içi filtre ve benzersiz teknik/eşleşme sayıları. Yalnız API'den dönmüş nesneler kullanılır. Eski sentetik ilişki sayıları geri getirilmez. Matrisin tamamı yatay kaydırılabilir, tek taktik seçilince kartlar responsive grid.
- `src/pages/LiveGraphMitrePage.jsx`: yalnız canlı MITRE render bölümü ve import değişti. API'nin boş, limit_exceeded, hata ve oturum korumaları aynı; mevcut JSON detay isteği korunur. Matris değişiminde filtreler ve detay sıfırlanır; arama/taktik değişiminde detay kapanır.
- `tests/live-mitre-matrix.test.js`: 8 yeni veri/renk/filtre/sayaç testi. Tarayıcı etkileşim testi değildir.

## Kabul
Demo/Analyst ile üç gerçek matris, eski üç taktik rengini ve diğer taktik renklerini, arama, taktik filtresi, gerçek sayaçlar, JSON detayını, matris değişiminde filtre/detay sıfırlanmasını kontrol et. Foreign boş, API kesintisinde sentetik fallback yok, önizleme eski haliyle, radyal ilişki ağı değişmeden çalışır. Aşama 7 açık, 6/15 (%40); kullanıcı radyal görünümü beğendi ancak tüm son işlevsel kontrollerin çıktısı yok. MITRE görünümü ve fonksiyonları onaylanınca 8 Dashboard'a geç. MITRE gate 15 Aralık 2026 17:38:36 +03 sona erer; gerekirse daha önce doğrulanmış renewal prosedürü, yeni güvenlik kuralı yok.

# Aşama 7 — OpenCTI ilhamlı radyal ilişki ağı

Bu paket 7. aşamanın mevcut canlı grafik sayfasının veya önceki iki sütunlu görsel revizyonunun üzerine uygulanabilir. Backend/API/SQL/DPAPI ve MITRE ekranı değişmez. Kaynak ilhamı: https://filigran.io/docs/opencti/use/analyze/graphs/ — kendi SVG uygulamamız, OpenCTI kodu kopyalanmamıştır.

## Kurulum
React terminalinde Ctrl+C; `cti-frontend` proje kökünde kendi yerel değişikliklerin varsa özellikle LiveGraphMitrePage.jsx dosyasını yedekle. ZIP'i doğrudan bu köke çıkar, dosya değiştirme uyarılarını onayla. Yeni npm bağımlılığı yok.

```powershell
node --test tests/*.test.js
npm.cmd run build
npm.cmd run dev -- --host 127.0.0.1
```

Beklenen 146 test / 146 pass / 0 fail (133 eski + 13 radyal yerleşim testi; önceki 10 sütun testi aynı dosyada değiştirilir). Yerelde Node v22.16.0 ile gerçekten çalıştırıldı; iki JSX TypeScript parser sözdizimi kontrolünden geçti. Vite build ve gerçek tarayıcı/işaretçi davranışı bu ortamda doğrulanmadı.

PG cti_api_dev 55432 ve optimize API 8003 açık kalabilir (`python -m uvicorn api.stix_graph_mitre_fast_dev:app --host 127.0.0.1 --port 8003 --workers 1 --no-access-log`).

## Davranış
- Merkez büyük daire, çevresindeki benzersiz STIX kimlikleri eliptik radyal düzende daha küçük simgeli daireler. Sabit, tekrarlanabilir düzen; force simulation yok.
- Her gerçek ilişki ayrı yönlü çizgi; paralel ilişkiler ayrı eğriler, öz ilişki loop. Giden camgöbeği, gelen amber. Tam ilişki listesi ve yönleri korunur. Aynı komşunun API tarafından döndürülen güncel görünür sürümü tek düğüm olarak çizilir; API'nin aynı STIX kimliği için aynı sürümü döndürdüğü varsayımı.
- Düğüm click / Enter / Space mevcut JSON detay işlevi, komşuyu merkez yapma alttaki listeden. Düğüm/çizgi hover ile ilişki etiketleri; tüm etiketleri göster/gizle kontrolü. Kısaltılmış adlar için title ve tam ilişki listesi. Fazla paralel bağlantıda etiketlerin çakışması mümkün.
- Zoom %65–250, Sığdır sıfırlar; arka plan pointer drag ile pan. Yeni merkezde viewport sıfırlanır. Düğümler tek tek sürüklenmez, çok adımlı genişletme yok, mouse wheel/pinch zoom yok. Dar ekranda metin küçük olabilir; yakınlaştır ve kaydır. Grafik yalnız mevcut en fazla 20 API kenarını gösterir, tam ağ veya tüm ilişki sayısı değildir. Demo önizleme eski halinde kalır.

## Son doğrulama
CyberAv3ngers ve farklı bir merkez seç. 18 kenar varsa 18 çizginin yönleri ve tam adları listeyle tutarlı olmalı; benzersiz nesne sayısı ilişki sayısından az olabilir. Zoom +/- ve Sığdır, arka plan drag, etiket toggle ve hover, düğüm JSON / klavye, alttan Merkez yap; MITRE 3 matris, Analyst/Foreign izolasyonu ve önceki aşama 7 tarayıcı kontrollerini tamamla. Görsel veya işlev sorunu varsa ekran görüntüsü ve konsol hatasını paylaş (token/parola yok). Başarı sonrası 7 kapanır ve 8 Dashboard'a geçilir.

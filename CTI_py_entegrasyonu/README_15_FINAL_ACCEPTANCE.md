# T167 — Son yerel entegrasyon kabulü

## Mevcut durum
T164, T165 ve düzeltilmiş T166 operatör çıktılarında başarılı. T166'nın geçici clone ve rolleri kaldırıldı, saklanan 55433 prova snapshot'ı ve ACL'leri değişmedi; ana DB ve HBA da değişmedi. T167 henüz gerçek Windows ortamında çalışmadı. Bu paket yeni migration, enrollment, HBA değişikliği, restore, veri toplama, erişim onayı veya servis başlatma yapmaz.

## Çalıştırma
ZIP'teki iki Python dosyasını ve bu README'yi backend köküne çıkar. Önceki T14/T15 dosyaları, gerçek worker kaynak dosyası, dört SQL ve özel kabul kayıtları yerinde kalmalı. 5432 ana DB açık; 55432 önceki durumunda; 55433, Uvicorn, Vite, tarayıcı ve diğer ana DB istemcileri/yazıcıları kapalı. Önceden kabul edilmiş testleri yeniden çalıştırma.

```powershell
python -m unittest -q test_cti15_final_acceptance
python .\cti15_final_acceptance.py
```

12 test OK beklenir. `ACCEPT-LOCAL-E2E-15` yalnız belirtilen yerel kabul kapsamını onaylıyorsan yaz. MAIN postgres parolasını yerelde gir. Uygulama veya prova DB parolası istenmez. Hata durumunda dur; eski migration/enrollment veya kabul betiklerini tekrar çalıştırma, özel dosyaları silme.

- T167A: T159/160/163/164/165/166 kabul zincirini ve T157/158 saklanan prova kayıtlarını karşılaştırır. Önceki kabul kayıtları yerel kanıtlardır, imzalı bağımsız denetim değildir.
- T167B: dört kanıtlanmış SQL dosyası, T159 **migration öncesi** yedek dosyalarının boyut/hash değerleri, gerçek worker kaynak ve core eşitliği, mevcut validator 3.3.2 sürümü. Yeni yedek veya geri yükleme yapmaz.
- T167C: T165 salt okunur ana DB doğrulamasını yeniden kullanır: DB/cluster kimliği, 59 tablo fingerprint snapshot, sequence, katalog, rol/üyelik, ek ACL, gerçek kimlik ve kasa, HBA ve pasif MITRE. Tekrar servis/HTTP testi değildir.
- T167D: 31.799 STIX nesnesi ve sürümü, bir kullanıcı, altı devre dışı kaynak, bekleyen queued/validated iş, lease ve TAXII collection sayısı sıfır; son ana DB/HBA snapshot kontrolü ve dinleyicilerin kapalı olması. 55433 açılmaz; prova bütünlüğü T166E2 kabul kaydından gelir.
- T167E: yalnız başarılı kontrollerden sonra özel `stage15_final_local_accepted.json` oluşturur (T159 klasörü). Mevcut kaydın üzerine yazmaz.

Başarı satırı:
```
STAGE 15 LOCAL E2E ACCEPTED - 15 STAGES COMPLETE; PRODUCTION DEPLOYMENT NOT CERTIFIED
```

## Kabul sınırları
Bu, 15 numaralı **yerel entegrasyon planının** kapanışıdır; üretim dağıtımı, canlı dış TAXII çekimi, sürekli worker scheduler/servisleri, gerçek MITRE onayı ve lisans bildirimlerinin UI'da korunması, yeniden dağıtım, otomatik tarayıcı testi, DB kesintisi, geniş concurrency/load/stress, yeni kalıcı hesapla tam kurtarma provası veya yeni final yedek kabulü değildir. T166 iki bağlantılı belirli READ COMMITTED senaryosu ve gerçek worker fonksiyonları ile yerel fixture testidir. T164 tarayıcı sonucu operatör beyanıdır. Bir STIX sürümünün görünmesi beklenir. Bu sınırlar bilinçli olarak korunur.

## Normal yerel kullanım (T167 sonrasında)
Backend kökünde .venv aktifken `python .\cti14_main_runtime.py --serve`; frontend kökünde `npm.cmd run dev -- --host 127.0.0.1 --port 5173 --strictPort`. Tarayıcı `http://127.0.0.1:5173`. Gerçek hesap ile giriş. API 8003, ana PostgreSQL 5432; dev 55432 ayrı, prova 55433 normal kullanım için gerekli değil. Kapatmak için iki terminalde Ctrl+C. Eski `api.monitoring_dev:app` ve doğrudan 5432'ye bağlanan worker CLI'larını normal runtime ile karıştırma. Yeni kullanıcı, parola rotasyonu, kaynak aktivasyonu, MITRE onayı ve deployment ayrı kontrollü iş akışları gerektirir.

## Paylaşım ve yedek
Git'e gerçek DPAPI kasa/kimlik dosyası, gerçek e-posta, parola, token, DB dump, rol dökümü, canlı HBA dosyası, özel kabul kayıtları ve logları yükleme. T159 yedeği migration ve gerçek hesap öncesidir; tam güncel kurtarma yedeği değildir. Güncel ana DB ve rol/kimlik kurtarma stratejisi, ayrı güvenli yedek ve geri yükleme testi, sonraki değişikliklerden önce planlanmalıdır. Kasa Windows DPAPI kullanıcı bağlamına bağlıdır; başka Windows hesabı/makineye kopyalayarak çalışacağını varsayma. Paket yeni yedek oluşturmaz.

Yerel test: 12 yeni + 15 T165 + 22 düzeltilmiş T166 = 49 unittest OK, Python syntax check. Gerçek Windows/PG/DPAPI T167 çalıştırması bekleniyor; test burada sadece saf Python kontrol mantığını doğrular.

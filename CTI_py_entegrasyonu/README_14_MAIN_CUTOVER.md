# T160 — Ana veritabanına kontrollü SQL migration

**Bu program 5432 / cti_platformu_vt üzerinde kalıcı değişiklik yapar.** T159 read-only hazırlığı başarılı olmadan çalıştırma. 55432 dev ve 55433 prova DB'lerine bağlantı veya yazma yapılmaz. Gerçek kullanıcı, parola kasası, MITRE onayı, FastAPI/React yayını yapılmaz.

## Kurulum
ZIP içindeki iki Python dosyasını backend köküne çıkar, README bilgi amaçlıdır. Önceki bütün T14 Python/SQL dosyalarını ve yerel kabul kayıtlarını koru. Dört özgün SQL'i tek başına çalıştırma; program hash'lerini doğrulayıp yalnızca hedef korumasını bellekte değiştirir. T159 yedeklerini koru. FastAPI, React, Collector/Validator/Importer ve pgAdmin dahil ana cluster'daki diğer bütün istemcileri kapat. Ana PG 5432 ve dev PG 55432 açık, prova PG 55433 kapalı olmalı. `.venv` aktifken:

```powershell
python -m unittest -q test_cti14_main_cutover
python .\cti14_main_cutover.py
```

15 test OK. Yalnız ana PostgreSQL postgres parolan istenir. Gerçek migration'ı kabul ediyorsan `APPLY-MAIN-SQL-14` yaz. Programı kapatma, başka istemci başlatma. Parola, yedek, private JSON veya rol SQL dosyası paylaşma.

## Beklenen kontrol zinciri
- T160A: T159 kabul zinciri, 3 yedek dosyasının boyut/hash'i, 4 özgün SQL hash'i, 5432 system identifier, DB OID, data directory, PG18, bootstrap postgres, güncel source snapshot ve ACL. Yazma transaction'ında kimlik ve snapshot yeniden kontrol edilir, 56 CTI tablosu ACCESS EXCLUSIVE NOWAIT ile kilitlenir; bakım penceresinde başka istemci bulunmamalıdır.
- T160B: foundation; T152 kabul katalog/veri/roller/sequence ile eşleşme, unbound denial. T160C: pipeline; T155 kabul snapshot eşleşmesi. Dört SQL dosyasının body'leri korunur. Sadece T149V ile kabul edilen 16 explicit owner-default ACL vs NULL gösterimi normalize edilir; kaynak raw ve resolved ACL değişmemelidir. Ana DB'deki ACL yeniden yazılmaz.
- T160D: MITRE evidence yeniden hesaplanır, manifest karşılaştırılır. T157 kabul snapshot'ı ile eşleşme; yalnız gate/event'in yeni zaman/UUID değerleri farklı olabilir. İki tablonun tek satırlık inactive kayıtları, aynı zaman alanları, 1 saatlik süre, geçersizleştirme nedeni, aktör, event tutarlılığı ve ACL/RLS ayrıca kontrol edilir. Default ACL değişmemeli. 56 eski + 3 yeni tablo, 102 fonksiyon, 304 RLS politikası, 61 trigger, 10 uygulama rolü, 20 izin; mevcut 31.799 STIX nesnesi/sürümü ve sıfır kullanıcı korunur. Dört dosya tek transaction içinde; tüm kontrollerden sonra COMMIT isteği.
- T160E: bağlantı context manager başarıyla COMMIT etti. T160F: yeni salt okunur bağlantıda postcommit snapshot, raw catalog ve extra ACL önceki transaction ile aynı, inactive gate ve unbound denial tekrar kontrol edilir.
- Son başarı: `STAGE 14 MAIN SQL MIGRATION VERIFIED - MITRE INACTIVE; REAL ACCOUNT AND RUNTIME ACCEPTANCE PENDING`

## Hata ve kurtarma sınırı
T159 klasöründe `main_migration_intent.json` ilk SQL'den önce, `main_migration_precommit.json` commit'ten önce, `main_migration_accepted.json` yalnızca postcommit doğrulamadan sonra oluşturulur. Dosyalar üzerine yazılmaz; önceden bir deneme kaydı varsa yeniden çalıştırma engellenir. Bunlar yerel imzasız kayıtlardır. Hata olursa tam redakte terminal çıktısını gönder. Hiçbir marker/DB/rol silme, setval veya otomatik restore yapma. Transaction abort'unda sequence nextval değerleri ilerlemiş olabilir; commit bağlantısı kesilirse commit sonucu belirsiz olabilir. Salt okunur teşhisle gerçek durum belirlenmeden yeniden çalıştırılmaz. T159 yedekleri güncel mantıksal yedeklerdir, yeniden restore edilmemiştir ve rol parolaları içermez; fiziksel/WAL/PITR yedeği değildir. Bakım penceresi zorunludur; program yeni dış istemcileri işletim sistemi seviyesinde engellemez. 55432/55433 kullanılmaz.

## Test kapsamı
15 yerel saf Python/mock testi, syntax, gerçek dört SQL'in hash'i ve guard uyarlamaları, ZIP CRC. Gerçek PostgreSQL 18 üzerinde yeni tek-transaction cutover akışı burada çalıştırılmadı. Ayrı T152/T155/T157 kurulumlarının gerçek Windows prova kabulü ve T158 HTTP kabulü kullanılır. Birleşik transaction ilk kez kullanıcı ortamında çalışacak. Kontroller tutmazsa commit istenmez. Production runtime, gerçek kullanıcı enrollment, HBA efektif kuralı, tarayıcı kabulü, MITRE onayı/lisans/ingestion eşzamanlılığı açık konulardır.

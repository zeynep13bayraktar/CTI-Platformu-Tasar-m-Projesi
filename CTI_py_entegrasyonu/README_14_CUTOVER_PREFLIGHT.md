# T159 — Ana DB kontrollü geçiş hazırlığı (salt okunur)

T158 gerçek Windows/PG18/DPAPI kabulü tamamlandı (18 test OK, T158A0–G PASS). T159 hiçbir SQL migration çalıştırmaz, hiçbir rol/kullanıcı yaratmaz, MITRE onayı vermez. 55433 kapalı kalır, 55432 kullanılmaz. Bu adımın amacı **ilk gerçek ana DB değişikliğinden önce** güncel bir geri dönüş noktası ve kanıt zinciri hazırlamaktır. Önceki restore provası tekrarlanmaz.

## Çalıştırma
İki Python dosyasını ve README'yi backend köküne çıkar. Önceki T14 Python/SQL dosyalarını koru. FastAPI, React, Collector/Validator/Importer, pgAdmin ve ana PostgreSQL cluster'ındaki diğer tüm istemci bağlantıları kapalı; 5432 ve 55432 açık; 55433 kapalı. `.venv` aktif.

```powershell
python -m unittest -q test_cti14_cutover_preflight
python .\cti14_cutover_preflight.py
```

12 test OK. Onay `PREPARE-MAIN-14`; yalnızca ana PostgreSQL postgres parolası istenir. Prova parolasına ihtiyaç yok. Parola, dump, SQL role definitions, JSON veya HBA bilgisi paylaşma. Tam redakte terminal çıktısını gönder. Başarıya ulaşmadan sonraki migration çalıştırılmaz. Başarısızsa dosya/DB silme veya körlemesine tekrar çalıştırma.

## Kanıtlar ve güvenlik sınırı
- T159A: gerçek ana sunucu kimliği (system identifier, DB OID, path, PG18, loopback 5432), bootstrap postgres, read-only bağlantı, başka client yok, HBA dosyası parse hatası yok. HBA kontrolü etkili ilk eşleşen kuralın veya gerçek aktör bağlantısının doğrulanması değildir. T149/T152/T155/T157/T158 kayıtları ile güncel main snapshot; T149 ACL hash'leri, T157/T158 aynı 59 tablo snapshot'ı, rol/izin sayıları, mevcut tablolarda izin verilen IAM değişiklikleri dışındaki veri özeti, membership, 4 SQL hash'i. Prova kapalı; T158 kayıtları kullanılır, provanın bugünkü durumu tekrar canlı okunmaz. Kayıtlar yerel kanıttır, imzalı değildir.
- T159B: yeni `main_before_cutover.dump`, `roles_without_passwords.sql`, `archive_catalog.txt`. pg_dump -Fc --create ve pg_dumpall --roles-only --no-role-passwords yalnız ana cluster'dan okur. pg_restore -l ve pg_restore -f NUL arşivi DB bağlantısı olmadan okur. SHA-256, boyutlar. Yeni arşiv gerçekten geri yüklenmemiştir; önceki T149V restore kabulünün yerini tutmaz. Rol parolaları, fiziksel cluster, WAL/PITR, diğer DB'ler, servis ayarları veya DPAPI kasaları bu mantıksal yedeğin kapsamı değildir.
- T159C: güncel ana DB kontrol edilen snapshot ve ACL alanları, sunucu kimliği ve SQL hash'leri tekrar karşılaştırılır. Bu tüm sunucu/işletim sistemi değişikliklerinin kanıtı değildir. Bakım penceresinde başka yazıcı olmaması zorunludur.
- T159D: `%LOCALAPPDATA%\ELS_CTI_stage14_rehearsal\80c8d1a405b4d64f\main_cutover_t159\cutover_ready.json` ve yedekler yerel, özel kalır. Dosya üzerine yazılmaz. Başarısız hazırlıkta dizin korunur.

Başarı: `STAGE 14 MAIN CUTOVER PREPARED - BACKUP VERIFIED READABLE; NO MIGRATION APPLIED`

## Sonraki gerçek migration için sözleşme (bu paket uygulamaz)
1. Ana cluster ve DB OID, T159 snapshot, yedek hash'leri ve SQL hash'lerini hemen yeniden doğrula. Diğer istemcileri kapalı tut. 55432/55433 değişmez. Gerçek ana DB yazımı için ayrı açık onay; sadece aynı dört SQL içeriğinin hedef koruması bilinçli uyarlanır, eski clone SQL'leri asla tek başına çalıştırılmaz. 
2. Foundation, Pipeline, MITRE evidence, inactive policy sıralaması; ana DB üzerinde rollback/commit sınırı, mevcut 16 owner-default ACL gösterim farkını etkili izinler olarak karşılaştır, 56 eski tablo verisi ve izinleri (sadece iki rol, bir izin, iki rol-izin bağlantısı), yeni 3 tablo, 6 yeni okuma fonksiyonu ve 2 MITRE trigger fonksiyonu, 29 yeni politika, 13 trigger, 4 NOLOGIN owner rolü. Mevcut kullanıcı/üyelik yok, mevcut STIX 31799 korunur. MITRE gate inactive. Yeni event timestamp'leri farklı olabilir; geri yükleme snapshot'ı birebir kopyalanmaz.
3. PostgreSQL sequence nextval rollback'te geri alınmayabilir. COMMIT öncesi kontrol başarısız olursa transaction rollback ve salt okunur fark incelemesi; otomatik setval, DROP DB, restore yok. COMMIT sonucu belirsiz ise tekrar çalıştırma; önce gerçek durum kontrolü. Geri dönüş için ana DB'yi silmek veya rol dump'ını doğrudan replay etmek yerine izole kurtarma/karşılaştırma ve açıkça onaylanmış geri dönüş planı. Ana rol dump'ı password verifier içermez. Bu aşama tam sunucu felaket kurtarma kabulü değil.
4. Ayrı kalıcı uygulama runtime/config, gerçek kullanıcı ve SCRAM login/actor binding, yalnız gerçek kullanıcı parolalarının yerel DPAPI ile korunması, yetki onayı ve kullanıcı yaşam döngüsü; test fixture'ları ve geçici token'lar taşınmaz. Henüz gerçek kullanıcı sayısı 0. `/dev/actor-check` production yüzeyine otomatik alınmaz. API için HBA etkili kural, minimum ACL, prod runtime hedef koruması, TCP/uvicorn ve React kabulü gerekli. MITRE gerçek aktivasyonu, lisans bildirimi, eşzamanlı ingestion ve external export ayrı konular; varsayılan kapalı.

12 yerel saf Python test ve syntax/ZIP kontrolü; Windows canlı çalıştırması henüz yok. PostgreSQL 18 pg_restore belgesi: https://www.postgresql.org/docs/18/app-pgrestore.html ; pg_dump: https://www.postgresql.org/docs/18/app-pgdump.html ; pg_dumpall: https://www.postgresql.org/docs/18/app-pg-dumpall.html .

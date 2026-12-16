# Aşama 14 — kalıcı okuma fonksiyonlarının yetkili SQL aktör provası

T152A–E kullanıcı tarafından gerçek Windows/PostgreSQL ortamında başarılı doğrulandı; 11 foundation birim testi OK. `app_foundation_rehearsal.json` oluşturuldu. 80c8d1a405b4d64f içindeki 55433 prova DB'de beş `_app` fonksiyonu ve Audit Reader katalog rolü kurulu, gerçek kullanıcı yok. 5432'de migration yok; 55432 kapsam dışı.

## Kurulum
ZIP içindeki üç dosyayı backend köküne kopyala. Önceki stage14 Python dosyalarını değiştirme/silme. Normal API, UI, collector/validator/importer, pgAdmin bağlantıları kapalı; 5432 ve 55432 açık, 55433 kapalı ve boş. .venv aktif.

```powershell
python -m unittest -q test_cti14_app_actor_proof
python .\cti14_app_actor_proof.py
```

11 yeni saf Python testi beklenir. `PROVE-APP-14`, MAIN postgres parolası (salt okunur), SECOND rehearsal postgres parolası. Parolaları paylaşma. SQL ayrıca çalıştırılmaz. Program mevcut ikinci cluster'ı kendisi açıp kapatır. Önceki restore/foundation tekrar edilmez. Disk alanı gerekir: mevcut prova DB'nin geçici mantıksal DB kopyası aynı cluster içinde oluşturulur (yeni initdb/restore yok).

## Kontroller
- T153A: doğrulanmış foundation marker'ındaki ana ve prova snapshot'ları tekrar eşleşmeli. Yalnız 55433'te, rastgele `cti14act_<16 hex>` adlı DB, mevcut prova DB template'iyle oluşturulur; OID + açıklama marker'ı, PUBLIC CONNECT kaldırılır. Başka prova DB bağlantısı veya eski proof clone varsa durur.
- T153B: clone içindeki tek READ COMMITTED transaction'da üç yeni password-null LOGIN rolü ve actor binding, iki organizasyon, üç yapay kullanıcı, Viewer rolleri. `SET LOCAL SESSION AUTHORIZATION` gerçek actor OID/SESSION_USER yolunu sınar; network login/DPAPI/HTTP değildir. Tüm profiller ve etkin izinler, üç summary fonksiyonunun yetkisiz reddi kontrol edilir. Aktör isimleri ve fixture kullanıcılar yalnız clone testinde kullanılır. Üç yapay rol transaction sonunda rollback edilir; mevcut login hesapları değişmez.
- T153C: iki farklı organizasyonda farklı grup/hesap/sahiplik/audit sayıları. Admin yalnız clone'da yapay authority fixture'ları ekler; bu authority bootstrap mekanizmasının ürün kabulü değildir. Doğrudan Audit Reader ataması reddedilmeli. Her organizasyon için yedi privileged rol (Org Administrator, Marking Manager, IAM Manager, Membership Manager, Group Manager, Role Catalog Manager, Audit Reader) gerçek request/approve RPC'leri ile üç ayrı aktör üzerinden onaylanır. 14 onay; her organizasyonda birleşik yetkilerle scope/count ve audit projection/metadata redaction, NULL org dışlama, doğrudan audit ACL reddi. Her rolün tek başına bütün endpoint matrisini veya pozitif share/TAXII export'u kanıtlamaz. Mevcut STIX/marking kuralı değiştirilmez.
- T153D: 14 onay gerçek revoke RPC ile iptal edilir; aynı SQL aktörleri Viewer olarak kalır, üç summary reddedilir. HTTP token testi değildir.
- T153E: tek transaction rollback, OID+marker eşleşen geçici DB DROP (FORCE yok); clone sequence artışları silinen clone'da kalır. Retained rehearsal snapshot (data, sequences, katalog, ACL, roller) tekrar karşılaştırılır. Cluster OID sayacı gibi fiziksel durumlar eşitlik kapsamında değildir.
- T153F: 55433 kapatılır, ana DB önce/sonra salt okunur karşılaştırması. Başarılıysa `app_actor_proof.json` yerel marker oluşturulur.

Final: `STAGE 14 APP AUTHORIZED SQL ACTORS VERIFIED - CLONE REMOVED; MAIN UNCHANGED`

FAIL olursa tekrar çalıştırmadan tam çıktı ve yazılan clone adını gönder. Zorla kapanma/CREATE-COMMENT aralığında hata clone kalıntısı bırakabilir; ana/prova/test DB silme, otomatik toplu DROP yapma. Marker/parola/dump gönderme. Önceki başarısız prova klasörünü kullanma.

## Kanıt ve sınırlar
11 yeni saf Python birim testi yerelde çalıştı, Python syntax ve ZIP CRC doğrulandı. Gerçek PostgreSQL/Windows çalıştırması bekliyor. SQL aktör testi gerçek uygulama hesabı, DPAPI, HTTP, browser, MITRE production review veya pipeline acceptance değildir. Aşama 14 açık. Sonraki: pipeline/marking için gerçek kaynak kanıt ve kalıcı yetki kararı; app kimlik/credential ve API uyarlaması; izole HTTP kabulü; gerçek ana DB güncel yedek, kontrollü migration ve geri dönüş planı. Ana DB'ye yazı yok.

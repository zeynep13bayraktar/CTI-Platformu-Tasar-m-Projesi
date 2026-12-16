# Aşama 14 — kalıcı uygulama okuma altyapısının prova kurulumu

Kapsam: doğrulanmış ikinci restore kopyası (80c8d1a405b4d64f, 55433) üzerinde ilk kalıcı SQL bileşenlerinin kurulması. Bu **ana DB migration'ı değildir**. 5432 yalnız salt okunur fingerprint kontrolü; 55432'ye bağlantı yok. Önceki `verified_acl_recheck.json` gerekir. Eski prova/teşhis/ACL Python dosyaları değiştirilmez. Doğrulanmış kopya ya da ana DB değişmişse durur; marker silinmez. 

## Kurulum
Dört dosyayı backend köküne kopyala. Normal API, UI, collector, validator, importer ve pgAdmin DB istemcileri kapalı; 5432 ve 55432 açık, 55433 boş. .venv aktif.

```powershell
python -m unittest -q test_cti14_app_foundation
python .\cti14_app_foundation.py
```

11 yeni saf Python testi beklenir. `REHEARSE-APP-14`, ana postgres parolası (yalnız okuma), ikinci prova postgres parolası. Parolaları, yerel marker veya dump paylaşma. Betik yalnız doğrulanmış ikinci prova cluster'ını başlatır/durdurur. SQL dosyası doğrudan psql ile çalıştırılmaz; Python transaction yönetir. Ana DB ve 55432'ye SQL yazılmaz.

## Kapsam ve kontrol
- Önceki gerçek testlerde doğrulanan 4.4.G/4.6.B/10/11/12 SQL gövdeleri yeniden kullanıldı; dev-only isimler yeni `_app` isimlerine çevrildi, fixture ve dev kurulum kontrolleri çıkarıldı, yeni hedef guard eklendi. Beş yeni fonksiyon: `v2_auth_self_profile_app`, `v2_auth_self_access_app`, `sharing_governance_summary_app`, `iam_summary_app`, `audit_summary_app`. Üç ayrı NOLOGIN/NOINHERIT/NOBYPASSRLS sahibi, 18 yeni SELECT politikası, sınırlı column grants. `v2_privileged_expected` yalnız Audit Reader eklemesi; yeni rol ve mevcut `audit.read` bağlantısı, atama yok. Mevcut `v2_can_read_version`, marking, TAXII export, trigger ve tablo tanımları değişmez. Mevcut dev API kodu `_dev` fonksiyonları beklediğinden bu provaya bağlanmaz.
- T152A: ana ve prova snapshot/ACL değerleri kabul marker'ıyla aynı ve önceki karşılaştırma tekrar eşleşir. Bu, kullanıcıdan eski testleri yeniden elle çalıştırmasını istemez; write öncesi zorunlu drift kontrolüdür.
- T152B: aynı write transaction içinde hedef port/path/actor/isolation, mevcut tablo/sequence, sütun, fonksiyon, politika, rol/üyelik ve seçili ACL kontrolleri. Eski 56 tablonun tüm kayıtları aynen korunur; yalnız yeni Audit Reader ve role_permissions satırı eklenebilir. `roles_id_seq` normal artışı hariç sequence değerleri korunur. Yeni fonksiyon sahipleri/EXECUTE ACL, yeni owner güvenli rol özellikleri, unbound postgres ve tenant_reader altında tüm yeni fonksiyonların fail-closed davranışı. Gerçek yetkili actor pozitif testi bu pakette yok.
- T152C: kontroller geçtiğinde yalnız prova DB transaction commit. T152D: commit sonrası snapshot, eski veri hash'leri ve rol sayıları. T152E: 55433 durur ve ana DB read-only önce/sonra karşılaştırması. Başarılıysa `app_foundation_rehearsal.json` yazılır.
- Final: `STAGE 14 APP READ FOUNDATION REHEARSED - MAIN UNCHANGED; AUTHORIZED ACTOR TESTS PENDING`

Hata durumunda tam çıktıyı gönder, yeniden çalıştırma. Transaction hatası rollback olsa bile `roles_id_seq` ilerlemiş olabilir; commit sonrası hata halinde değişiklik kalmış olabilir. 5432/55432 veya prova klasörünü silme, marker'ı silme, guard'ı gevşetme. 55433 başlatma/durdurma normal çalışma dosyalarını değiştirir. Ana DB snapshot kapsamı geçmiş testlerdeki mantıksal kontrollerdir, fiziksel eşitlik değildir.

## Yerel kanıt ve açık işler
11 yeni saf Python test çalıştı, Python syntax/ZIP bütünlüğü kontrol edildi; gerçek PostgreSQL 18/Windows çalıştırması yok. Önceki dev pozitif testleri yeni `_app` isimleri ve gerçek ana ortam için pozitif kabul yerine geçmez. Kalan: ayrı app actor/credential config ve gerçek LOGIN/OID/DPAPI ayrımı, prova aktörleriyle yetki verilmesi/geri alma ve izolasyon; pipeline için gerçek yetki tasarımı; MITRE unknown marking için kaynak kanıtı ve onay (fail-closed kalır); normal API ve frontend entegrasyon provası; güncel ana DB yedeği, migration/geri dönüş planı, kontrollü ana DB uygulaması ve 14/15 kabulü. Ana DB sıfır uygulama kullanıcısına sahiptir; test hesapları taşınmaz. 13/15 (%86,7) ana aşama tamamlanmış, 14 açık. 

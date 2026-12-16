# Aşama 14 — Ana DB yedek ve geri yükleme provası (bootstrap rol düzeltmesi)

## Önceki deneme ve düzeltme
İlk gerçek denemede 7 birim testi, T146/T147/T148 başarılı; rol SQL replay sırasında `permission denied to grant privileges as role "postgres"`, `cti_ingest_service` için ADMIN OPTION hatası. Restore başlamadı, T149/T150 çalışmadı. İlk prova cluster durduruldu, yerel dizin `070108370843f514` korundu. Kaynak yazma işlemi yapılmadı; son fingerprint kontrolü o turda yok. PostgreSQL 18’de GRANTED BY için bootstrap superuser istisnası nedeniyle yeni cluster kaynakla aynı bootstrap rol adına ihtiyaç duyuyor. Bu düzeltme ana DB ve yeni cluster üzerinde `postgres` OID 10, SUPERUSER ve LOGIN doğrular. Yeni cluster initdb `-U postgres` ile kurulur, parola ayrı/yeni. Orijinal roles_without_passwords.sql korunur; yalnız yeni kopyada tam olarak bir bağımsız CREATE ROLE postgres (veya quoted eşdeğeri) satırı çıkarılır; tüm ALTER ROLE ve GRANT ifadeleri, grantor dahil, aynen bırakılır. ON_ERROR_STOP korunur, eksik/çift satırda durur. İlk başarısız cluster tekrar kullanılmaz veya silinmez; yeni rastgele dizin ve yeni yedek oluşturulur. 5432 ve 55432 üzerinde restore yok. Yeni T148A rol SQL replay kontrolü; T149 tüm role özelliklerini (postgres dahil) ve membership grantor adlarını da karşılaştırır.

## Kapsam
16 Aralık 2026 T140–T145 ana ve dev çıktıları başarılı. Ana DB `cti_platformu_vt:5432` PostgreSQL 18.7, 56 tablo, 94 fonksiyon, 275 RLS politikası, 48 trigger, 0 kullanıcı/aktör binding. Dev DB 55432: 61 tablo, 105 fonksiyon, 305 policy, 68 trigger, 3 test kullanıcı. Her iki DB 31.799 STIX nesnesi ve sürümü, 31.796 policy, 3 policiesiz sürüm, 31.795 unknown-marking sürümü, 6 devre dışı kaynak, 25 raw document, 5 run, 401 service event. Ana DB authority/custodian/request/grant yok. Sayısal eşitlik içerik eşitliği değildir. Bu prova ana DB'nin kendi yedeğini kullanır; dev DB'den veri aktarmaz.

Bu paket migration değildir. Ana DB'de ve mevcut dev cluster'da DDL/DML, role assignment, marking izni veya kullanıcı kurulumu yapmaz. Yalnızca yeni ayrı PostgreSQL cluster'ında (55433, loopback) restore yapar. Yeni cluster durdurulup sonraki prova için korunur. Yedek/role SQL dosyası/cluster içeriği hassas olabilir; GitHub'a, sohbete veya bulut klasörüne yükleme. Rollerin parola doğrulayıcıları `--no-role-passwords` ile dışarıda bırakılır; role dosyası yine gizli konfigürasyon içerebilir. Bu, tüm cluster'ın şifreli tam felaket kurtarma yedeği değildir.

## Hazırlık ve tek çalıştırma
- FastAPI, React, collector/validator/importer ve ana DB bağlantılarını kapat (pgAdmin dahil). Ana PostgreSQL 5432 ve dev 55432 açık kalabilir. 55433 boş olmalı. Başka bir servisi durdurma. LocalAppData'da yedek, restore ve loglar için yeterli boş disk alanı olmalı.
- ZIP'i ayrı klasöre çıkar, içindeki üç dosyayı backend köküne kopyala. Önceki prova betiği, onun test dosyası ve README değiştirilir; normal API kaynakları değişmez.
- Windows backend terminali, aktif `.venv` ve mevcut psycopg:

```powershell
python -m unittest -q test_cti14_restore_rehearsal
python .\cti14_restore_rehearsal.py
```

İlk komut 13 saf Python kontrolü çalıştırır, DB'ye bağlanmaz. İkinci komut `REHEARSE-14`, ana DB postgres parolası, initdb için **yeni ve ayrı** rehearsal admin parolası (iki kez), sonra aynı yeni parolayı bir kez daha ister. Parolaları terminalde gizli gir; asla gönderme. Kullanıcı girişi initdb'nin kendi prompt'udur. Yeni cluster'ın rastgele dizini ve admin role adı (postgres) çıktıdan kaydedilir. Betik yalnız kendi oluşturduğu cluster'ı başarıyla başlatmışsa durdurur; hiçbir veritabanını silmez.

## Çıktı
T146 main read-only snapshot; T147 gerçek custom dump ve parolasız role tanımları, archive catalog; T148 yeni cluster path/port/role/loopback guard; T148A rol SQL replay; T149 56 CTI tablosunda satır sayısı/içerik fingerprint, sequence last_value/is_called, seçili schema/ACL ve global rol/üyelik kontrolleri; T150 kaynak önce/sonra aynı kontroller; T151 yeni cluster durdu, dosyalar korundu. Son satır:

`STAGE 14 BACKUP RESTORE REHEARSAL VERIFIED - NO MIGRATION APPLIED`

Yalnız tam terminal durum çıktısını gönder; dump, role SQL, server.log, parola/token/payload paylaşma. Hata halinde mesajı (varsa hassas kısımlarını redakte ederek) gönder; aynı komutu körlemesine tekrar etme, cluster/dump silme, 5432 veya 55432 üzerinde restore yapma. Kaynak ve clone veritabanı adı aynı olduğundan port ve cluster path kritik; normal API'yi 55433'e bağlama. `pg_ctl` start hatasında yeni cluster'ın durumu ayrıca kontrol edilmelidir; betik başka servisi kapatmaz.

## Doğrulama sınırları
Kaynak ve restore `REPEATABLE READ READ ONLY` snapshot, source postgres loopback/port guard, clone rastgele bootstrap admin/path guard. Custom tablespace varsa durur. 56 CTI tablosu satır içeriklerinin sıralanmış MD5 özetleri, sequence durumları, şema/ACL katalog projeksiyonlarının SHA-256 hash'leri, rol özellikleri ve üyelik seçenekleri karşılaştırılır. Role OID ve parola doğrulayıcıları karşılaştırılmaz (yeni cluster), role grantor isimleri karşılaştırılır; tüm DB/cluster ayarları karşılaştırılmaz. Bu fiziksel byte-level eşitlik, tüm veritabanı dış nesnelerinin veya rol parolalarının restore kabulü değildir. Tabloların mevcut 56 sayısı veya sıfır user/binding durumu değişirse betik durur. Ana DB snapshot'ta başka client backend varsa durur. Rol/sequence değişiklikleri için diğer yazıcıları durdurmak gerekir. Ana veritabanı için alınan dump yerelde saklanır; gerçek migration öncesinde yeni yedek ve uygulanabilir geri dönüş planı ayrıca gerekir.

Hazırlama ortamında 13 saf Python unit test (7 önceki + 6 yeni) ve syntax compile başarılı; Windows, PostgreSQL 18 restore, initdb locale, rol/grant restore davranışı burada çalıştırılmadı. Gerçek T146–T151 kabulü kullanıcı ortamında bekliyor.

## Sonraki aşama
- self profile/access, dar IAM/sharing/audit özetleri kalıcı migration adayları; mevcut test güvenlik guard'ları ve fixture testleri doğrudan kopyalanmaz. Audit Reader yönetişimli rol ve policy/ACL uyarlaması gerekir.
- Pipeline grant/invalidation ve MITRE inceleme mekanizması kalıcı yetki ve provenance tasarımıyla ayrıca uyarlanmalı. Dev grant, geçici gate, test hesapları ve DPAPI verisi taşınmaz. Ana DB unknown marking fail-closed kalır; gerçek kanıt ve onay olmadan açılmaz. Admin bootstrap için gerçek aktörler ve yönetişim gereklidir.
- 55433 provası üzerinde kalıcı migration, gerçek aktör/credential target ayrımı, güvenlik ve geri dönüş testleri yapılmadan 5432'ye kurulum yok. Yeni production yerel API config'i mevcut test API dosyaları/DPAPI'den ayrılacak. Yüzde 13/15 (%86,7), bu prova 14 kabulü değildir.

# Aşama 14 — mevcut restore kopyasının ACL doğrulaması

Önkoşul: bootstrap fix ve relation diagnostic dosyaları kurulu; ikinci prova `%LOCALAPPDATA%/ELS_CTI_stage14_rehearsal/80c8d1a405b4d64f` korunmuş. Kullanıcı T149D0–D4 çıktısında 225/225 relation, yalnız `catalog:relations`, 16 ACL farkı (8 tablo, 8 sequence) doğruladı. Diğer snapshot özetleri eşleşti. Kaynak teşhis önce/sonra değişmedi. İlk başarısız prova kullanılmaz.

Önceki sorgu `ARRAY(SELECT ... FROM unnest(relacl))` ile NULL ve boş ACL'yi aynı `[]` olarak gösteriyor. PostgreSQL 18 ACL NULL iken hardwired acldefault uygulanır, non-NULL boş ACL iken uygulanmaz. Kaynak: https://www.postgresql.org/docs/18/ddl-priv.html , https://www.postgresql.org/docs/18/functions-info.html , https://www.postgresql.org/docs/18/catalog-pg-default-acl.html .

## Çalıştırma
ZIP içindeki üç dosyayı backend köküne kopyala. Önceki restore ve diagnostic dosyalarını değiştirme. API, React, collector/validator/importer ve diğer DB yazıcıları/pgAdmin bağlantıları kapalı; PG 5432 ve 55432 açık; 55433 boş. `.venv` aktif.

```powershell
python -m unittest -q test_cti14_acl_acceptance
python .\cti14_acl_acceptance.py
```

13 yeni saf Python testi beklenir. `VERIFY-ACL-14`, MAIN postgres parolası, sonra ikinci prova (80c8...) postgres parolası. Parolaları paylaşma. Betik sadece belirtilen ikinci cluster'ı başlatır/durdurur. Yeni dump/restore/initdb, DB DDL/DML, GRANT/REVOKE, migration yok. `pg_restore -l` sadece mevcut arşiv kataloğunu okur. 55432'ye bağlanılmaz. Prova yerel çalışma/log dosyaları değişebilir.

## Kontroller
- T149V0: mevcut ana DB read-only baseline. Orijinal snapshot guard'ları (56 CTI tablo, sıfır users/bindings, postgres bootstrap OID 10, port/path, loopback, repeatable read, başka ana DB client yok) korunur.
- T149V1: 225 relation'ın tüm ACL dışı alanları aynı; tam olarak raporlanan 16 nesnede ana ACL açıkça yalnız postgres sahibi varsayılan hakları, prova ACL gerçekten SQL NULL olmalı. `acldefault('r'/'s',owner)` yalnız NULL için; boş dizi asla varsayılana çevrilmez. Tüm relation'ların çözülmüş ACL metinleri (grantee, grantor, izinler, grant option) eşit olmalı. Başka ham ACL/NULL farkı kabul edilmez. RLS/owner/reloptions değişikliği reddedilir.
- T149V2: diğer mevcut catalog, data, sequence, role ve üyelik karşılaştırmaları aynen kalır. Ek olarak column/function/schema ACL NULL durumları ve pg_default_acl katalog projeksiyonu aynı olmalı. Ek bir fark görülürse durur, güvenlik gevşetilmez. Prova tekrar snapshot kontrolü.
- T150V: güncel ana DB tekrar snapshot, ham ve ek ACL'ler dahil önce/sonra aynı.
- T151V: prova güvenle kapandı. Ardından yerelde yeni `verified_acl_recheck.json` (parolasız kontrol özetleri) oluşturulur. Önceki `verified.json` üretilmez. Final:

`STAGE 14 RETAINED RESTORE RECHECK VERIFIED - NO MIGRATION APPLIED`

Sonuçları gönder; marker/dump/role SQL/log/parola paylaşma. FAIL olursa tekrar denemeden hata çıktısı; herhangi bir cluster/DB silme, 5432/55432 restore etme.

## Sınırlar
Bu mevcut kaynak ve korunmuş restore kopyasının güncel mantıksal karşılaştırmasıdır. İlk restore başlangıç snapshot'ı diskte bulunmadığı için geçmiş T150 geriye dönük kanıtlanmaz. Katalog arşiv okunabilirliği tüm arşiv baytları veya fiziksel cluster eşitliği değildir. Tabloların içerik özetleri, mevcut seçili şema/ACL katalogları, sequence ve rol/üyelikler kontrol edilir; tüm DB/cluster ayarları, role parola hash'leri ve her olası güvenlik özelliği kanıtlanmaz. Gerçek ana DB migration öncesinde güncel yedek ve geri dönüş planı ayrı hazırlanır. Yerelde 13 yeni +22 önceki saf Python test (35 toplam) OK, syntax/ZIP kontrolü; PostgreSQL/Windows canlı çalıştırma yok. 14 kabulü değil; yalnız restore recheck kapanışı. Sonraki adım başarılı recheck sonrası 55433 üzerinde kalıcı migration provası. Ana DB değişmez.

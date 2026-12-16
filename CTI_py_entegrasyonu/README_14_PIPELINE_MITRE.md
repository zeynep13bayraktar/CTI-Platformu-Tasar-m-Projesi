# Aşama 14 — Pipeline rol adayı ve MITRE teknik kanıt provası

Önkoşul: kullanıcı T153A–F ve 11 unit test OK çıktısını verdi. `app_actor_proof.json` mevcut olmalı. Ana 5432 salt okunur fingerprint kontrolü, test 55432 kapsam dışı, doğrulanmış 80c8d1a405b4d64f prova DB 55433 değişmez. Sadece aynı cluster'da yeni `cti14pm_<16 hex>` disposable clone. Kurulum adayı ve geçici aktörler tek transaction içinde, sonunda rollback; clone marker/OID ile silinir. Yeni kalıcı migration yok.

## Çalıştırma
Beş dosyayı backend köküne kopyala; önceki stage14 dosyalarını silme/değiştirme. Normal API, React, collector/validator/importer, pgAdmin DB bağlantıları kapalı. 5432 ve 55432 açık, 55433 kapalı. .venv aktif.

```powershell
python -m unittest -q test_cti14_pipeline_mitre_proof
python .\cti14_pipeline_mitre_proof.py
```
10 yeni saf Python testi beklenir. `PROVE-PIPE-MITRE-14`, MAIN postgres password (read only), SECOND rehearsal postgres password. SQL dosyalarını psql ile ayrıca çalıştırma. Parola, dump veya yerel marker gönderme.

## Kapsam
- T154A: app actor proof marker'ı ile ana/prova snapshot kontrolü; disposable clone oluşturulur, PUBLIC CONNECT kaldırılır. T154B: gerçek ana DB verileriyle eşleşmesi doğrulanmış kopyada eski 02_renew_dev.sql teknik kaynak/marking kanıtı yeniden uygulanır. Dört kaynak ve pinli URL/lisans metni hash'i, tam statement tanımı, raw text hash'i ve JSON eşitliği, validated provenance/candidate equality, her link, private owner policy, embargo/restriction/conflict ve tek marking kontrolü. 31.795 eligible version beklenir. Yalnız geçici tablolar. Dış kaynağa yeniden erişim yok, lisans metni hash'i doğrulaması hukuki yetki/kurum onayı değildir. Hiçbir marking rule veya read gate oluşturulmaz, `v2_can_read_version` değişmez. Unknown marking fail-closed kalır.
- T154C: pipeline adayı için `pipeline.metadata.read`, `CTI v2 Pipeline Reader` ve `pipeline_summary_app()`; eski aggregate ve kolon ACL'leri esas alınır. `v2_privileged_expected` yeni rolü tanır; 7 yeni SELECT policy, NOLOGIN owner, doğrudan tenant tablo ACL yok. Özet hem source.document.read hem yeni etkin izin gerektirir; primary org, kaynak lineage filtreleri. Yeni dev grant tabloları ve 12 global trigger kullanılmaz. Clone içinde 3 password-null geçici LOGIN, 2 org, 2 gerçek request/approve RPC, ayrı aktörler. Kaynak yetkisi tek başına ve pipeline yetkisi tek başına reddedilir; gerçek owner 31796 imported/304 duplicate/401 event, foreign empty. Unapproved direct assignment ve raw table ACL reddi. T154D: iki gerçek revoke RPC, aynı aktörler denied. Yetki süresi mevcut privileged framework (test 30 dakika), bu pakette ayrı expiry/concurrency testi yok. Yeni foreign pipeline kaynak fixture yok; foreign-empty sınanır, conflict/lease edge cases eski dev testinden taşınan SQL ile sınırlı, yeni canlı acceptance değil. Özet metadata, STIX görünürlüğüne eşdeğer değil; marking sınırındaki kayıt sayıları operasyonel izinle görülebilir. Sağlık/servis canlılığı ölçmez.
- T154E: rollback, marker/OID doğrulanmış clone DROP; prova snapshot değişmemeli. T154F: prova durur, ana DB önce/sonra checked state aynı. Başarı halinde yerel `pipeline_mitre_candidate_proof.json`.

Final: `STAGE 14 PIPELINE CANDIDATE AND MITRE EVIDENCE VERIFIED - CLONE REMOVED; NO APPROVAL OR MIGRATION`

Hata varsa tekrar çalışma; tam hata çıktısını ve clone adını gönder. Ana/test/prova DB veya marker silme. Ani kapanma veya CREATE/COMMENT aralığında clone kalıntısı olabilir. Gerçek PostgreSQL/Windows burada çalıştırılmadı; 10 yeni Python unit test, syntax ve ZIP CRC kontrol edildi. Sonraki: aday Pipeline kurulumu ve kalıcı MITRE kontrollü yerel okuma politikasının gerçek kanıt/kurum onayına göre tasarımı (genel paylaşım/TAXII genişletilmez), gerçek credential/API prova, kontrollü ana DB migration ve kabul. Genel 13/15 (%86,7), 14 açık.

# Aşama 14 — T156 MITRE dar yerel okuma politikası adayı

T155 kullanıcı çıktısında 11 unit OK; T155A–E PASS. Ana 5432'ye migration yok. Retained `cti_platformu_vt` 55433/80c8d1a405b4d64f içinde foundation ve pipeline kurulu; normal 55432 kapsam dışı. `pipeline_install_rehearsal.json` gereklidir. Bu paket yalnız disposable `cti14mr_<16 hex>` DB içinde, tek transaction ve ROLLBACK ile bir erişim politikası adayını sınar. Gerçek kurumsal onay, MITRE lisans uygunluğu kararı, kalıcı kurulum veya gerçek kullanıcı provision değildir. SQL'leri tek başına çalıştırma.

## Çalıştırma
Beş dosyayı backend köküne kopyala. Eski stage14 dosyalarını silme. 5432 ve 55432 açık, 55433 kapalı; API, React, collector/validator/importer ve pgAdmin bağlantıları kapalı. Aktif .venv:

```powershell
python -m unittest -q test_cti14_mitre_policy_proof
python .\cti14_mitre_policy_proof.py
```

12 yeni saf Python testi beklenir. `PROVE-MITRE-POLICY-14`, MAIN postgres password (read only), SECOND rehearsal postgres password. Parola, marker, dump gönderme. Program 55433'ü kendisi açıp kapatır. Önceki restore ve T155 kurulumunu tekrarlama.

## Tasarım ve test sınırı
- T156A: T155 marker'ına göre mevcut ana/prova fingerprint; ayrı clone, PUBLIC CONNECT yok. T156B: T154'te doğrulanan kanıt SQL'i yalnız clone adı guard değişikliğiyle yeniden kullanılır. Beklenen (4,5,0,31795,32097,32097,31795); marking index eşleşmesi. Manifest + review gate + event tabloları FORCE RLS, direct tenant ACL yok. Mevcut `v2_can_read_version` kaynak hash'i kontrol edilir; yalnız belirli private owner-org 1 branch'i eklenir, eski branch ve seçili marking/publish/TAXII fonksiyonları korunur. Ek koşul: aktörün primary org 1, etkin STIX read, aktif geçerli gate, payload hash, embargo, restriction, redistribution false, exact statement marking, granular marking yok. Genel izin/marking kuralları değişmez. Başlangıç gate inactive. 3 password-null gerçek PG LOGIN yalnız transaction içinde; owner Viewer, foreign Viewer, org1 no-read actor. Başlangıçta 1/0/0 görünür sürüm; marked sample deny.
- T156C: sadece clone içinde sentetik 10 dakikalık gate aktivasyonu (gerçek approval değildir); owner 31796, foreign 0, no-read 0; policyless 4/5/6 görünmez, list100. Foreign primary actor'a secondary org1 Viewer verilse de aday istisnası sample için deny. Genel `v2_marking_allowed` false/false kalır. Yeni mark rule yok. T156D: geçmiş zaman expiry, kaynak UPDATE0 ve marking-index DELETE0 invalidasyonu; gate inactive, event kayıtları; owner tekrar 1. 12 tablo üzerinde ALWAYS statement invalidation trigger metadata kontrolü. İki trigger yolu gerçekten sınanır, 12 yolun tümü veya eşzamanlılık değil. Bütün batch invalidate tasarımı konservatiftir; sürekli ingestion için uygunluğu ve source-specific invalidation ayrı iş. `READ COMMITTED` ve statement snapshot sınırı vardır; in-flight sorgular / concurrent revocation proof değil. Dış export/TAXII gerçek uçtan uca testi yok. Test sonunda aktif onay bırakılmaz; rollback, clone DROP.
- T156E: OID + marker kontrolü, clone DROP; retained snapshot aynen kalmalı. T156F: ana önce/sonra checked state aynı, prova durur. Yerel `mitre_policy_candidate_proof.json` yazılır. Başarı satırı:

`STAGE 14 MITRE LOCAL READ CANDIDATE VERIFIED - CLONE REMOVED; NO APPROVAL OR MIGRATION`

## Lisans / onay
MITRE resmi Terms of Use: https://attack.mitre.org/resources/terms-of-use/ ; kullanım araştırma, geliştirme ve ticari amaçlarla lisanslıdır, telif bildirimi ve lisans kopyalarda korunmalıdır. Kaynak/pin hash'inin eşleşmesi tek başına bu koşulların uygulama tarafından karşılandığı veya proje/kurum tarafından onay verildiği anlamına gelmez. Kalıcı aktivasyon öncesi exact source license notice, UI/JSON kopyalarında bildirimler, sorumlu ve süre, renewal/revocation mekanizması, concurrency ve dış export sınırı ele alınmalı. Şu an main unknown marking fail-closed; mevcut dev gate taşınmaz. Proje politikası teyidi olmadan gerçek onay kaydı yaratılmaz.

12 yeni saf Python testi yerelde çalıştı, syntax ve ZIP CRC kontrol edildi. Gerçek PG18/Windows çalıştırması bekliyor; SQL statik uyarlama, canlı kabul değil. Hata halinde tekrar çalışma, tam çıktı gönder; main/prova DB/marker silme. Sonraki adım: kalıcı MITRE politika kararı ve kontrollü migration/credential/API provası; ana DB'ye geçişten önce açık kapsam ve rollback. 13/15 (%86,7).

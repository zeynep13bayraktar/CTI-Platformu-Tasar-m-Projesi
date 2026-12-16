# Aşama 14 — Pipeline kalıcı prova kurulumu

T154A–F ve 10 unit test kullanıcı tarafından doğrulandı. `pipeline_mitre_candidate_proof.json` ile mevcut 80c8d1a405b4d64f cluster başlangıcı tekrar doğrulanır. 5432 salt okunur, 55432 kapsam dışı. 55433'teki retained `cti_platformu_vt` prova DB'ye commit edilir. Önceki clone-only SQL dosyası pakette aynen yer alır; hash doğrulanır ve Python yalnız DB adı guard'ını prova hedefi için değiştirir. SQL dosyasını tek başına çalıştırma. MITRE erişim istisnası, onay, kullanıcı veya ayrıcalıklı atama yok.

## Çalıştırma
Dört dosyayı backend köküne kopyala, önceki stage14 programlarını sakla. Aynı `01_pipeline_candidate_clone.sql` dosyası üzerine yazılabilir; içerik aynı. Normal API, React, collector/validator/importer ve pgAdmin bağlantıları kapalı. 5432 ve 55432 açık; 55433 kapalı. Aktif .venv:

```powershell
python -m unittest -q test_cti14_pipeline_install
python .\cti14_pipeline_install.py
```
11 yeni Python unit test beklenir. `INSTALL-PIPE-14`, MAIN postgres password (read only), SECOND rehearsal postgres password. Parola, dump, yerel marker gönderme. Program 55433'ü kendisi açıp kapatır. Yeniden restore ve yeni clone yok.

## Kontroller
T155A: T154 marker'ına göre ana/prova snapshot. T155B: transaction başlangıç snapshot ve 56 tablo fingerprint; yalnız bir izin, bir rol ve bunların tek bağlantısı; 7 SELECT policy ve kesin kolon ACL'leri, 1 NOLOGIN owner, 1 summary fonksiyonu, v2_privileged_expected tek CASE ilavesi, v2_auth_self_access_app EXECUTE ilavesi. Eski rol üyelikleri ve diğer kataloglar değişmemeli. Marking fonksiyonları değişmez. Bağsız postgres/tenant summary alamaz. İki katalog sequence dışında sequence değişimi reddedilir. T155C commit; T155D commit sonrası snapshot transaction sonu beklenen ile tam eşleşmeli; T155E ana DB önce/sonra checked state eşleşmeli, prova durmalı. `pipeline_install_rehearsal.json` yerel marker. Rol ataması yok. Önceki T154 yetkili SQL aktör testi aynı SQL adayı içindi; yeni kurulum üzerinde HTTP/credential veya expiry/concurrency kabulü değildir. MITRE fail-closed kalır. Final:

`STAGE 14 PIPELINE APP REHEARSED - MAIN UNCHANGED; MITRE READ STILL DENIED`

Hata halinde yeniden çalıştırma; tam çıktı gönder. Commit sonrası değişiklik kalmış olabilir; rollback halinde roles/permissions sequence ilerlemiş olabilir. Ana/test/prova DB, marker veya dizin silme. 11 yeni saf Python unit test geçti, canlı PostgreSQL/Windows burada denenmedi. Sonraki adım: ayrı gerçek uygulama kimliği ve API provası; MITRE için kurumca onaylanmış dar yerel kullanım politikası gerekiyorsa kapsam/sorumlu/sona erme ve kaynak değişimi halinde fail-closed tasarımını ayrıca kararlaştır. Teknik kanıt onay değildir, bilinmeyen marking'e erişim açılmaz. Ana DB migration ve gerçek kullanıcı provision henüz yok. 13/15 (%86,7).

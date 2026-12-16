# T158 — Kalıcı app SQL fonksiyonlarıyla gerçek SCRAM ve ASGI HTTP provası

T157 A–E ve 11 birim testi kullanıcının Windows ortamında PASS; inactive MITRE SQL kurulu, ana DB değişmedi. T158 sadece doğrulanmış `80c8d1a405b4d64f` prova cluster'ında (55433), rastgele `cti14http_<16 hex>` kopyasında çalışır. 5432 yalnızca eski salt okunur snapshot karşılaştırması için, 55432 kullanılmaz. Ana/prova DB'de gerçek kullanıcı oluşturmaz. T157 SQL kurulumu tekrarlanmaz.

## Kurulum ve çalıştırma
ZIP içindekileri backend köküne (CTI_py_entegrasyonu) çıkar; `cti_app_rehearsal` ayrı bir Python paketi, mevcut `api` dosyalarının üzerine yazılmaz. Önceki T14 betikleri ve 12. aşamadaki mevcut `api` kaynakları gerekli. FastAPI/React/collector/validator/importer ve pgAdmin bağlantıları kapalı; 5432/55432 açık; 55433 kapalı. `.venv` aktif:

```powershell
python -m unittest -q test_cti14_http_proof
python .\cti14_http_proof.py
```

Beklenen 12 test OK. `PROVE-HTTP-14`, MAIN postgres password (read only), SECOND rehearsal postgres password. Başka parola istemez. Program kendi prova sunucusunu açar ve durdurur. Normal uvicorn veya frontend başlatma. SQL ayrı çalıştırma. Tam redakte çıktıyı gönder, parola/token/marker dosyası gönderme.

## Tasarım ve kapsam
- T158A: T157 kabul marker'ı ve kaynak/prova snapshot'ları yeniden doğrulanır. DB clone adı/OID/yorum ile kontrol edilir; PUBLIC CONNECT clone'da kaldırılır. Sadece üç yeni, rastgele isimli, SCRAM parolalı PostgreSQL LOGIN rolü oluşturulur. Ayrı test DB bağlantıları için fixture kayıtları commit edilir. Roller cluster genelidir fakat yalnızca 55433 prova cluster'ında, clone kapsamı için oluşturulur ve sonunda silinir. Roller 2 saat geçerlidir. Rol parolası rastgele, SQL'e yalnız SCRAM verifier verilir. Clone'daki sentetik hesaplar ve geçici onaylar gerçek kullanıcı değildir.
- T158B: Üç gerçek PostgreSQL kimliği; mevcut PBKDF2 600k ve Windows DPAPI yordamı kullanılır. Yeni context içeren şifreli zarflar **yalnız RAM'de**, dosyaya/vault'a yazılmaz. DPAPI yordamı mevcut modülden yeniden kullanılır; bu test yeni bağımsız kalıcı kasanın kurulumu değildir. Her API bağlantısı gerçek TCP/SCRAM, loopback 55433, tam clone adı, rol/OID/aktör/profil, READ ONLY, READ COMMITTED, RLS ve son kimlik kontrolü. Dev credentials loader veya admin fallback yok. Ayrı kopyalanmış rota factory zinciri, zorunlu verify/validate/connection enjeksiyonu, altı `_app` SQL fonksiyonuna doğrudan sorgular. Mevcut 18 yol aynı; `/dev/actor-check` yalnızca prova için tutulur. Eski API değişmez. `TestClient` üzerinden gerçek ASGI route çalıştırması, gerçek DB bağlantısı; uvicorn/TCP HTTP sunucusu, proxy veya tarayıcı testi DEĞİL.
- T158C: yanlış parola ve anonim istekler, üç login, me/access, STIX probe/list/search/detail/graph/mitre/dashboard, kaynak/TAXII katalogları ve health, yetkisiz dört özet; MITRE inactive: Analyst 1 (26705), Foreign ve no-read 0, policyless 4/5/6 404. Kaynak erişim ayrımı ve boş TAXII envanteri. T158D: üç ayrı aktörlü gerçek SQL yönetişim RPC'leriyle dört geçici onay (Org Administrator, IAM Manager, Audit Reader, Pipeline Reader); aynı token ile dört summary 200, Foreign 403. T158E: aynı onayların iptali, summary 403, me/health 200; logout ve tüm GET rotaları eski tokenla 401. Onay işlemleri clone'da SQL test fikstürleridir, HTTP write endpoint yok. T158F: yalnız eşleşen clone ve marker'lı yeni roller kaldırılır, asıl prova snapshot'ı karşılaştırılır. T158G: prova durdurulur, ana DB'nin kontrol edilen durumu yeniden karşılaştırılır. Başarı marker'ı `http_actor_proof.json` yalnız tüm kontroller sonrası yazılır.

Son satır: `STAGE 14 APP HTTP ACTORS VERIFIED - CLONE AND ROLES REMOVED; MAIN UNCHANGED`

Hata durumunda otomatik tekrar yok; clone/role cleanup eksik kalabilir (CREATE/COMMENT aralığı, zorla kapatma, beklenmedik bağımlılık/bağlantı). Hiçbir DB'yi manuel silme, çıktıyı gönder. Gerçek kaynak ve prova DB'ye veri yazılmaz; kaynak ve prova snapshot'ları seçili katalog/veri karşılaştırmalarıdır, fiziksel/bit-level eşitlik değil.

## Doğrulama sınırı
12 yerel Python birim testi (Linux: fake reversible protector/mock connector ve FastAPI TestClient, gerçek DPAPI veya PostgreSQL yok), 18 route path eşitliği, zorunlu injection, yanlış hedef/PG env/rol context, şifreli zarf, identity pre/post check, yanlış parola, anonim route reddi, altı app SQL adı kontrolü; Python compile ve ZIP CRC. Gerçek Windows/PostgreSQL/DPAPI testi bekliyor. Üretim kimlik kayıtları, gerçek hesap parolaları, kalıcı DPAPI vault, gerçek HTTP TCP/UI, MITRE gerçek onay/yenileme, lisans gösterimi, eşzamanlı ingestion, TLS/distributed auth ve main cutover kapsam dışı. T158 başarılı olsa bile MITRE kapısı kapalı kalır; 31.795 marked sürüm gerçek onay olmaksızın erişilebilir yapılmaz. Sonraki adım kalıcı kullanıcı enrollment + API konfigürasyon/cutover provası, öncesinde gerçek kullanıcı/organizasyon ve yetki politikası kullanıcıyla netleştirilmeli.

# T162 — İlk kalıcı hesap için HBA kapsamı

T161 gerçek çıktısı 10 unittest OK, T161A/B/D PASS, 14 ve 15 numaralı loopback `host all all ... scram-sha-256` aday kuralları, tenant reader için başka 5 connectable DB. T161 salt okunur planlama; efektif authentication kanıtı değil. T160 kabul edilmiş ana DB 59 tablo, 0 kullanıcı, MITRE inactive. **T160/T161 tekrar çalıştırılmaz.**

Bu aşama sadece T161'de yerel olarak rastgele seçilmiş tek kalıcı login adına özgü HBA kapsamını hazırlar. Program ana DB'ye SQL yazmaz, kullanıcı/rol oluşturmaz, canlı dosyayı değiştirmez, API başlatmaz. 55432/55433'e bağlanmaz. Ana DB'nin özetini ve kimliğini önce/sonra karşılaştırır. HBA düzenlemesi SQL transaction dışında ve Windows'ta yeni bağlantılara hemen yansıyabildiğinden ayrı güvenlik sınırıdır. Başka veritabanlarının PUBLIC CONNECT yetkilerini veya eski rollerin kurallarını değiştirmiyoruz.

## 1. Hazırlık

Tüm diğer ana cluster istemcileri, API, UI, Collector/Validator/Importer kapalı; 5432/55432 açık, 55433 kapalı. ZIP içindeki iki Python dosyası backend köküne. Önceki tüm dosyaları, özel kabul kayıtlarını ve T159 yedeklerini sakla. `.venv` aktifken:

```powershell
python -m unittest -q test_cti14_hba_scope
python .\cti14_hba_scope.py --prepare
```

12 test OK. `PREPARE-HBA-14`, ana postgres parolası (salt okunur). T162A/B ve `STAGE 14 HBA PREFIX PREPARED - MANUAL EDIT AND VERIFY PENDING` beklenir. Canlı `SHOW hba_file` yolunu ve yalnız o login için 3 (varsa local kuralları için 2 ek) satırı terminalde gösterir. Dosya okunamazsa işlemi durdur; erişim hatasını gönder, farklı Windows hesabı kullanma veya izinleri genişletme. Yedek ve aday özel T159 klasöründeki `hba_scope_t162` altında oluşturulur. Mevcut dosya değiştirilmez. `pg_hba.original` gerçek dosyanın özgün byte yedeğidir; `pg_hba.candidate.conf` yalnızca karşılaştırma için adaydır. `prepared.json` kaydını sakla. Bunların içeriğini paylaşma.

## 2. Açık onayla canlı HBA düzenlemesi

T162A/B başarılı olmadan düzenleme yapma. Terminaldeki `Live HBA path` ile tam olarak gösterilen dosyayı Not Defteri'nde aç (yazma yetkin yoksa aynı Windows hesabı ile Yönetici olarak çalıştır). `Candidate` veya yedek dosyasını değil, canlı dosyayı aç. Terminaldeki kural satırlarını **dosyanın en üstüne**, yorumlar ve diğer kurallardan önce, her biri ayrı satıra ekle. Fazladan boş satır ekleme. Mevcut içeriği silme, düzenleme, yeni encoding ile kaydetme; dosya adı `.txt` olmasın. Satır sonu CRLF/LF farkı dışında eski içeriğin aynısı beklenir. Başka bir HBA kuralına dokunma. PostgreSQL 18 resmi belgelerinde Windows'ta yeni bağlantıların değişikliği hemen gördüğü açıklanır; restart/reload yapma. Bu değişiklik yalnız yeni login adı için 127.0.0.1 IPv4 loopback ve cti_platformu_vt DB'ye SCRAM, diğer TCP DB'ler ve fiziksel replication için reject; mevcut local kurallar varsa iki local reject de eklenir. Henüz login rolü yoktur.

## 3. Doğrulama

```powershell
python .\cti14_hba_scope.py --verify
```

`VERIFY-HBA-14`, ana postgres parolası. T162C/D ve `STAGE 14 HBA SCOPE VERIFIED - NO ACCOUNT; ACTOR AUTHENTICATION PENDING` beklenir. Yeni ilk kuralları (doğru rol, adres, DB, yöntem, seçenek yok), eski bütün parsed kuralları (dosya adı ve alanlar), canlı dosyanın exact prefix+original içeriğini, iki yeni admin bağlantısını, T160 DB snapshot ve ACL'yi doğrular. `accepted.json` yalnız başarılı olduğunda yazılır. Bu bir actor authentication testi değildir: gerçek login oluşturulduktan sonra doğru DB bağlantısı + diğer connectable DB'lerin gerçek ret testleri ve DPAPI/HTTP kabulü gerekir. IPv6/uzak ağ üzerinden gerçek probe henüz yapılmaz.

Hata olursa hesap oluşturma, tekrar T160/T161 çalıştırma, dosya/marker silme. Ana admin bağlantısı bozulursa ve tek değişiklik bu düzenlemeyse önce özgün yedeğin yolunu kullanarak canlı dosyayı eski içeriğine geri döndür; başka eşzamanlı değişiklik olmuşsa üzerine yazma, önce incele. Canlı dosya düzenlemesini yapmadıysan hiçbir rollback gerekmez. Terminal çıktısının PASS/FAIL satırlarını gönder; ham HBA, dosya içerikleri, özel JSON, parola veya yedek gönderme.

Testler: 12 saf Python birim testi (role injection, prefix/BOM, encoding, exact rule order, old rule preservation, local rules, broad address, wrong role, options), syntax, ZIP CRC. Gerçek PostgreSQL/Windows dosya erişimi ve canlı HBA doğrulaması burada yapılmadı. Bu paket işletim sistemi izinlerini değiştirmez; dosya düzenleme kullanıcı kontrolündedir. PostgreSQL 18 HBA: https://www.postgresql.org/docs/18/auth-pg-hba-conf.html

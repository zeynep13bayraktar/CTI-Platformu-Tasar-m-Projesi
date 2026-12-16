# T162X — HBA içerik farkı teşhisi

T162 gerçek kullanıcı çıktısı: 12 unittest OK; T162A/B PASS; hazırlık kaydı ve özel orijinal/aday dosyalar yazıldı. Planlanan beş kural (3 host + 2 local). `--verify` denemesi `Live file differs from exact prefix + original; do not enroll` ile durdu. T162C/D ve kabul kaydı henüz yok. Bu hata T160 SQL migration hatası değildir. Önceki `--prepare` ve T160 tekrar çalıştırılmaz. Canlı dosyanın tam içeriği görülmediği için kesin fark bilinmiyor. Önceki verifier CRLF/LF farkını normalize eder; BOM ve diğer içerik farkları reddedilir.

İki Python dosyasını backend köküne kopyala, eski dosyalara dokunma. Diğer istemciler/servisler kapalı, 5432/55432 açık, 55433 kapalı. Aktif .venv:

```powershell
python -m unittest -q test_cti14_hba_diagnostic
python .\cti14_hba_diagnostic.py
```

11 test beklenir. `DIAGNOSE-HBA-14`, ana postgres parolası (salt okunur). Program T160/T161/T162 kayıtları, özgün yedek SHA-256, yeniden türetilmiş aday, canlı HBA ve parsed rule bilgileri ve iki okuma arasındaki SQL/HBA bütünlüğünü kontrol eder. Hiçbir canlı dosyayı değiştirmez, kullanıcı yaratmaz, kabul kaydı yazmaz. Ham HBA içeriğini yazdırmaz.

- `EXACT_ALREADY`: dosya zaten beklenen durumda; eski `--verify` komutunu çalıştır.
- `ORIGINAL_RULES_ONLY`: canlı dosya ve parsed kurallar hâlâ eski içerikle eşleşiyor (yalnız dar biçim farkları olabilir).
- `FORMATTING_ONLY`: yeni parsed prefix ve eski parsed kurallar doğru; satır başı/sonu boşlukları, boş satırlar, BOM gibi biçim farkı var.
- `STOP_UNEXPECTED_CHANGE` veya FAIL: hiçbir dosyayı değiştirme; yalnız redacted teşhis çıktısını gönder.

İki güvenli kopya durumunda program tek bir PowerShell script block'u gösterir. Başka yönetici HBA düzenlemiyor ise bu bloğu **tamamını tek seferde** aynı Windows hesabının PowerShell'ine (gerekirse yönetici) kopyala. Bu açık manuel işlem canlı dosyayı değiştirir. Blok canlı ve aday dosyaların SHA-256 değerlerini kontrol eder, canlı dosyanın mevcut halini `pg_hba.before_manual_fix` adıyla ayrıca yedekler ve yedeği doğrular; sonra adayın byte kopyasını canlı dosyaya yazar ve hash'i kontrol eder. Orijinal hazırlık yedeği değişmez. Kopya komutları kendiliğinden çalışmaz. Başarılı çıktı `HBA CANDIDATE COPIED - RUN ORIGINAL VERIFY`. Hata olursa dur; diğer adımlara geçme. Hash kontrolü ile kopyalama arasında diğer yazıcı olmaması gerekir; işlem atomik değildir. Dosya izinleri genişletilmez. Yeni PostgreSQL hesabı yoktur.

Sonra eski programı çalıştır:

```powershell
python .\cti14_hba_scope.py --verify
```

`VERIFY-HBA-14`, ana postgres parolası. T162C/D ve `STAGE 14 HBA SCOPE VERIFIED - NO ACCOUNT; ACTOR AUTHENTICATION PENDING` beklenir. Teşhis programının kendi başarı satırı HBA kabulü değildir. Ham HBA, özel yollar, üretilen komutlar, hashler, JSON, yedek veya parola gönderme; T162X ve T162C/D PASS/FAIL satırlarını gönder. Kabul sonrası gerçek hesap ve efektif SCRAM/diğer DB ret testleri bekler.

Yerel testler: 11 yeni + 12 önceki Python unittest OK, syntax, ZIP CRC. Gerçek Windows PowerShell kopyası veya PostgreSQL testi burada çalıştırılmadı.

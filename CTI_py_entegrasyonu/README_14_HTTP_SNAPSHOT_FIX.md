# T158 — Snapshot düzeltmesi

## Tespit
Kullanıcının gerçek Windows ortamındaki 12 birim testi başarılı. T158 programı prova sunucusunu açıp kapattı; `T158G PASS` ile ana DB'nin kontrol edilen durumunun değişmediği doğrulandı. `FAIL: Source/restore catalog differs from T140 (56 tables)` hatası, clone oluşturulmadan ve T158A–F testlerinden önce meydana geldi. T157 başarılı kurulumu geçerlidir. T158 henüz kabul edilmedi.

Hata, `cti14_http_proof.py` içinde 55433'e eski `cti14_acl_acceptance.collect()` yönteminin uygulanmasından kaynaklanır. Bu yöntem T140/T149 için 56 tablo bekler; T157 sonrası prova DB 59 tablodur. Ana DB halen 56 tablodur. T157 kabul kaydı `cti14_mitre_install.capture()` biçiminde yazılmıştır. Tablo sayısı sınırını gevşetmek veya kabul kaydını değiştirmek doğru çözüm değildir.

## Kurulum / çalıştırma
ZIP'teki iki Python dosyasını `CTI_py_entegrasyonu` köküne kopyalayıp aynı isimli dosyaların üzerine yaz. README bilgi amaçlıdır. Mevcut `cti_app_rehearsal` paketi, T157, önceki T14 betikleri ve SQL dosyaları aynen kalmalı. Hiçbir DB, rol, kabul marker'ı veya DPAPI kasası silinmemeli/değiştirilmemeli. Yeniden restore veya SQL migration yapılmamalı. Önceki başarısız T158 clone oluşturma noktasına ulaşmadı.

Ana/test PostgreSQL (5432/55432) açık, diğer servisler ve pgAdmin bağlantıları kapalı, 55433 prova sunucusu kapalı olmalı. `.venv` aktifken:

```powershell
python -m unittest -q test_cti14_http_proof
python .\cti14_http_proof.py
```

Beklenen 18 test OK. Onay `PROVE-HTTP-14`; MAIN postgres password (read only) ve SECOND rehearsal postgres password. Parolaları paylaşma. Program prova sunucusunu kendisi açıp kapatır. FastAPI veya React ayrıca başlatılmaz.

## Değişiklik / korunan kontroller
- 5432: eski 56-tabla salt okunur snapshot mekanizması aynen korunur.
- 55433: T157'nin `setup`, `check_inactive`, `capture` yordamları aynı projection ile yeniden kullanılır. READ ONLY/READ COMMITTED, doğru DB/port/cluster, loopback, PostgreSQL 18, bootstrap postgres ve diğer DB bağlantılarının yokluğu doğrulanır.
- Tam 56 eski tablo + tam 3 bilinen yeni MITRE tablosu zorunludur; başka tablo adı veya kullanıcı/actor binding kabul edilmez. T157 marker'ındaki SQL hash'leri, kaynak ve prova snapshot'ları birebir eşleşmelidir. Marker dosyası değiştirilmez.
- Başlangıç ve cleanup sonrasında 59 tabloya ait fingerprint, katalog, sequence, roller, üyelikler karşılaştırılır; ayrıca başlangıç/son ham katalog ve ek ACL projection'ı eşit olmalıdır. MITRE inactive state/ACL kontrolleri iki kez yapılır. Hiçbir gerçek onay verilmez.
- Yeni `T158A0 PASS` satırı güncel snapshot doğrulamasını; `T158F2 PASS` satırı retained prova DB'nin cleanup sonrası tekrar doğrulamasını bildirir. T158A–G ve 18 API rotası/SCRAM/DPAPI memory testleri aynen korunur.

Beklenen son satır:
`STAGE 14 APP HTTP ACTORS VERIFIED - CLONE AND ROLES REMOVED; MAIN UNCHANGED`

## Test sınırı
Yerel Linux ortamında önceki 12 + 6 yeni = 18 Python birim testi başarıyla çalıştı; syntax ve ZIP CRC kontrol edildi. Yeni testler: kabul edilen 59 tablo, eski/yanlış tablo seti reddi, değişmiş fingerprint reddi, beklenmeyen kullanıcı ve candidate hash reddi, read-only capture çağrısı ve yanlış hedefin capture öncesi reddi. Bunlar mock/saf Python testleridir; gerçek PostgreSQL 18/Windows/DPAPI çalıştırması henüz yapılmadı. T158 gerçek sonucu gelmeden sonraki aşamaya geçilmez. Hata olursa tam redakte çıktıyı gönder; körlemesine tekrar etme, DB/marker silme.

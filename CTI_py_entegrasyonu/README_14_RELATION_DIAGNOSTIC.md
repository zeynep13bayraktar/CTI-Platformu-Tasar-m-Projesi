# Aşama 14 — Restore katalog farkı teşhisi

İkinci gerçek prova: T146/T147/T148/T148A PASS, pg_restore hata vermeden bitti, snapshot karşılaştırması `Restored CTI snapshot mismatch: catalog:relations` ile durdu; 55433 cluster kapatıldı. Klasör `%LOCALAPPDATA%/ELS_CTI_stage14_rehearsal/80c8d1a405b4d64f`. İlk prova `070108370843f514` kullanılmaz. T149/T150/T151 başarı satırı yok. Önceki karşılaştırma fonksiyonu tüm farklı anahtarları topladığı için yalnız `catalog:relations` mesajı, o karşılaştırmada diğer seçili katalog, veri, sequence ve rol/üyelik özetlerinin eşleştiğini gösterir; bütün fiziksel DB eşitliğini veya ana DB'nin son durumunu kanıtlamaz. Farkın gerçek nedeni henüz bilinmiyor. Hiçbir kontrol gevşetilmedi.

## Kurulum ve çalışma
ZIP içerisindeki üç yeni dosyayı backend köküne kopyala. Önceki bootstrap fix `cti14_restore_rehearsal.py` dosyasını değiştirme: tanı aracı onun snapshot/guard fonksiyonlarını yeniden kullanır. FastAPI, React, veri servisleri ve pgAdmin ana DB bağlantıları kapalı, 5432 ve 55432 açık, 55433 boş olmalı. Son başarılı restore işlemini tekrar çalıştırma; mevcut ikinci prova klasörünü silme.

```powershell
python -m unittest -q test_cti14_relation_diagnostic
python .\cti14_relation_diagnostic.py
```

9 yeni saf Python test beklenir. `DIAGNOSE-14`, ana DB postgres parolası ve **ikinci prova** (80c8...) için oluşturduğun postgres parolası istenir. Parolaları gizli gir; sohbete gönderme. Betik yalnız tam belirtilen ikinci prova cluster'ını mevcut konumunda başlatır ve kapatır; yeniden initdb, pg_dump, pg_restore, migration, DDL/DML veya rol değişikliği yapmaz. Ana DB ve prova sorguları READ ONLY; 55432'ye bağlantı yok. Cluster'ın başlatılıp kapatılması normal yerel PostgreSQL çalışma dosyalarını/loglarını değiştirebilir. Başka sunucu 55433'ü kullanıyorsa durur; postmaster.pid varsa otomatik silmez. Kaynak/prova DB adı aynı, port/cluster path ayrımı korunur.

T149D0 güncel ana DB salt okunur baseline; T149D1 relation sayıları; T149D2 bütün mevcut snapshot fark anahtarları; T149D3 relation başına name/kind/owner/RLS/FORCE RLS/ACL/reloptions farkı veya sadece satır sıralaması. ACL/rol ve seçenek değerlerinde sınırlı redaksiyon vardır; veri payload'ı, parola, token, dump veya rol SQL içeriği basılmaz. Çıktıyı paylaşmadan önce yine gözden geçir. T149D4 bu teşhis sırasında ana DB'nin kontrol edilen durumunun değişmediğini doğrular. Son satır `STAGE 14 RELATION DIAGNOSTIC COMPLETE - NOT RESTORE ACCEPTANCE`. Fark olması tanının normal bir sonucudur; kabul değildir. Fark kalmasa bile önceki orijinal T150'yi geriye dönük kanıtlamaz. Başarısız restore turunda başlangıç snapshot'ı diske kaydedilmediği için bu araç güncel kaynak ve mevcut kopyayı karşılaştırır; orijinal başlangıç hash'ini geri getiremez. Hiçbir verified.json oluşturulmaz. Hata durumunda yeniden çalıştırmadan tam durum çıktısını paylaş, hassas içeriği gönderme.

## Yerel doğrulama
9 yeni ve 13 önceki saf Python testi (22 toplam) geçti; syntax compile ve ZIP CRC kontrol edildi. PostgreSQL/Windows üzerinde canlı tanı çalıştırılmadı. Gerçek fark görülmeden ACL, RLS, reloptions veya karşılaştırma kuralları değiştirilmez. Aşama 14 açık, genel 13/15 (%86,7). Migration bekliyor.

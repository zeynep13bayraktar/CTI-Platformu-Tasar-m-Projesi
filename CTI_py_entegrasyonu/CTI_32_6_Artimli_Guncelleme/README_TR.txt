CTI 32.6 - artimli toplama pilotu, sadece yerel staging + PostgreSQL salt okunur.
Proje kokune cikarin; onceki paketleri ve ortak rate state'i silmeyin.
.\.venv\Scripts\python.exe .\CTI_32_6_Artimli_Guncelleme\cti_32_6_incremental.py
Varsayilan 3 sayfa, --pages 1..10. --status ag istegi yapmadan raporlar.
Sabit sorgu 2026-11-04 UTC; bu tarih bundle yayimindan bir gun once, kesin senkronizasyon baslangici DEGIL.
Yalnizca Enterprise. Sonraki sayfalarda ayni added_after ve next token kullanilir.
Yerel state/catchup.sqlite3 tamamlanmis sayfalari ve yeni validator sonuclarini saklar.
Bos sonuc normal. Sayfa tamamlansa bile gercek applied watermark ilerletilmez.
Son sunucu tarihinden 24 saat geri alinan aday sadece tam taramada hesaplanir; otomatik uygulanmaz.
Sabit HTTPS, ortak rate gate, 429/5xx yonetimi. Eksik veya desteklenmeyen timestamp ve cursor hata ile durur.
PostgreSQL kaynaklari kapali kalir; parolayi sadece yerel terminale girin. Hizmet parolalari gerekmez.
Bu paket scheduler veya importer degil. Gercek MITRE ve PG testi kullanici ortaminda yapilacak.

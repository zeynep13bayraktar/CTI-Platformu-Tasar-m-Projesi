CTI 31.6 - Lease ve sayfa tamamlanma provasi (yalniz izole sema)
Proje klasorune cikart, eski TAXII spool klasorunu koru.
.\.venv\Scripts\python.exe .\CTI_31_6_Lease_Provasi\cti_31_6_prova.py
Beklenen: isolated_lease_finalization_verified
31.2-31.5 SQL adaylari degistirilmedi. 31.6 yeni 53. tabloyu yalniz izole ortamda ekler. Gercek kaynagi acmaz, veri indirmez, ana DB yazmaz. Sureli token (5-300 sn) yetkisiz/eskimis sonucu reddeder. Sayfa terminal durumlari: completed (hepsi imported/duplicate), partial (karisik), failed (hic basarili yok). Uyari bulunan STIX bu adayda rejected olur, veri korunur. Kaynak kapaliysa claim bos, finish reddedilir. Claim transaction commit edildikten sonra harici is yapilmali. Lease yenileme, kalici hata icin retry limiti, audit, login, kaynak dogrulugu, scheduler ve performans sonraki asamalar. Gercek PostgreSQL testi kullanicinin makinesinde.

CTI 33.3 - CVE kaynak modeli provasi
Proje klasorune cikartin. VS Code terminalinden:
.\.venv\Scripts\python.exe .\CTI_33_3_CVE_Model_Provasi\cti_33_3_prova.py

33.1 snapshot ve 33.2 planinin kullanicinin bilgisayarinda mevcut olmasi gerekir.
PostgreSQL 18, psycopg ve jsonschema gerekir. Canli DB 5432 salt okunur.
55432 bos olmali. Gecici cluster sema kopyasi kullanir; mevcut STIX verilerini kopyalamaz.
Canli rol parolalari kopyalanmaz; izole roller NOLOGIN olarak olusturulur.
33_3_cve_model_TEST.sql dosyasini canli veritabaninda calistirmayin.
Iki yeni tablo admin-only FORCE RLS, mevcut servis/tenant rollerine yetki yok.
CISA katalog ham metni mevcut raw_documents tablosunda, sema ve lisans baytlari
snapshot tablosunda, her CVE'nin kaynak kaydi observation tablosunda saklanir.
Gercek 1810 CISA kaydi sadece gecici cluster'a yazilir. NVD karsilastirmasi sentetiktir.
Kaynak ile snapshot metadata tutarliligi, ham katalog ve satir hash'leri uygulama
katmaninda kontrol edilir; bu asamada otomatik yazma RPC'si yoktur.
Henuz canli migration, NVD ag entegrasyonu, tenant okuma veya yayin yoktur.
Beklenen: DURUM: isolated_cve_source_model_verified

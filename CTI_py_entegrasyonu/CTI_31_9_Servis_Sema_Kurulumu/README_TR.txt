31.9: pgAdmin ve diger CTI oturumlarini kapat. 31.8 basarili report.json ve onceki yedekler korunmali. Proje klasorune cikart. .\.venv\Scripts\python.exe .\CTI_31_9_Servis_Sema_Kurulumu\cti_31_9_kurulum.py
Yeni tam yedek ve izole geri yukleme, onceki 31.8 sema raporu ile eslesme, acik onay ELS 31.9 KUR, tek DDL transaction ve postcommit kontrol. Hata durumunda tekrar calistirma. Servis login, ag, kaynak aktivasyonu, yayin yok.

FIX1: NULL ACL degerlerini PostgreSQL acldefault ile cozumler; gercek izin farklarini, grantor/grantee, grant option ve sahipleri karsilastirir. Fark varsa kurulum durur ve restore_differences.json yazilir. Onceki 31.8 sema kontrolu korunur.

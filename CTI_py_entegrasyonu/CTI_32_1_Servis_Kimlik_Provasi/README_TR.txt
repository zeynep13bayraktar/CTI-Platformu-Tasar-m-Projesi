32.1: Gercek PostgreSQL SCRAM servis oturumlari, sadece izole 55432 cluster.
Proje klasorune cikartip .\.venv\Scripts\python.exe .\CTI_32_1_Servis_Kimlik_Provasi\cti_32_1_prova.py calistirin.
31.9 basarili raporu, 30.7 spool ve PostgreSQL 18 araclari gereklidir.
Ana DB sadece read-only schema dump. Yeni login/parolalar gecici cluster icindir; parolalar ekrana ve rapora yazilmaz.
Gercek kaynak aktive edilmez. Gercek servise gecmeden once pg_hba/SSL/secret yonetimi ve kaynagin dogrulugu ayri ele alinmalidir.

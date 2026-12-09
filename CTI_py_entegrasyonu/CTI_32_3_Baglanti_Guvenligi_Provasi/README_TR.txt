CTI 32.3 - Baglanti guvenligi provasi
Proje kokune cikartin. Eski 32.2 raporu ve TAXII spool korunmali.
.\.venv\Scripts\python.exe .\CTI_32_3_Baglanti_Guvenligi_Provasi\cti_32_3_prova.py
Ana DB salt okunur. Gecici 55432 cluster, SCRAM ve ayri test hesaplari kullanilir.
HBA yalniz gecici cluster icinde degisir. Dogru parola ile hedef DB baglantisi,
diger baglanilabilir DB'lerde HBA reddi, yanlis parola, fiziksel replication,
SET ROLE ve dogrudan tablo erisimi test edilir. 32.2 worker testi tekrar calisir.
Rapor: reports/<zaman>/report.json ve basarida live_hba_candidate.txt.
Aday metni ana HBA dosyasina simdilik eklemeyin. Gercek hesap olusturulmaz.
Canli HBA'nin yalniz parse durumu, kural sayisi ve ssl ayari kaydedilir.
Parolalar bellek/stdin ile kullanilir, kalici parola deposu yoktur. Initdb gecici
admin parola dosyasi hemen silinir. Uretim secret store, ayri OS kimlikleri,
remote/TLS, Unix socket guvenligi ve kaynak dogrulugu sonraki adimlardir.

FIX1: Fiziksel replication icin PostgreSQL 18'in ayri HBA ret mesaji
(pg_hba.conf rejects replication connection) beklenir. Her deneme senaryosu
ve bilinen hata kategorisi ayri yazilir; diger hatalar basari sayilmaz.
HBA kurallari ve worker kodu degismedi.

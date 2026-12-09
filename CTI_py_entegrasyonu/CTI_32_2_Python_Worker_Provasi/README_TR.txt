32.2: Ayri Python worker surecleri, yalniz izole test ortami.
Proje klasorune cikartip .\.venv\Scripts\python.exe .\CTI_32_2_Python_Worker_Provasi\cti_32_2_prova.py calistirin.
32.1 basarili raporu, 30.7 spool, PostgreSQL 18 ve stix2-validator 3.3.2 gerekir.
Ana DB sadece read-only schema dump. Gecici SCRAM hesaplari ve port 55432 kullanilir. Worker parolalari stdin pipe ile gonderilir, rapora yazilmaz. Gercek postgres parolasi worker sureclerine verilmez.
100 gercek TAXII nesnesi yerel spool'dan oynatilir; 1 gecersiz sentetik nesne ayrica denenir. 10 nesnede durup yeniden baslama ve duplicate kontrol edilir. Beklenen audit sayisi 405. Yeni bir kaynak indirilmez. Gercek kaynak aktive edilmez.
Worker sinirli is sayisiyla calisir; bos claim tum kuyrugun tamamen bittigi anlamina gelmez. Sert surec kesintisi, renewal/expiry entegrasyonu, gercek sir deposu, ag ve scheduler bu pakette yoktur.
Yerel mock test: python test_worker_local.py. Bunlar PostgreSQL testi degildir.

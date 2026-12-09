CTI 30.10 - IZOLASYONLU TOPLU PRIVATE AKTARIM PROVASI
ZIP'i CTI_py_entegrasyonu klasorune cikartin. 30.8 evidence ve 30.9 reports/plan.json korunmali.
pgAdmin ve diger DB istemcilerini kapatin. 55432 portu bos olmali. PostgreSQL 18 bin araclari ve mevcut venv gerekli.
PowerShell: .\.venv\Scripts\python.exe .\CTI_30_10_Toplu_Aktarim_Provasi\cti_30_10_prova.py
Parolayi yalnizca yerel parola istemine girin; sohbete yazmayin.
Ana veritabani (5432) salt okunur acilir, yeni tam yedek alinir. Ayri gecici PostgreSQL cluster'i (55432) baslatilir; tum aktarim orada yapilir. Uc ayri disabled stix_bundle kaynagi, orijinal JSON+lisans, 31975 kuyruk ve kaynak baglantisi. 31771 yeni surum, 204 duplicate occurrence, 31799 toplam surum beklenir. 250'lik transaction; hata olursa gecici kopya atilir, ana DB degismez. Gecici cluster kapatilir ve silinir; yedek/rapor masaustunde kalir. En az 2 GiB gecici disk boslugu kontrol edilir, bu kesin disk ihtiyaci degildir.
30.8 validator 3.3.2 cache'i ve hash'ler tekrar kontrol edilir; yeni STIX validator calismasi degildir. Eski 25 kaydin surum ID'si korunur. Yeni kayitlar private, lisans incelemesi pending. Rol, sema, onay, yayim, harici dagitim degisiklikleri yok. Servis/production aktarim degildir.
Basari: DURUM: isolated_bulk_import_verified. STOP durumunda son ciktinin tamamini paylasin; PostgreSQL parolasi veya yedek dosyasi paylasmayin.
Test kapsam: Python derleme, onceki 30.9 sentetik test, ZIP butunlugu. Gercek DB fonksiyonlarinin toplu cagirilmasi ilk kez bu provada denenir.

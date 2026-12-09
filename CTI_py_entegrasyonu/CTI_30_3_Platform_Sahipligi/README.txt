CTI 30.3 - Yerel platform sahipligi
PowerShell (CTI_py_entegrasyonu kokunde):
.\.venv\Scripts\python.exe .\CTI_30_3_Platform_Sahipligi\cti_30_3_platform.py
Gereksinim: mevcut psycopg / PostgreSQL 18 / 51 tablolu yerel veritabani.
Once salt okunur on kontrol. Kullanici onayi PLATFORM KUR sonrasinda tek transaction.
Platform adi kullanici tarafindan girilir; varsayilan CTI Platformu gecici addir.
Eski MITRE kaynaginin belge veya toplama gecmisi varsa eski kaynak degistirilmez;
ayri, kapali platform kaynagi olusturulur. Yoksa mevcut bos kaynak sahiplenilir.
Eski STIX kayitlari ve erisim politikalari degismez. Kaynak kapali kalir, yayim ve
redistribution izni verilmez. Audit kaydi yazilir. Sema/rol/hesap degisikligi yoktur.
Kaynak config isareti metadata olup DB seviyesinde ayri kurum tipi veya yetki
siniri degildir. Gercek aktor/servis yetkileri ve marking/lisans incelemesi ayri.
Kurulumdan sonra yeniden salt okunur kontrol yapilir. Hata alirsan korlemesine
tekrar calistirma; commit sonrasi bir hata olmus olabilir. Son gecerli yedegi koru.

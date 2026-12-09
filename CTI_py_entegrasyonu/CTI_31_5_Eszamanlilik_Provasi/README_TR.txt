31.5: izole servis eszamanlilik provasi. Onceki 31.2/3/4 SQL dosyalari degismedi.
Proje klasorune cikartin. PowerShell:
.\.venv\Scripts\python.exe .\CTI_31_5_Eszamanlilik_Provasi\cti_31_5_prova.py
Mevcut TAXII spool gerekli. Ana DB salt okunur schema-only dump; ayri 55432 gecici cluster.
31.4 regresyonu ve ardindan iki yazar + gozlemci baglantisi ile kilit testleri.
Yeni BEFORE STATEMENT trigger iki tabloya (organizations, data_sources) yazma islemlerini
tek global advisory gate ile siralar. Bu bilincli olarak muhafazakar bir tercih;
performans, baska yonetim transaction'lariyla deadlock ve TRUNCATE yarislari ayrica incelenmeli.
Listeleme rezervasyon degildir. Ayni isin iki kez hesaplanmasi mumkun; yazma tekrar kontrol edilir.
Gercek worker lease, scheduler, audit, run finalization, source authenticity, collision side channel yok.
Ana DB'ye SQL dosyalarini elle uygulamayin. Bu sadece prova.

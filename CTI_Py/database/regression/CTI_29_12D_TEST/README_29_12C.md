# 29.12C - Son sema eszamanlilik, katalog ve hesap regresyonu
Yalnizca 5432 salt okunur kaynak ve 55432 gecici sentetik cluster. Mevcut 21 kalici aday ve iki gecici SQL proseduru degismedi. Onceki 53 dosya aynen korundu.

Calistirma: `.\.venv\Scripts\python.exe .\CTI_29_12C_TEST\cti_v2_29_12c_test.py`

Hedef: 273 kontrol (16 + 64 + 37 + 91 + 65). REPEATABLE READ artik ilk okumada da reddedilmeli; iptal sonrasi ret ayri kontrol. Eski user_roles INSERT yerine ret kontrolu. Operator gecici sentetik yetki proseduru ile yetkilendirilir. Ayricalikli atamalar 29.12B tracked_fixture yardimcisi ile onaylanir. Her paket ayri sentetik kurum kullanir. Gercek insan kimligi, imza, TLS, vault ve uretim kabul testi degildir. PostgreSQL calisma dogrulamasi kullanici ortaminda gereklidir.

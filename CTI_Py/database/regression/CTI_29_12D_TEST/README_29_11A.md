# 29.11A — DB kimligi ve snapshot okuma kapisi

Sadece disposable localhost 55432; kaynak 5432 salt okunur. 12 onceki migration, sentetik fixture, ardindan 7 migration (29.10C–H + 29.11A) uygulanir. Offline root/operator prosedurleri bu testte calistirilmaz. Gercek login icin yalniz gecici cluster icinde iki NOLOGIN fixture rolu LOGIN yapilir, rastgele SCRAM parolalari bellekte tutulur. Test sonrasi cluster silinir.

Calistir: `.\.venv\Scripts\python.exe .\CTI_29_11A_TEST\cti_v2_29_11a_test.py`

READ COMMITTED disinda ortak actor ve RBAC kapilari fail closed. RC sonraki sorguda yeni committed durumu gorur. Test adapteri her istek icin yeni baglanti ve kisa read-only transaction acar. Gercek HTTP/IdP kimligi, guvenilir actor baglama/credential rotasyonu, cursor/onceki sonuc ve devam eden sorgular, TAXII servisinin uctan uca kontrolu ve tam regresyon bu pakette kanitlanmaz. Uygulamaya serbest SQL erisimi verilmemeli. Bu SQL canliya uygulanmaz.

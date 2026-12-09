CTI 32.9 - Yerel Windows DPAPI parola deposu
Proje kokunden calistir:
.\.venv\Scripts\python.exe .\CTI_32_9_Yerel_Parola_Deposu\cti_32_9_vault.py
Mevcut uc servis parolasini gizli gir. Postgres yonetici parolasi gerekmez.
ELS 32.9 SAKLA onayi ile %LOCALAPPDATA%\ELS_CTI_local_v1 altinda uc sifreli dosya olusur.
Daha sonra --verify ile sifre sormadan uc ayri surecte salt okunur baglanti dene.
Mevcut depo otomatik olarak degistirilmez. Hata olursa tekrar kayit yapma; STOP ciktisini paylas.
Parolalari veya .dpapi dosyalarini paylasma. Orijinal parolalari kendi parola yoneticinde koru.
Windows DPAPI current-user korumasi; ayni Windows kullanicisi olarak calisan koddan izolasyon saglamaz.
Veritabani, HBA, kaynak, zamanlayici ve veri aktarimi degismez. Gercek DPAPI/PG testi kullanicinin Windows makinesinde yapilir. Yerel testler yalnizca dosya mantigi ve format kontrolleridir.

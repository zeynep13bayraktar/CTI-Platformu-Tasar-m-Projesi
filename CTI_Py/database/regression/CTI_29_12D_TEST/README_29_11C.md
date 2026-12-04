# 29.11C — Offline kimlik baglantisi islemleri (TEST)
Yalnizca izole 55432 kumesinde, sentetik kimliklerle calisir. Kaynak DB degismez.
29.11B SQL dosyalari aynen korunmustur. Yeni kalici migration yoktur.
Python test yardimcisi ayni transaction icinde kimlik/kapsam kontrolu, eski login kapatma, yeni rastgele login ve binding, audit islemlerini dener. Gercek IdP kaniti degil; UUID sadece sentetik test referansidir. SQL superuser guvenilir altyapi siniridir. Uretimde parola yonetimi, TLS, gizli bilgi kasasi, log redaksiyonu, kimlik dogrulama ve geri yukleme sonrasinda OID uzlastirmasi zorunludur. SQL log ayarlari bu testte uretim icin dogrulanmaz. Test parola veya verifier yazdirmaz. Test kodunu uretimde kullanmayin.
Komut: .\.venv\Scripts\python.exe .\CTI_29_11C_TEST\cti_v2_29_11c_test.py

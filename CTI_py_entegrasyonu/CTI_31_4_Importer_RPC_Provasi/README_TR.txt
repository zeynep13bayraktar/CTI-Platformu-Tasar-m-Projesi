CTI 31.4 - Izole Collector + Validator + Importer RPC provasi
Proje klasorune ayiklayin ve calistirin:
.\.venv\Scripts\python.exe .\CTI_31_4_Importer_RPC_Provasi\cti_31_4_prova.py
Gereksinimler: PostgreSQL 18 araclari, psycopg, stix2-validator 3.3.2, mevcut TAXII spool.
Ana DB salt okunur; schema-only dump ve 55432'de ayri cluster. 31.2 ve 31.3 SQL
aynen korunur ve testleri tekrar calisir. 31.4 SQL sadece izole cluster'a uygulanir.
100 gercek nesne taze dogrulanir ve aktarilir. Sentetik tekrar, conflict, yeni surum,
relationship ve musteri kimlik cakismasi fixture'lari eklenir. Gercek musteri yoktur.
Importer servis rolu (NOLOGIN) yalniz iki RPC'ye erisir; dogrudan tablo ACL'si yoktur.
Mevcut invoker import fonksiyonu degistirilmeden ayri NOLOGIN fonksiyon sahibine
acilir. Bu ic rol, cakisma tespiti icin global STIX ID/surum okuma yetkisi ve sinirli
yazma yetkileri alir; servis rolu bu role uye degildir. Ayni ID'nin yabanci, sahipsiz
veya private olmayan surumleri varsa otomatik aktarim reddedilir. Bu red sonucunun
kimlik varligi yan kanalini tamamen kapattigi iddia edilmez.
Yalniz aktif platform TAXII kaynak 1 / Enterprise / collector dokumani / pending run /
taze validator sonucu (uyarisiz) islenir. Ham metin SHA256 ve JSON uyumu tekrar kontrol
edilir. Uyari iceren nesneler bu adayda aktarilmaz. Reddedilen veya bloklanan kayitlar
otomatik atlanmaz/silinmez. Kuyruk lease, run finalization, eszamanli kaynak kapatma,
policy degisimi yaris kosullari, gercek LOGIN, kaynak ag otantikligi, audit, scheduler,
artimli guncelleme, diger kaynaklar ve production performans henuz test edilmedi.
Ana DB'ye migration, veri, hesap, grant ya da publication uygulanmaz.
Beklenen: isolated_importer_rpc_verified. STOP olursa tam terminal ciktisini gonderin.

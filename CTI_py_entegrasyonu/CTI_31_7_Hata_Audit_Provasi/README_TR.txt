CTI 31.7 — Hata, lease yenileme ve servis denetim sicili provasi
Klasoru CTI_py_entegrasyonu altina cikartin. Onceki klasorleri silmeyin.
.\.venv\Scripts\python.exe .\CTI_31_7_Hata_Audit_Provasi\cti_31_7_prova.py
Kaynak 5432 salt okunur, schema-only; 55432 ayri gecici cluster. Internet yok.
31.2–31.6 aynen tekrar kurulur ve fixture testleri calisir. 31.7 SQL yeni aday.
3 claim/asama; sure doldugunda bir sonraki uygun claim en fazla 3 hak sonrasinda failed kaydeder. Izinli kaynak kapaliysa islem bekler. Anlik RPC hatasi kendi basina kalici sayilmaz; lease dolmasi ve yeniden claim gerekir. Yenileme aktif token ile 5–300 sn, ilk claim baslangicindan toplam 900 sn ust sinir. Lease testlerinde sentetik expiry zamanlari kullanilir; 31.6 gercek expiry testi de calisir. Journal yalniz commit edilen olaylar; payload/token yok, session_user kaydi, gercek login yok. DBA DDL ile korumayi degistirebilir; harici tamper-proof log degil. Reddedilen/rollback cagrilar burada saklanmaz. Audit retention, alerting, gercek kimlikler, kaynak dogrulugu ve worker entegrasyonu sonraki adimlar. Yeni tablo ile 54 izole tablo. SQL burada PostgreSQL uzerinde calistirilmadi.
Beklenen: isolated_retry_audit_verified

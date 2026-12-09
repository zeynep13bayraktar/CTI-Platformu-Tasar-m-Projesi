CTI 31.3 - Izole Collector + Validator RPC provasi
Proje klasorune ayiklayin. Calistirin:
.\.venv\Scripts\python.exe .\CTI_31_3_Validator_RPC_Provasi\cti_31_3_prova.py
Gereksinimler: PG18 araclari, psycopg, stix2-validator 3.3.2, mevcut TAXII spool.
Ana DB salt okunur, schema-only dump. 55432'de ayri cluster. 31.2 SQL degismedi;
31.3 SQL sadece izole cluster'a uygulanir. Test kaynaklari sentetiktir.
100 gercek TAXII nesnesine taze STIX dogrulamasi yapilir; bir hatali fixture reddedilir.
Mevcut submit_stix_validation tanimi korunur, validator servisinin dogrudan EXECUTE izni
izole adayda kaldirilir. Yeni listeleme ve sonuc RPC'leri kaynak 1/aktif platform/collector
belgesi/pending run/kuyruk icerigi ile sinirlidir. Servise tablo izni verilmez.
Sadece tek worker provasi. Lease, eszamanli kaynak kapatma, gercek kimlik/LOGIN,
provenance kaynaginin ag uzerinden kanitlanmasi, scheduler, importer, audit/monitoring
ve publication henuz tamamlanmadi. Validator rolunun verdigi sonuc guvenilen servis beyanidir;
SQL tek basina STIX validator calistirmaz. Ana DB'ye kurulum yapilmaz.
Beklenen: isolated_validator_rpc_verified. STOP olursa tam terminal ciktisini gonderin.

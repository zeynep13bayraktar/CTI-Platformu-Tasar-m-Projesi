CTI 33.1 - CISA KEV
Proje kokune cikartin. Mevcut .venv ile calistirin:
.\.venv\Scripts\python.exe .\CTI_33_1_CISA_KEV\cti_33_1_kev.py
jsonschema kutuphanesi gerekir (mevcut STIX validator bagimliliklarinda olabilir).
Kaynak: https://github.com/cisagov/kev-data (develop dalinin sabit commit'i).
Veri, sema, lisans, commit yaniti, kayit hashleri, farklar ve manifest state/snapshots altinda saklanir.
Tekrar calistirmada en son yerel snapshot ile karsilastirilir. Eksik CVE otomatik silinmez.
Tek kullanicili manuel denemedir; paralel calistirmayin. Hashler bozulma kontrolu icindir, imzali kaynak kaniti degildir.
PostgreSQL'e baglanmaz, parola istemez, STIX donusumu yapmaz, yayinlamaz. MITRE verisine dokunmaz.
Yerel sentetik test: python -m unittest test_kev.py

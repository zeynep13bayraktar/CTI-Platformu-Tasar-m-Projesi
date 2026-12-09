CTI 33.2 - CISA KEV eslestirme onkontrolu
Proje klasorune cikarin. 33.1'in dogrulanmis ilk snapshot klasoru aynen durmali.
.\.venv\Scripts\python.exe .\CTI_33_2_CISA_Eslestirme\cti_33_2_plan.py
Yalniz postgres parolasi (salt okunur). Parolayi paylasmayin.
Yedi mevcut tablonun sema ve constraint bilgisi raporlanir; exact CVE eslesmeleri adaydir.
CVE satirlari oldugu gibi saklanir; yeni STIX ID uretimi, DDL/DML, kaynak aktivasyonu veya yayin yok.
33.0 aktarim koprusunun dogrulandigini varsaymaz. Mevcut 54 tablo/31799 surum/4 kapali kaynak kontrol edilir.
Test: python -m unittest test_plan.py. Gercek PostgreSQL burada test edilmedi.

CTI 30.11 - GERCEK PRIVATE TOPLU AKTARIM

Proje klasorune cikartin. CTI_30_8_MITRE_Bundle/evidence/attack-20.1, CTI_30_9_Aktarim_Onkontrol/reports/plan.json ve masaustundeki CTI_30_10_Prova_Yedegi_20261203_111526 korunmali. pgAdmin, diger DB istemcileri ve veri toplayicilari kapali olmali.

.\.venv\Scripts\python.exe .\CTI_30_11_Gercek_Toplu_Aktarim\cti_30_11_aktar.py

Program once yeni yedek alir, izole geri yukleme yapar, onceki basarili prova tabaniyla karsilastirir. Onay: ELS 30.11 AKTAR. Gercek aktarim 250 nesnelik commitlerden olusur. Hata halinde onceki commitler ve sequence ilerlemeleri kalabilir. TEKRAR CALISTIRMAYIN; raporla salt okunur inceleme gerekir. Otomatik restore yok. Kaynaklar kapali, nesneler private, yayinlama yok. Gercek servis degil; tek seferlik yerel postgres bakimi. Onceki validator cache hashleri kullanilir.

Basari: local_30_11_bulk_import_verified. Son rapor ve yedegi saklayin.

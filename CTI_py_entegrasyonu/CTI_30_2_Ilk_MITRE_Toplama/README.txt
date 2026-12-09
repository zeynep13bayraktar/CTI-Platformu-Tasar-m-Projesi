CTI 30.2 - ilk gercek MITRE ornegi ve aktarim on kontrolu
PowerShell (proje kokunde):
.\.venv\Scripts\python.exe .\CTI_30_2_Ilk_MITRE_Toplama\cti_30_2_mitre.py
Gereksinimler: psycopg, stix2-validator (mevcut .venv).
--check-only sadece DB salt okunur; --self-test ag/DB olmadan zarf kontrolleri.
25 nesneye kadar tek TAXII sayfasi. Tam koleksiyon degil. Ham yanit ve her nesnenin
STIX 2.1 dogrulama sonucu snapshots altinda saklanir. COMPLETE yalniz raporlama
tamamlandiginda yazilir; tum nesnelerin gecerli oldugu anlamina gelmez.
Gercek kaynak sahibi, etkinlik ve aktarim yetkileri ayrica onaylanmadan DB yazimi
yapilmaz. Eski dosyalari degistirmez, yeni SQL migrasyonu yoktur.

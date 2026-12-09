CTI 33.6 - NVD KEV aktarimi
Proje kokune cikar. 33.4 ve 33.5 basarili raporlari ve orijinal yerel kanitlar gerekir.
.\.venv\Scripts\python.exe .\CTI_33_6_NVD_Aktarimi\cti_33_6_aktar.py
PostgreSQL postgres parolasi yalniz yerel terminale girilir. ELS 33.6 AKTAR onayi olmadan veri yazilmaz.
19 orijinal JSON yaniti ayri raw_documents/snapshot olarak, 1810 CVE gozlemi olarak saklanir. Kaynak kapali ve yayin yasak. Mevcut 56 tablo ve 29 rol korunur. 20 snapshot, 3620 kaynak gozlemi, 1810 benzersiz CVE beklenir. NVD sema/lisans baytlari temin edilmedigi icin NULL; NVD atif bildirimi ve retrieval kaniti manifestte. Tam NVD kapsami, tam JSON schema validasyonu, tenant erisimi, otomatik aktarim/yayin yok. Backup archive kontrolu var, restore provasi yok. Belirsiz commit durumunda tekrar calistirma. Basarisiz transaction sequence boslugu birakabilir.
Yerel testler: 5 sentetik evidence testi ve Python AST. Gercek PostgreSQL testi yapilmadi.

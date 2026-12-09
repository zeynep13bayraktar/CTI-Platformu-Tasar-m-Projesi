CTI 32.4 - yerel servis hesaplari kurulumu
Proje kokune cikartin; 32.3 basarili raporu ve live_hba_candidate.txt korunmali.
pgAdmin'i kapatin. PowerShell:
.\.venv\Scripts\python.exe .\CTI_32_4_Servis_Hesap_Kurulumu\cti_32_4_kurulum.py
Program ana HBA dosyasini OTOMATIK degistirmez. Guncel HBA'nin orijinal kopyasi
reports altinda saklanir; bu dosyalar ozel, gondermeyin/yayinlamayin.
Programin gosterdigi HBA dosyasini yonetici olarak Notepad ile acip sadece
prepend_rules.txt icindeki dort satiri (yorum + 3 kural) EN BASA ekleyin.
Diger satirlari silmeyin. Kaydedip ELS HBA HAZIR yazin. Program orijinal
icerigi ve kural sirasini dogrular. Unix socket etkinse durur.
Parola yoneticisinde uc ayri rastgele parola olusturup saklayin, en az 20
karakter. Yalnizca yerel gizli parola istemine girin. Chat'e gondermeyin.
ELS 32.4 KUR onayi ile sadece uc rol ve uc uyelik eklenir; veri degismez.
Basari: local_32_4_service_logins_verified. Kaynaklar kapali kalir.
Hata olursa yeniden calistirmayin. HBA kurallarini yeni hesaplar LOGIN iken
kaldirmayin. Hesaplar bu calistirmada olustuysa hata halinde NOLOGIN yapilmaya
calisilir. Raporu ve terminal ciktisini inceleyin (HBA yedegi/parola degil).
Gercek PostgreSQL testi henuz yapilmadi. Kalici parola deposu yoktur;
uretim vault, OS servis kimlikleri, TLS, kaynak dogrulugu, scheduler sonraki isler.

FIX1: ACL sorgularinda tablo ve sequence OID listeleri MATERIALIZED CTE ile
onceden ayrilir. Kontroller kaldirilmadi. HBA kurallari degismedi.

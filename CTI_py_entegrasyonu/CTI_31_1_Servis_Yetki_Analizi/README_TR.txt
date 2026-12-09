CTI 31.1 — Servis yetki analizi (salt okunur)
Python + mevcut psycopg / PostgreSQL 18. Ana DB: cti_platformu_vt, localhost 5432.
Proje klasorune ZIP'i cikart. PowerShell:
.\.venv\Scripts\python.exe .\CTI_31_1_Servis_Yetki_Analizi\cti_31_1_yetki.py

Program hicbir CTI fonksiyonunu calistirmaz; yalniz katalog ve toplu sayim SELECT sorgulari.
Sifre terminalden okunur; rapora yazilmaz. Rapor yerelde reports altinda saklanir.
Rapor sema ve yetki metadatasi icerir; paylasmadan once incele, gizli ortam bilgisi varsa sil.

Tasarim hedefi (henüz kurulmadı):
- Collector: yalniz yetkilendirilmis etkin kaynak, sinirli belge/kuyruk olusturma; dogrulama sonucu yazamaz.
- Validator: kuyruktaki tam payload ile bagli dogrulama; kaynak, sahiplik ve yayinlama degistiremez.
- Importer: sadece dogrulanmis kayitlari, sahipligi guvenilir kaynak iliskisinden alarak private aktarir.
- Scheduler: kontrol, tekrar deneme, kaynak bazli checkpoint; aktarma/yayin yetkisi yok.
- Fonksiyon sahipleri NOLOGIN; servis loginleri ayrica ve kısıtlı tanımlanacak.
- Mevcut administrator import fonksiyonu doğrudan servise açılmayacak. Yeni kontrollü RPC, duplicate/conflict, kaynak pasifleşmesi ve idempotency testleri gerektirir.
- Haklar katalog seviyesindedir; RLS calisma testi, izole fixture, concurrency ve gerçek servis kimlikleri daha sonra.

# 4.5.F — Birleşik actor API ve bağlantı izolasyonu (DEV)

Yalnızca iki Python test dosyası ekler. Mevcut 4.5.E API kodu, PostgreSQL şeması ve DPAPI kayıtları değişmez. 4.4–4.5.E paketlerinin kurulmuş olması gerekir.

## Çalıştırma

1. 8003 sunucusunu Ctrl+C ile durdurun (giriş sınırını ve test oturumlarını sıfırlamak için). PostgreSQL 55432 açık, 8001/8002, React ve veri toplama servisleri kapalı kalsın.
2. ZIP'i CTI_py_entegrasyonu ana klasörüne çıkarın.
3. .venv aktif terminalde `python -m unittest discover -s api -p "test_*_dev.py" -v` çalıştırın. Bu paketler ile 145 test beklenir; başka eşleşen yerel test dosyaları varsa sayı farklı olabilir.
4. `python -m uvicorn api.stix_search_actor_dev:app --host 127.0.0.1 --port 8003 --workers 1 --no-access-log`
5. Ayrı terminalde `python -m api.verify_stix_combined_actor_dev`. Üç uygulama parolasını girin, PostgreSQL parolası gerekmez. Demo için iki oturum oluşturulur; toplam dört başarılı login mevcut dakikada 5 genel ve 3 e-posta bazlı limite uygundur. Yeni denemeler öncesinde önceki test oturumlarını ve rate limiter durumunu temizlemek için test sunucusunu yeniden başlatın.

## Kontroller

F00: doğru OpenAPI başlığı ve yedi endpoint. F01: üç kullanıcı, dört ayrı token, profil, aktör ve beklenen görünürlük. F02: aynı organizasyonda list/detail/search tutarlılığı, farklı organizasyonda boş liste/arama, aynı 404 gövdesi; actor override denemesi. F03: üç istemciyle iki tur paralel HTTP istekleri (me/list/detail/search), her istek ayrı HTTP opener kullanır. F04: eksik/geçersiz token bütün korumalı endpoint'lerde 401, 4/5/6 numaralı sürümler 404. F05: Demo'nun bir oturumunu kapatmak diğer üç oturumu etkilemez; kapatılan token her korumalı endpoint'te reddedilir. F06: tüm dört oturumun iptali. Normal hata durumunda finally bloğuyla oturumlar kapatılmaya çalışılır. Zorla kapanma veya bağlantı kaybında sunucuyu yeniden başlatın.

Başarı mesajı: `4.5.F COMBINED ACTOR API VERIFIED - LIST DETAIL SEARCH ENABLED`.

## Sınırlamalar

Test verileri sabit 31.799 sürümlük DEV kümesini, geçerli MITRE incelemesini, 31.796/31.796/0 görünürlüğü ve 4/5/6 kapalı sürümlerini varsayar. MITRE onayının son bilinen bitişi 15 Aralık 2026 17:38:36 Türkiye saati; görünürlük uyuşmazlığı varsa önce inceleme durumunu doğrulayın. Veri toplama ya da yetki değişikliği sırasında çalıştırmayın. Paralel HTTP testleri SQL sorgularının kesin eşzamanlı yürüdüğünü veya tüm yarış koşullarının güvenli olduğunu kanıtlamaz. Üretim yük testi, iptal/yazma yarışları, TAXII, merkezi oturum deposu ve genel güvenlik regresyonları kapsam dışıdır.

Yerel geliştirme ortamında 145 test geçti. İki yeni test gerçek ASGI yönlendirmeleriyle, ancak temsili veritabanı bağlantılarıyla çalışır; ikincisi yapay Foreign veri sızıntısında doğrulayıcının başarısız olduğunu kontrol eder. Windows DPAPI, çalışan PostgreSQL ve gerçek ağ üzerinden canlı test henüz burada çalıştırılmamıştır.

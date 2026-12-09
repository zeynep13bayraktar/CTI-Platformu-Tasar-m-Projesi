# Frontend — Backend entegrasyon planı

## Durum ve kapsam

Frontend'in 14 aşamalı bağımsız geliştirme planının son güncellemesi. Ekranlar sentetik ve salt okunur. Bu belge yeni endpoint'leri tanımlamak için bir **öneri** olup uygulanmış bir OpenAPI sözleşmesi değildir. Aşağıdaki altı mevcut endpoint, önceki geliştirme/test aşamasının kayıtlarından aktarılmıştır; son API kaynak kodu ve OpenAPI dosyası bu frontend paketinde bulunmaz. Entegrasyon başlamadan önce backend'deki `docs/api/openapi.dev.json` ile parametreler, yanıtlar ve hata kodları yeniden karşılaştırılmalıdır.

## Mevcut geliştirme API'si (önceki test ortamı)

`python -m uvicorn api.stix_dev:app --host 127.0.0.1 --port 8001`

- İzole PostgreSQL: `cti_api_dev`, port 55432. Ana veritabanı `cti_platformu_vt` değiştirilmemelidir.
- Swagger: `http://127.0.0.1:8001/docs`.
- Tek demo kimliğiyle yapılan 76 backend kontrolü daha önce başarılı olmuştu. Bu, çok kullanıcılı/üretim ortamının tamamlandığı anlamına gelmez.

| Method | Yol | Mevcut işlev |
|---|---|---|
| POST | `/api/v1/auth/login` | E-posta/parola ile bearer token; önceki sürüm 1800 s TTL |
| GET | `/api/v1/auth/me` | Kullanıcı/organizasyon bilgisi |
| POST | `/api/v1/auth/logout` | Token iptali |
| GET | `/api/v1/stix/versions` | limit ve oldest_first ile sürüm listesi |
| GET | `/api/v1/stix/versions/{version_id}` | STIX payload ve sürüm bilgisi |
| GET | `/api/v1/stix/search` | q, object_type, limit ile arama (mevcut kapsam sınırlı) |

Liste/arama, demo UI'nin tüm alanlarını ve filtrelerini henüz sunmaz. Mevcut test kullanıcısı geçmiş testte yalnız bir STIX sürümünü görebiliyordu (31.799 sürüm içinden); MITRE statement marking erişimi çözümlenmeden tam veri gösterimi beklenmemeli. Güvenlik kuralı gevşetilmemeli. Üç eski politika eksik kayıt, olası kodlama sorunu, aralıklı 503 nedeni, token süre aşımı ve gerçek çok kullanıcılı doğrulama da açık konulardır.

## 29 ekranın API ihtiyaçları

Tüm yollar `/api/v1` öneki altındadır. Önerilen GET uçları henüz geliştirilmemiştir; exact response modelleri daha sonra birlikte kesinleştirilmelidir. Birçok ekran aynı katalog endpoint'ini tür filtreleriyle paylaşabilir.

| Ekran (page id) | Mevcut dayanak / önerilen yeni API | Gereken veri |
|---|---|---|
| Genel Bakış (dashboard) | GET `/dashboard/summary`, `/dashboard/activity`, `/dashboard/recent` | Dönemsel aday/sürüm/ilişki/işleme toplamları, kaynaklar, son kayıtlar |
| Gelişmiş Arama (search) | Mevcut `/stix/search`; genişlet | Payload, kaynak, tarih, sıralama, sayfalama; yetkili sonuç toplamı. Sayfa araması yerel; yönetim kayıtları için yetki kontrollü ayrı arama uçları veya sunucu taraflı birleşik arama gerekli |
| Analizler ve Raporlar (reports) | Önerilen `/objects?types=report,note` | Rapor, not ve object_refs |
| Gözlemler (observations) | Önerilen `/objects` + `/observables` | Indicator pattern, SCO değerleri, hash, kaynak |
| Olaylar (incidents) | Önerilen `/objects?types=incident` | Olay ve erişilebilir ilişkileri |
| Tehdit Aktörleri (actors) | Önerilen `/objects?types=threat-actor` | Profil, aliases, motivasyon |
| Kampanyalar ve Gruplar (campaigns) | Önerilen `/objects?types=campaign,intrusion-set` | Kampanya ve intrusion-set |
| Zararlı Yazılımlar ve Araçlar (malware) | Önerilen `/objects?types=malware,tool` | Malware ve tool detayları |
| Zafiyetler (vulnerabilities) | Önerilen `/vulnerabilities` | CVE/CVSS sürümü, vektörü, kaynak, STIX bağı |
| MITRE ATT&CK (mitre) | Önerilen `/mitre/matrix` | Domain, teknik, taktik, alt teknik; gerçek ilişki sayıları |
| İlişki Ağı (graph) | Önerilen `/graph` | Merkez, derinlik, tür, erişilebilir düğüm/kenarlar, limit |
| STIX Nesneleri (stix) | Mevcut `/stix/versions` ve detay; önerilen `/objects` | Güncel/tüm sürümler, sayfa, kaynak ve filtreler |
| Veri Kaynakları (sources) | Önerilen `/sources` | Kaynak, lisans, zamanlama, etkinlik |
| Veri Toplama ve Aktarım (collection) | Önerilen `/collection/runs`, `/collection/documents` | Toplama geçmişi, güvenli belge özeti |
| Doğrulama ve İçe Aktarma (validation) | Önerilen `/ingestion/items`, `/ingestion/events`, `/ingestion/leases` | Durum, deneme, güvenli rezervasyon bilgileri |
| Çakışmalar ve Hatalar (conflicts) | Önerilen `/ingestion/conflicts`, `/ingestion/items` | Yetkili mevcut/gelen içerik, doğrulama hataları |
| TAXII Koleksiyonları (taxii) | Önerilen `/sharing/collections`, `/sharing/roots`, `/sharing/memberships`, `/sharing/peers`, `/sharing/sync` | Koleksiyon ve üyelikler, uzak eş özeti |
| Paylaşım Politikaları (sharing-policies) | Önerilen `/sharing/policies`, `/sharing/grants`, `/sharing/collection-permissions`, `/sharing/marking-rules` | Sürüm bazlı politika ve izinler |
| Yayın Onayları (approvals) | Önerilen `/sharing/release-decisions` | Karar, süre, revizyon, inceleme; sunucuda hesaplanan uygunluk |
| Kullanıcılar (users) | Önerilen `/iam/users` | Hesap ve yetkili üyelik/rol özeti |
| Organizasyonlar (organizations) | Önerilen `/iam/organizations`, `/iam/memberships` | Tenant ve üyelikler |
| Kullanıcı Grupları (groups) | Önerilen `/iam/groups` | Üyeler, roller, revizyon |
| Roller ve İzinler (roles) | Önerilen `/iam/roles`, `/iam/permissions`, `/iam/assignments`, `/iam/privileged-requests`, `/iam/authorities`, `/iam/authority-proposals` | Rol kataloğu, incelemeler ve atamalar |
| Marking ve Erişim Politikaları (markings) | Önerilen `/iam/clearances`, `/iam/restrictions`, `/iam/authorized-members`, `/iam/foreign-group-consents` | Erişim kısıtlamaları, izin ve onaylar |
| Denetim Kayıtları (audit) | Önerilen `/audit` | Aktör, hedef, sonuç, güvenli metadata, request ID |
| Sistem Sağlığı (health) | Önerilen `/health`, `/health/services` + yetkili ingestion özetleri | Canlı ölçüm, ölçüm zamanı, işlem geçmişinden ayrı |
| Ayarlar ve Profil (settings) | Mevcut `/auth/me`; önerilen etkin izin özeti | Doğrulanmış profil, organizasyon ve gerçek erişim; UI tercihleri yerel kalabilir |
| AI Asistanı (ai) | Birinci dönem kapsam dışı | İkinci dönem |

## Ortak nesne veri modeli

Mevcut demo `version_id`, `stix_id`, `object_type`, `ingested_at`, `payload`, `sources`, `display_name` kullanır. Gerçek API'nin döndürdüğü alanlar için açık adapter gereklidir. Nesne detayına ait ilişkiler, object_refs, kaynaklar ve sürüm geçmişi erişim filtrelerinden geçmiş ayrı sonuçlar olarak sunulabilir. `ObjectDetail.jsx` ve `ObjectExplorerPage.jsx` halen demo veri modüllerini kullanır; gerçek API adapter'ı bu sürümde yazılmamıştır. Veri kaynağı bağımsız bir katmana taşınmalı, sentetik ve gerçek modların birbirine karışması engellenmelidir.

## Önerilen uygulama sırası

1. Son backend kaynak kodu, OpenAPI ve şemayı yeniden doğrula. Önceki API testlerini yeniden çalıştır. İzole veritabanını kullan.
2. Frontend'in Vite geliştirme proxy'si veya kesin origin'lerle CORS yapılandırması; localhost ayrımını koru. Üretimde HTTPS. Ağ erişimini varsayılan olarak açma.
3. Gerçek login → me → logout akışı; demo ile gerçek mod ayrımı. Bearer token'ı JS belleğinde tut; URL, log, localStorage veya depoya koyma. 401'de oturumu temizle, 403'te yetki hatası, 422'de doğrulama mesajı, 429'da geri çekilme, 503'te bağlantı mesajı. Token süresi ve logout sonrası geçersizliği test et.
4. MITRE marking/lisans sorununu mevcut RLS, IAM ve kaynak politikalarını bozmadan çöz; erişilemeyen nesne varlığını ifşa etme. Sürüm listeleme ve detayla ilk gerçek okuma testi.
5. Ortak nesne adapter'ı, sunucu taraflı arama/sayfalama, CVE/observable, ilişkiler ve referanslar. Kullanıcıya yalnız yetkili sayıları göster.
6. Dashboard, Graph, MITRE, veri kaynakları ve işleme yönetimi için salt okunur endpoint'leri ekle. Sonra paylaşım/IAM/audit/health. Gerçek veride boş ve hata durumlarını test et.
7. Yönetim yazma işlemlerini ayrı kapsam olarak ele al: yetki kontrolü, işlem bütünlüğü, görev ayrılığı, audit, revizyon ve iptal. UI'da butonu gizlemek güvenlik sınırı değildir. Hassas lisans/marking ve alıcı uygunluğu her yayında tekrar sunucuda doğrulanmalı.
8. Gerçek çok kullanıcılı kimlik, tenant izolasyonu, çapraz tenant nesne/kenar/count erişimi, eşzamanlı değişiklik ve regresyon testleri; üretim sertleştirmesi.

Demo fixture'ları resmi STIX doğrulayıcısından geçmedi. Gerçek olmayan bir riski, tespiti veya yetkiyi göstermemek temel tasarım ilkesidir. Backend'in güncel sözleşmesi ile bu öneri çelişirse önce sözleşme ve güvenlik koşulları teyit edilmelidir.

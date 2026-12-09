# ELS CTI — Development API

## 1. Amaç

Bu API, CTI platformunun PostgreSQL veritabanı ile kullanıcı arayüzü arasındaki iletişimi sağlamak amacıyla FastAPI kullanılarak geliştirilmiştir.

## 2. Kullanılan teknolojiler

- Python
- FastAPI
- Uvicorn
- PostgreSQL
- Psycopg
- Windows DPAPI
- PBKDF2-HMAC-SHA256
- Bearer Token Authentication
- IAM ve RBAC
- Row-Level Security (RLS)
- STIX 2.1
- OpenAPI ve Swagger UI

## 3. API bağlantı bilgileri

- Base URL: http://127.0.0.1:8001
- Swagger UI: http://127.0.0.1:8001/docs
- OpenAPI: http://127.0.0.1:8001/openapi.json
- API prefix: /api/v1

API, gerekli yerel test ortamı ve kimlik bilgileri hazırlandıktan sonra aşağıdaki komutla başlatılır:

`python -m uvicorn api.stix_dev:app --host 127.0.0.1 --port 8001`

## 4. Endpoint'ler

| Metot | Endpoint | Açıklama |
|---|---|---|
| POST | /api/v1/auth/login | Kullanıcı girişi |
| GET | /api/v1/auth/me | Oturum ve kullanıcı bilgileri |
| POST | /api/v1/auth/logout | Oturum sonlandırma |
| GET | /api/v1/stix/versions | STIX sürümlerini listeleme |
| GET | /api/v1/stix/versions/{version_id} | STIX sürüm detayları |
| GET | /api/v1/stix/search | STIX arama ve filtreleme |

## 5. Kimlik doğrulama

Kullanıcı, login endpoint'ine email ve password alanlarını içeren bir JSON isteği gönderir.

Başarılı giriş sonucunda access_token, token_type ve expires_in alanları döndürülür.

Korumalı endpoint'lere gönderilen isteklerde aşağıdaki HTTP başlığı kullanılmalıdır:

`Authorization: Bearer ACCESS_TOKEN`

Oturum süresi 1800 saniyedir. Oturum sonlandırıldığında veya API sunucusu yeniden başlatıldığında ilgili token geçersiz hale gelir.

## 6. STIX parametreleri

### Listeleme

- limit: 1–100, varsayılan 50.
- oldest_first: Eskiden yeniye sıralama, varsayılan false.

### Detay

- version_id: Pozitif tam sayı.

### Arama

- q: STIX kimliği veya nesne adı üzerinden arama.
- object_type: STIX nesne türü.
- limit: 1–100, varsayılan 50.

Listeleme ve arama sonuçları kullanıcının veritabanındaki erişim izinleriyle sınırlandırılır.

## 7. HTTP durum kodları

| Kod | Açıklama |
|---|---|
| 200 | Başarılı işlem |
| 401 | Geçersiz kimlik bilgileri veya oturum |
| 404 | Nesne bulunamadı veya erişim izni yok |
| 422 | Geçersiz istek parametreleri |
| 429 | Giriş denemesi sınırı aşıldı |
| 503 | İlgili servis kullanılamıyor |

## 8. Güvenlik mimarisi

- PostgreSQL bağlantı parolalarının DPAPI ile korunması.
- Kullanıcı parolalarının salt ve PBKDF2-HMAC-SHA256 ile hashlenmesi.
- Oturum anahtarlarının hashlenerek bellekte tutulması.
- PostgreSQL bağlantılarının salt okunur olarak gerçekleştirilmesi.
- Parametreli SQL sorguları.
- Kullanıcı ve kuruluş kimliğinin doğrulanması.
- IAM, RBAC ve RLS tabanlı erişim kontrolü.
- Marking ve nesne erişim politikalarının uygulanması.
- Giriş denemelerinin sınırlandırılması.

## 9. Test sonuçları

| Test paketi | Toplam | Başarılı | Başarısız |
|---|---:|---:|---:|
| API entegrasyonu | 27 | 27 | 0 |
| Oturum ve kimlik güvenliği | 17 | 17 | 0 |
| Veritabanı güvenliği | 20 | 20 | 0 |
| Regresyon | 12 | 12 | 0 |
| **Toplam** | **76** | **76** | **0** |

Testler izole geliştirme ortamında gerçekleştirilmiştir.

## 10. Mevcut sınırlamalar ve açık işler

- API şu anda tek kullanıcılı geliştirme ortamında çalışmaktadır.
- Test veritabanı cti_api_dev, PostgreSQL portu 55432'dir.
- Ana veritabanı cti_platformu_vt üzerinde gerçek kullanıcı entegrasyonu tamamlanmamıştır.
- MITRE ATT&CK statement marking erişim süreci geliştirilmelidir.
- Erişim politikası bulunmayan üç eski kayıt incelenmelidir.
- Lisans metinlerindeki olası karakter kodlama problemi incelenmelidir.
- Aralıklı 503 hatalarının kesin nedeni araştırılmalıdır.
- Çok kullanıcılı kimlik yönetimi, HTTPS ve üretim ortamı oturum yönetimi tamamlanmalıdır.
- Oturum süre aşımı ayrıca test edilmelidir.
- Frontend entegrasyonu ve gerekli CORS yapılandırması tamamlanmalıdır.

Bu API, üretim ortamına hazır nihai sürüm değil, doğrulanmış bir geliştirme sürümüdür.

## 11. API sözleşmesi

Makine tarafından okunabilir OpenAPI sözleşmesi aynı klasörde bulunan openapi.dev.json dosyasında yer almaktadır.

Parolalar, aktif token'lar ve yerel parola deposu dosyaları kaynak kod deposunda paylaşılmamalıdır. <3 
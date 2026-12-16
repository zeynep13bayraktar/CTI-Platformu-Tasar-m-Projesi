# Aşama 10 — Paylaşım yönetişimi rollback kanıtı

## Önkoşullar
S100–S104 tamamlandı; 31.796 private policy, altı gerçek kaynak redistribution=false, TAXII kayıtları ve ayrıcalıklı authority/request kayıtları boş. Sadece `cti_api_dev`, TCP localhost 55432, postgres. Ana DB 5432 kullanılmaz. API, frontend ve veri toplama/işleme servisleri kapalı olmalı. Güncel test DB yedeği al. psql `-X -v ON_ERROR_STOP=1` ile tek dosyayı çalıştır. Hata halinde psql bağlantısının kapanması açık transaction'ı geri alır; tekrar çalıştırmadan önce çıktı incelenir.

## Kapsam
G100 ortam/baseline; G101 mevcut üç aktörün fonksiyon EXECUTE hakkına rağmen yönetim işlemlerinden reddi ve doğrudan tablo ACL; G102 üç ayrı kişi ile mevcut ayrıcalıklı rol RPC akışı, kendi talebi ve requester/target onaylarının reddi; G103 kuruluş okuma izni, görünürlük ve dış yayın ayrımı; G104 yalnız sentetik kaynak ve politika izinleri ile release uygunluğu; G105 karar iptali, nesne okuma izninin iptali, yeni grant revision ile eski kararın dirilmemesi, tekrar açık onay; G106 reviewer rol iptali, uygunluk ve audit kontrolleri; G107 rollback sonrası seçilmiş tablo hashleri ve sayılar.

Bu script gerçek aktörlerin SESSION AUTHORIZATION bağlamını kullanır, fakat bütün test rol/üyelik/authority/karar/kaynak kayıtları yalnız açık transaction içindedir. Geçici authority satırları yönetici tarafından test fixture olarak eklenir; gerçek authority custodian bootstrap/proposal akışını kanıtlamaz. Foreign geçici ikinci üyelik alır, gerçek bir ekip üyesine atama yapılmaz. Gerçek 31.796 erişim politikasına veya altı kaynak konfigürasyonuna yazılmaz. Bir sentetik kaynağın ve sentetik nesnenin redistribution alanları yalnız test için değiştirilir; bu kayıtlar rollback olur. MITRE gate, IAM ve pipeline grant/audit durumunu fingerprint kapsar. `is_taxii_export_candidate` gerçek ağ gönderimi değildir; hiçbir TAXII sunucusuna bağlanılmaz. RPC tarafından kullanılan sequence değerleri PostgreSQL'de rollback ile geri dönmeyebilir; fingerprint sequence sayaçlarını kapsamaz, ID boşlukları oluşabilir. Baseline kontrolü tüm veritabanı içeriğiyle bire bir eşitlik iddiası değildir. Test amaçlı unmarked synthetic nesne kullanılır; gerçek TLP kurallarını gevşetmez. Üretim sertifikasyonu, gerçek HTTP/yönetim UI, gerçek custodian onboarding, eşzamanlılık, tüm marking/expiry kombinasyonları ve gerçek TAXII 2.1 protokol servisi kapsam dışı.

## Beklenen son marker
`STAGE 10 SHARING GOVERNANCE PROOF VERIFIED - ROLLBACK ONLY; NO EXPORT`

## Yerel doğrulama
Kaynak şema ve önceki kullanıcıda başarılı katalog proof fixture'larıyla karşılaştırıldı. Statik referans/transaction kontrolleri yapıldı. Gerçek PostgreSQL, parser, HTTP ve tarayıcı testi çalıştırılmadı. Yeni migration veya API/frontend değişikliği yok.

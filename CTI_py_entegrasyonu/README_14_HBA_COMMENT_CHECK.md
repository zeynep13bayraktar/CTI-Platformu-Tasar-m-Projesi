# T162Y — HBA ham fark ayrıştırması

T162X1/X4 PASS, eski parsed rules only=True, yeni prefix=False, STOP_UNEXPECTED_CHANGE. Ardından eski verify aynı içerik hatasıyla durdu. T162 kabul edilmedi; hesap oluşturulmadı. T160 migration veya T162 prepare tekrar çalıştırılmaz.

İki Python dosyasını backend köküne kopyala. Önceki T162 dosyaları gereklidir. Diğer istemciler/servisler kapalı, 5432/55432 açık, 55433 kapalı kalsın. Aktif .venv:

```powershell
python -m unittest -q test_cti14_hba_comment_check
python .\cti14_hba_comment_check.py
```

14 test OK. `CHECK-HBA-DIFF-14`, ana postgres parolası (salt okunur). Program hiçbir canlı dosyayı değiştirmez, hesap açmaz. Orijinal hash, adayın yeniden türetilmiş içeriği, T160/T161/T162 zinciri, ana snapshot ve HBA iki kez doğrulanır. T162Y3 yalnız diff işlem türü, satır numarası/sayısı ve satır sınıfı (comment/blank/noncomment) gösterir, ham metin değil.

- EXACT_ALREADY: eski `--verify` çalıştır.
- OLD_RULES_COMMENT_OR_BLANK_ONLY veya NEW_RULES_COMMENT_OR_BLANK_ONLY: karşılık gelen parsed kurallar eşleşiyor ve yorum/boş satırlar hariç ham satırlar (LF normalize) birebir aynı. Satır devamı (`\`) ve lone CR durumunda bu sınıflandırma reddedilir. BOM farkı ayrıca belirtilir. Orijinal yorumları geri yüklemeyi ve hazırlanmış login prefix'i kurmayı açıkça kabul ediyorsan ve başka yazıcı yoksa terminaldeki PowerShell bloğunun tamamını tek seferde çalıştır. Gerekirse aynı kullanıcı ile yönetici PowerShell. Mevcut canlı byte içeriği `pg_hba.before_comment_fix` olarak yedeklenir, hash kontrolleri yapılır ve aday kopyalanır. Kopya atomik değildir; başka istemci/yazıcı çalışmamalı. Komutları paylaşma. Başarılı çıktı `HBA CANDIDATE COPIED - RUN ORIGINAL VERIFY`.
- STOP_NONCOMMENT_OR_CONTINUATION_CHANGE veya FAIL: dur, hiçbir kopya veya verify yapma; T162Y satırlarını gönder. Ham dosya içeriğini, hashleri, komutları, parolaları paylaşma. Daha sonra gerekirse dosyaları yerelde karşılaştıracağız.

Başarılı kopya veya EXACT_ALREADY sonrası:

```powershell
python .\cti14_hba_scope.py --verify
```

`VERIFY-HBA-14`, ana postgres parolası. T162C/D ve `STAGE 14 HBA SCOPE VERIFIED - NO ACCOUNT; ACTOR AUTHENTICATION PENDING` beklenir. Teşhis başarısı kabul değildir.

Yerel 14 yeni + 23 önceki unittest başarılı. Gerçek Windows/PG ve kopyalama testleri bekliyor. PostgreSQL 18 belgeleri: https://www.postgresql.org/docs/18/auth-pg-hba-conf.html (yorumlar, boş satırlar, devam satırları), https://www.postgresql.org/docs/18/view-pg-hba-file-rules.html. Parsed gösterim tek başına ham kural semantiğinin tüm ayrıntılarını kanıtlamaz; bu yüzden aktif satırlarda byte eşitliği aranır.

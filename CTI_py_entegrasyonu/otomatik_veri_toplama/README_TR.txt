CTI PLATFORMU - OTOMATIK VERI TOPLAMA VE STIX 2.1 NORMALIZASYON MODULU

Kapsam:
1. Veri kaynaklari: MITRE ATT&CK (TAXII 2.1), abuse.ch Feodo Tracker (OSINT CSV),
   SANS Internet Storm Center Advisories (RSS XML), CISA KEV (JSON API).
2. Veri toplama adaptorleri: adapters.py
3. STIX 2.1 normalizasyonu: normalizer.py (stix2-validator==3.3.2 ile 0 hata / 0 uyari)
4. Pipeline entegrasyonu: pipeline.py (Collector-Validator-Importer yerel staging +
   PostgreSQL RPC koprusu: cti.v2_collect_taxii_page, v2_claim_validation,
   v2_finish_validation, v2_claim_import, v2_finish_import)
5. Zamanlayici (Scheduler): scheduler.py (--once, --loop, --force, --print-windows-task)
6. Hata yonetimi ve API hiz limiti: http_client.py (timeout, retry/backoff, HTTP 429 Retry-After, dosya kilidi)
7. Kaynak izleme: monitor.py (api/source_metadata_contract_dev.py ve api/pipeline_contract_dev.py uyumlu)
8. Testler: test_otomatik_toplama.py

Calistirma Komutlari (CTI_py_entegrasyonu klasorunde):
- Birim ve sozlesme testleri:
  .\.venv\Scripts\python.exe -m unittest -v otomatik_veri_toplama.test_otomatik_toplama

- Tum kaynaklardan gercek veriyle tek seferlik toplama:
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --once --force --limit 5

- Tekrar eden veri (duplicate) testi icin ayni komutu ikinci kez calistirin:
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --once --force --limit 5

- Kaynak izleme durumunu goruntuleme:
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --status
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --status-json

- Surekli zamanlayici dongusu:
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --loop --tick-seconds 60

- Windows Gorev Zamanlayici kayit komutu:
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --print-windows-task
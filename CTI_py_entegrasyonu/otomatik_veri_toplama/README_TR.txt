CTI PLATFORMU - OTOMATIK VERI TOPLAMA VE STIX 2.1 NORMALIZASYON MODULU (v1.1)

Kapsam:
1. Veri kaynaklari (yerel SQLite ID 101..105; PostgreSQL data_sources 1..5 ile cakismaz):
   - mitre_taxii  (101): MITRE ATT&CK Enterprise (TAXII 2.1, artimli more/next, redistribution_allowed=False)
   - feodo_osint  (102): abuse.ch Feodo Tracker (OSINT CSV, c2_status + coklu port/malware birlestirme)
   - sans_isc_rss (103): SANS Internet Storm Center (RSS XML, CVE external_references baglantisi)
   - cisa_kev_api (104): CISA Known Exploited Vulnerabilities (JSON API)
  - nvd_api      (105): NIST NVD CVE API 2.0 (startIndex/totalResults sayfalama + 120 gunluk artimli lastMod penceresi)
2. STIX 2.1 normalizasyonu (normalizer.py):
   - stix2-validator==3.3.2 ile 0 hata / 0 uyari.
   - Sabit id ve created, degismeyen icerikte sabit modified, icerik degisikliginde ilerleyen modified.
   - Eksik tarihlerde sabit 2024 degeri uydurulmaz; ilk normalizasyon zamani kalici saklanir.
   - UYARI: state/pipeline_state.sqlite3 icindeki stix_id_registry tablosu sifirlanirsa
     yerel uretilen STIX UUIDv4 kimlikleri yeniden olusturulur.
3. Pipeline ve izlenebilirlik (pipeline.py):
   - Collector-Validator-Importer yerel staging + atomik lease kontrolu (id + asama + token + sure).
   - Ham HTTP kaniti (raw_fetch_evidence) ile normalizasyon zarfi (raw_documents) ayrilmistir.
   - Kaynak basina last_attempt_at, last_success_check_at ve last_change_at ayri tutulur.
  - NVD sayfalama durumu (nvd_start_index, nvd_last_mod_end, nvd_window_end) source_sync_state tablosunda kalici saklanir.
   - PostgresRpcBridge.collect_taxii_page yalnizca mitre_taxii icin izinlidir.
   - redistribution_allowed yerel --export-stix filtresidir; PostgreSQL yayin onayi yerine gecmez.

Calistirma Komutlari (CTI_py_entegrasyonu klasorunde):
- Birim ve kabul testleri:
  .\.venv\Scripts\python.exe -m unittest -v otomatik_veri_toplama.test_otomatik_toplama

- Tum kaynaklardan gercek veriyle tek seferlik toplama (hatada sifirdan farkli cikis kodu):
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --once --force --limit 5

- Tekrar kontrolu (no_changes) ve artimli TAXII testi:
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --once --force --limit 5

- Paylasima izinli STIX 2.1 nesnelerini saf JSON dizisi olarak disa aktarma (CTI17/report.py uyumlu):
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --export-stix .\otomatik_veri_toplama\state\exported_stix.json --export-summary .\otomatik_veri_toplama\state\exported_summary.json

- Kaynak izleme durumu:
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --status
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --status-json

- Windows Gorev Zamanlayici kayit komutu:
  .\.venv\Scripts\python.exe -m otomatik_veri_toplama.scheduler --print-windows-task
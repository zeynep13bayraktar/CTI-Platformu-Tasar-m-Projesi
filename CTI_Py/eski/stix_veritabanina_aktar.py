

import getpass
import hashlib
import json
from pathlib import Path

import psycopg
from psycopg.types.json import Jsonb
from stix2validator import ValidationOptions, print_results, validate_file

KLASOR = Path(__file__).resolve().parent
JSON_DOSYASI = KLASOR / "mitre_data_obfuscation.json"
KAYNAK_ID = 1
KAYNAK_ADI = "MITRE ATT&CK TAXII"
KOLEKSIYON_URL = (
    "https://attack-taxii.mitre.org/api/v21/collections/"
    "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/"
    "objects/attack-pattern--ad255bfe-a9e6-4b52-a258-8d3462abe842/"
)


def main():
   
    if not JSON_DOSYASI.is_file():
        raise FileNotFoundError(f"JSON dosyasi bulunamadi: {JSON_DOSYASI}")

    sonuc = validate_file(str(JSON_DOSYASI), ValidationOptions(version="2.1"))
    if not sonuc.is_valid:
        print("STIX dogrulama basarisiz! Veritabanina yazilmadi.")
        print_results(sonuc)
        return

    payload = json.loads(JSON_DOSYASI.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Beklenen veri tek bir STIX JSON nesnesi olmali.")
    if payload.get("id") != "attack-pattern--ad255bfe-a9e6-4b52-a258-8d3462abe842":
        raise ValueError("JSON dosyasi bekledigimiz MITRE nesnesi degil.")

    icerik_hash = hashlib.sha256(JSON_DOSYASI.read_bytes()).hexdigest()
    print("STIX 2.1 dogrulamasi basarili:", payload.get("name"))
    print("Bu adim veritabanina kayit ekleyecek.")

    kullanici = input("PostgreSQL kullanici adi: ").strip() or "postgres"
    sifre = getpass.getpass("sifren :> : ")

    with psycopg.connect(
        host="localhost", port=5432, dbname="cti_platformu_vt",
        user=kullanici, password=sifre, connect_timeout=5
    ) as baglanti:
        with baglanti.cursor() as imlec:
            
            imlec.execute(
                """SELECT id, name, owner_organization_id
                   FROM cti.data_sources WHERE id = %s FOR UPDATE""",
                (KAYNAK_ID,)
            )
            kaynak = imlec.fetchone()
            if kaynak is None or kaynak[1] != KAYNAK_ADI:
                raise ValueError(
                    "ID=1 beklenen MITRE kaynagi degil. Islem durduruldu."
                )

            
            imlec.execute(
                """SELECT o.id,
                          COALESCE(to_jsonb(o)->>'name', '(isim bulunamadi)'),
                          o.is_active
                   FROM cti.organizations AS o ORDER BY o.id"""
            )
            kurumlar = imlec.fetchall()
            aktif_ids = {kid for kid, _, aktif in kurumlar if aktif}

            print("\nVERITABANINDAKI KURUMLAR:")
            for kid, ad, aktif in kurumlar:
                print(f"ID={kid} | Ad={ad} | Aktif={aktif}")

            if not aktif_ids:
                raise ValueError(
                    "Aktif kurum bulunamadi. Gercek proje kurumunu "
                    "olusturmadan STIX import yapmayalim."
                )

            mevcut_sahip = kaynak[2]
            print("MITRE kaynaginin su anki kurum ID'si:", mevcut_sahip)
            print("Uyari: Eski test kurumunu degil, projene ait kurumu sec.")
            secim = input("Sahip kurum ID'sini gir: ").strip()
            if not secim.isdecimal() or int(secim) not in aktif_ids:
                raise ValueError("Gecerli ve aktif bir kurum ID'si secilmedi.")
            kurum_id = int(secim)

            if mevcut_sahip != kurum_id:
                imlec.execute(
                    """UPDATE cti.data_sources
                       SET owner_organization_id = %s WHERE id = %s""",
                    (kurum_id, KAYNAK_ID)
                )

            
            imlec.execute(
                """INSERT INTO cti.collection_runs (source_id, status)
                   VALUES (%s, 'running') RETURNING id""",
                (KAYNAK_ID,)
            )
            run_id = imlec.fetchone()[0]

            imlec.execute(
                """INSERT INTO cti.raw_documents
                   (source_id, run_id, external_key, original_url,
                    title, raw_payload, content_hash)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)
                   RETURNING id""",
                (
                    KAYNAK_ID, run_id, payload["id"], KOLEKSIYON_URL,
                    payload.get("name"), Jsonb(payload), icerik_hash
                )
            )
            belge_id = imlec.fetchone()[0]

            
            imlec.execute(
                """INSERT INTO cti.stix_ingestion_items
                   (document_id, item_index, candidate_payload, status)
                   VALUES (%s, 0, %s, 'queued') RETURNING id""",
                (belge_id, Jsonb(payload))
            )
            item_id = imlec.fetchone()[0]

            
            imlec.execute(
                """SELECT cti.submit_stix_validation(%s, %s, %s, %s)""",
                (item_id, Jsonb(payload), True, Jsonb([]))
            )
            dogrulama = imlec.fetchone()[0]
            if dogrulama.get("status") != "validated":
                raise RuntimeError(f"Beklenmeyen dogrulama sonucu: {dogrulama}")

            
            imlec.execute(
                "SELECT cti.import_validated_stix_item(%s)", (item_id,)
            )
            aktarim = imlec.fetchone()[0]
            durum = aktarim.get("status")
            if durum not in ("imported", "duplicate", "conflict"):
                raise RuntimeError(f"Beklenmeyen aktarim sonucu: {aktarim}")

            imlec.execute(
                """UPDATE cti.collection_runs
                   SET status = %s,
                       finished_at = GREATEST(now(), started_at),
                       fetched_count = 1, processed_count = 1
                   WHERE id = %s""",
                ("partial" if durum == "conflict" else "completed", run_id)
            )

            
            kaydedilen = None
            if aktarim.get("version_id") is not None:
                imlec.execute(
                    """SELECT version_id, stix_id, payload->>'name'
                       FROM cti.stix_object_versions
                       WHERE version_id = %s""",
                    (aktarim["version_id"],)
                )
                kaydedilen = imlec.fetchone()

   
    print("\n=== AKTARIM SONUCU ===")
    print("Toplama kaydi ID:", run_id)
    print("Ham belge ID:", belge_id)
    print("Kuyruk item ID:", item_id)
    print("Durum:", durum)
    print("SQL fonksiyonu sonucu:", aktarim)
    if kaydedilen:
        print("STIX surumu (ID, STIX ID, ad):", kaydedilen)
    print("Islem tamamlandi. Veritabani transaction'i kaydedildi.")


if __name__ == "__main__":
    try:
        main()
    except (psycopg.Error, OSError, ValueError, RuntimeError, json.JSONDecodeError) as hata:
        print("\nISLEM DURDURULDU:", hata)
        print("Hata olustuysa veritabani transaction'i geri alinir (ROLLBACK).")

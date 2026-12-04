
import getpass
import psycopg

sifre = getpass.getpass("sifree :p : ")

with psycopg.connect(
    host="localhost",
    port=5432,
    dbname="cti_platformu_vt",
    user="postgres",
    password=sifre
) as baglanti:

    with baglanti.cursor() as imlec:

        # 1. ID alanlari otomatik mi olusturuluyor?
        imlec.execute("""
            SELECT table_name, is_identity, identity_generation
            FROM information_schema.columns
            WHERE table_schema = 'cti'
              AND table_name IN (
                  'collection_runs',
                  'raw_documents',
                  'stix_ingestion_items'
              )
              AND column_name = 'id'
            ORDER BY table_name
        """)

        print("=== ID KONTROLU ===")
        for satir in imlec.fetchall():
            print(satir)

        # 2. SQL fonksiyonlarimizin tanimlarini oku
        imlec.execute("""
            SELECT
                p.proname,
                pg_get_function_identity_arguments(p.oid),
                pg_get_function_result(p.oid),
                pg_get_functiondef(p.oid)
            FROM pg_proc p
            JOIN pg_namespace n
                ON n.oid = p.pronamespace
            WHERE n.nspname = 'cti'
              AND p.proname IN (
                  'submit_stix_validation',
                  'import_validated_stix_item'
              )
            ORDER BY p.proname
        """)

        fonksiyonlar = imlec.fetchall()

        print("\n=== BULUNAN FONKSIYONLAR ===")

        with open(
            "aktarim_fonksiyonlari.sql",
            "w",
            encoding="utf-8"
        ) as dosya:

            for ad, parametreler, sonuc, tanim in fonksiyonlar:

                print(f"\nFonksiyon: {ad}")
                print(f"Parametreler: {parametreler}")
                print(f"Donus tipi: {sonuc}")

                dosya.write(tanim)
                dosya.write("\n\n")

        print("\nToplam fonksiyon:", len(fonksiyonlar))
        print("SQL tanimlari aktarim_fonksiyonlari.sql dosyasina kaydedildi.")

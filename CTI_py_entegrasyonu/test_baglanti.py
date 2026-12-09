
import getpass
import psycopg

kullanici = input("PostgreSQL kullanici adi: ").strip() or "postgres"
sifre = getpass.getpass("sifre: ")

try:
    with psycopg.connect(
        host="localhost",
        port=5432,
        dbname="cti_platformu_vt",
        user=kullanici,
        password=sifre,
        connect_timeout=5
    ) as baglanti:

        with baglanti.cursor() as imlec:

            imlec.execute("SELECT current_database()")
            print("Baglanti basarili!")
            print("Veritabani:", imlec.fetchone()[0])

            imlec.execute("""
                SELECT COUNT(*)
                FROM information_schema.tables
                WHERE table_schema = 'cti'
                  AND table_type = 'BASE TABLE'
            """)
            print("CTI tablo sayisi:", imlec.fetchone()[0])

            imlec.execute("""
                SELECT column_name, data_type
                FROM information_schema.columns
                WHERE table_schema = 'cti'
                  AND table_name = 'data_sources'
                ORDER BY ordinal_position
            """)

            print("\nDATA_SOURCES TABLOSU:")
            for sutun, veri_tipi in imlec.fetchall():
                print(sutun, "->", veri_tipi)

            imlec.execute("""
                SELECT column_name, is_nullable, column_default
                FROM information_schema.columns
                WHERE table_schema = 'cti'
                  AND table_name = 'data_sources'
                ORDER BY ordinal_position
            """)

            print("\nZORUNLU ALANLAR VE VARSAYILANLAR:")
            for sutun, nullable, varsayilan in imlec.fetchall():
                print(f"{sutun}: NULL={nullable}, DEFAULT={varsayilan}")

            imlec.execute("""
                SELECT conname, pg_get_constraintdef(oid)
                FROM pg_constraint
                WHERE conrelid = 'cti.data_sources'::regclass
                ORDER BY conname
            """)

            print("\nTABLO KISITLAMALARI:")
            for ad, kural in imlec.fetchall():
                print(f"{ad}: {kural}")

            imlec.execute("""
                SELECT id, name, source_type, enabled
                FROM cti.data_sources
                ORDER BY id
                LIMIT 10
            """)

            print("\nMEVCUT VERI KAYNAKLARI:")
            for kaynak in imlec.fetchall():
                print(kaynak)


            
            imlec.execute("""
                SELECT
                    column_name,
                    is_identity,
                    identity_generation
                FROM information_schema.columns
                WHERE table_schema = 'cti'
                AND table_name = 'data_sources'
                AND column_name = 'id'
            """)

            print("\nID BILGILERI:")
            print(imlec.fetchone())

            imlec.execute("""
                SELECT pg_get_serial_sequence(
                    'cti.data_sources', 'id'
                )
            """)

            print("ID sequence:", imlec.fetchone()[0])


except psycopg.Error as hata:
    print("PostgreSQL hatasi:", hata)

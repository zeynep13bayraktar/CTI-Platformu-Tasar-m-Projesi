
import getpass
import psycopg

sifre = getpass.getpass("sifre :p : ")

tablolar = (
     "organizations",
    "users",
    "roles",
    "user_roles",
    "db_tenant_identities",
)

with psycopg.connect(
    host="localhost",
    port=5432,
    dbname="cti_platformu_vt",
    user="postgres",
    password=sifre
) as baglanti:

    with baglanti.cursor() as imlec:

        for tablo in tablolar:

            print(f"\n===== {tablo.upper()} =====")

            imlec.execute("""
                SELECT column_name, data_type,
                       is_nullable, column_default
                FROM information_schema.columns
                WHERE table_schema = 'cti'
                  AND table_name = %s
                ORDER BY ordinal_position
            """, (tablo,))

            for sutun, veri_tipi, nullable, varsayilan in imlec.fetchall():
                print(
                    f"{sutun} | {veri_tipi} "
                    f"| NULL={nullable} "
                    f"| DEFAULT={varsayilan}"
                )

            imlec.execute("""
                SELECT conname, pg_get_constraintdef(oid)
                FROM pg_constraint
                WHERE conrelid = to_regclass(%s)
                ORDER BY conname
            """, (f"cti.{tablo}",))

            print("\nKISITLAMALAR:")
            for ad, kural in imlec.fetchall():
                print(f"{ad}: {kural}")


import getpass
import psycopg

kullanici = input("PostgreSQL kullanici adi [postgres]: ").strip() or "postgres"
sifre = getpass.getpass("PostgreSQL sifren: ")

kaynak_adi = "MITRE ATT&CK TAXII"
kaynak_url = "https://attack-taxii.mitre.org/api/v21/"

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

            imlec.execute("""
                SELECT id
                FROM cti.data_sources
                WHERE name = %s AND base_url = %s
                LIMIT 1
            """, (kaynak_adi, kaynak_url))

            mevcut = imlec.fetchone()

            if mevcut:
                print("Kaynak zaten mevcut. ID:", mevcut[0])

            else:
                imlec.execute("""
                    INSERT INTO cti.data_sources
                    (
                        name,
                        source_type,
                        base_url,
                        enabled,
                        license_info,
                        redistribution_allowed
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING id
                """, (
                    kaynak_adi,
                    "taxii",
                    kaynak_url,
                    False,
                    "MITRE ATT&CK - resmi lisans kosullari",
                    False
                ))

                kaynak_id = imlec.fetchone()[0]

                print("Kaynak basariyla eklendi!")
                print("Kaynak ID:", kaynak_id)
                print("Kaynak:", kaynak_adi)

except psycopg.Error as hata:
    print("PostgreSQL hatasi:", hata)

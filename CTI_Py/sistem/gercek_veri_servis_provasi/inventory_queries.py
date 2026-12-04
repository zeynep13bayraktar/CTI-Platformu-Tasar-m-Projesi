"""CTI v2 yetkilendirme gecis envanteri (SADECE OKUMA).
PostgreSQL 18+ / psycopg 3.3+ uyumludur.
Gercek kullanici/veri/kimlik bilgilerini disari aktarmaz.
"""
from __future__ import annotations

import getpass
import json
from datetime import datetime, timezone
from pathlib import Path
import psycopg
from psycopg.rows import dict_row

DB_NAME = "cti_platformu_vt"
OUTPUT = Path(__file__).with_name("cti_yetki_envanter_v2.json")

QUERIES = {
    "veritabani": """
        SELECT current_database() AS veritabani,
               current_user AS baglanan_rol,
               session_user AS gercek_rol,
               current_setting('server_version') AS postgres_surumu,
               (SELECT COUNT(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='cti' AND c.relkind IN ('r','p')) AS tablo_sayisi
    """,
    "tablolar": """
        SELECT c.oid::regclass::text AS tablo, pg_get_userbyid(c.relowner) AS sahip,
               c.relrowsecurity AS rls_acik, c.relforcerowsecurity AS rls_zorunlu,
               c.relkind::text AS tablo_turu
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='cti' AND c.relkind IN ('r','p')
        ORDER BY 1
    """,
    "sutunlar": """
        SELECT table_name, column_name, data_type, udt_name,
               is_nullable, column_default, is_identity, identity_generation
        FROM information_schema.columns
        WHERE table_schema='cti'
        ORDER BY table_name, ordinal_position
    """,
    "kisitlamalar": """
        SELECT c.conrelid::regclass::text AS tablo, c.conname AS adi,
               c.contype::text AS turu, pg_get_constraintdef(c.oid, TRUE) AS tanim
        FROM pg_constraint c JOIN pg_namespace n ON n.oid=c.connamespace
        WHERE n.nspname='cti'
        ORDER BY 1,2
    """,
    "rls_politikalari": """
        SELECT schemaname, tablename, policyname, permissive,
               roles, cmd, qual, with_check
        FROM pg_policies
        WHERE schemaname='cti'
        ORDER BY tablename,policyname
    """,
    "fonksiyonlar": """
        SELECT p.oid::regprocedure::text AS imza,
               pg_get_userbyid(p.proowner) AS sahibi,
               p.prosecdef AS security_definer,
               p.provolatile::text AS volatility,
               pg_get_functiondef(p.oid) AS tanim
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname='cti'
        ORDER BY 1
    """,
    "viewlar": """
        SELECT c.oid::regclass::text AS gorunum,
               pg_get_userbyid(c.relowner) AS sahibi,
               pg_get_viewdef(c.oid,TRUE) AS tanim
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='cti' AND c.relkind IN ('v','m')
        ORDER BY 1
    """,
    "triggerlar": """
        SELECT t.tgrelid::regclass::text AS tablo, t.tgname AS adi,
               t.tgenabled::text AS etkinlik, pg_get_triggerdef(t.oid,TRUE) AS tanim
        FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
        JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='cti' AND NOT t.tgisinternal
        ORDER BY 1,2
    """,
    "indeksler": """
        SELECT tablename,indexname,indexdef
        FROM pg_indexes
        WHERE schemaname='cti'
          AND tablename IN ('users','user_roles','roles','role_permissions',
          'object_access_policies','organization_object_grants','stix_object_versions',
          'object_markings','granular_markings_index','db_tenant_identities')
        ORDER BY tablename,indexname
    """,
    "roller": """
        SELECT rolname, rolcanlogin, rolsuper, rolbypassrls,
               rolcreatedb, rolcreaterole, rolinherit
        FROM pg_roles
        WHERE rolname LIKE 'cti\\_%' ESCAPE '\\'
        ORDER BY rolname
    """,
    "rol_uyelikleri": """
        SELECT granted.rolname AS verilen_rol,
               member.rolname AS uye_rol,
               m.admin_option, m.inherit_option, m.set_option
        FROM pg_auth_members m
        JOIN pg_roles granted ON granted.oid=m.roleid
        JOIN pg_roles member ON member.oid=m.member
        WHERE granted.rolname LIKE 'cti\\_%' ESCAPE '\\'
           OR member.rolname LIKE 'cti\\_%' ESCAPE '\\'
        ORDER BY 1,2
    """,
    "tablo_yetkileri": """
        SELECT table_name,grantee,privilege_type
        FROM information_schema.role_table_grants
        WHERE table_schema='cti'
        ORDER BY table_name,grantee,privilege_type
    """,
    "fonksiyon_yetkileri": """
        SELECT p.oid::regprocedure::text AS imza,
               grantee.rolname AS grantee,
               acl.privilege_type,acl.is_grantable
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid=p.pronamespace
        CROSS JOIN LATERAL aclexplode(
          COALESCE(p.proacl,acldefault('f',p.proowner))) AS acl
        LEFT JOIN pg_roles grantee ON grantee.oid=acl.grantee
        WHERE n.nspname='cti'
        ORDER BY 1,2,3
    """,
    "nesne_gorunurluk_sayilari": """
        SELECT visibility, COUNT(*) AS adet
        FROM cti.object_access_policies GROUP BY visibility ORDER BY visibility
    """,
    "kurum_sayilari": """
        SELECT COUNT(*) AS toplam,
               COUNT(*) FILTER (WHERE is_active) AS aktif
        FROM cti.organizations
    """,
    "kaynak_sayilari": """
        SELECT COUNT(*) AS toplam,
               COUNT(*) FILTER (WHERE owner_organization_id IS NULL) AS sahipsiz,
               COUNT(*) FILTER (WHERE enabled) AS etkin
        FROM cti.data_sources
    """,
    "aktif_tenant_eslemesi_sayisi": """
        SELECT COUNT(*) AS toplam,
               COUNT(*) FILTER (WHERE enabled) AS etkin
        FROM cti.db_tenant_identities
    """,
    "sahipsiz_stix_surum_sayisi": """
        SELECT COUNT(*) AS adet FROM cti.stix_object_versions v
        WHERE NOT EXISTS (
          SELECT 1 FROM cti.object_access_policies p
          WHERE p.version_id=v.version_id)
    """,
}


def main() -> None:
    print("CTI v2 yetkilendirme envanteri — SALT OKUNUR")
    kullanici = input("PostgreSQL kullanicisi [postgres]: ").strip() or "postgres"
    sifre = getpass.getpass("PostgreSQL sifresi: ")
    rapor = {
        "rapor_turu": "CTI-v2-authorization-preflight",
        "olusturulma_utc": datetime.now(timezone.utc).isoformat(),
        "uyari": "Yalniz sema/yetki metadata ve toplu sayimlar; STIX payload, parola veya token yok.",
        "bolumler": {},
    }
    try:
        with psycopg.connect(host="localhost", port=5432,
                             dbname=DB_NAME, user=kullanici,
                             password=sifre, connect_timeout=10,
                             row_factory=dict_row) as baglanti:
            with baglanti.cursor() as imlec:
                # Bu oturumda hicbir DML/DDL sorgusu calistirilamaz.
                imlec.execute("SET TRANSACTION READ ONLY")
                for ad, sql in QUERIES.items():
                    imlec.execute(sql)
                    rapor["bolumler"][ad] = list(imlec.fetchall())
                    print(f"{ad}: {len(rapor['bolumler'][ad])} satir")

        OUTPUT.write_text(json.dumps(rapor, ensure_ascii=False,
                                     indent=2, default=str), encoding="utf-8")
        print("\nENVANTER BASARILI: " + str(OUTPUT))
        print("Veritabaninda hicbir kayit degistirilmedi.")
        print("Dosyayi buraya yukleyebilirsin. Yayinlanmis GitHub reposuna koyma.")
    except (psycopg.Error, OSError) as hata:
        print("\nENVANTER TAMAMLANAMADI:", hata)
        print("Eksik veya belirsiz raporu tamamlanmis gibi kullanmayalim.")


if __name__ == "__main__":
    main()

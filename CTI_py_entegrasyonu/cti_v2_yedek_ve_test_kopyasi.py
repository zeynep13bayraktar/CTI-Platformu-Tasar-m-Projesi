"""CTI v2 security migration preflight: live DB -> dated backup and isolated DB clone.
Run on the same local PostgreSQL server. Does not mutate source database.
Requires: psycopg 3 and PostgreSQL pg_dump/pg_restore matching server major.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from datetime import datetime

import psycopg
from psycopg import sql

SOURCE_DB = "cti_platformu_vt"
HOST = "localhost"
PORT = 5432


def binary(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    # Windows may not include the PostgreSQL install directory in PATH.
    base = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "PostgreSQL"
    if base.exists():
        folders = [d for d in base.iterdir() if d.is_dir()]
        folders.sort(key=lambda p: tuple(int(x) if x.isdigit() else -1 for x in p.name.split('.')), reverse=True)
        for folder in folders:
            option = folder / "bin" / (name + (".exe" if os.name == "nt" else ""))
            if option.is_file():
                return str(option)
    raise RuntimeError(f"{name} bulunamadi. PostgreSQL bin klasorunu PATH'e ekle.")


def run(args: list[str], env: dict) -> None:
    # Never print env: it temporarily contains PGPASSWORD.
    proc = subprocess.run(args, env=env, check=False)
    if proc.returncode:
        raise RuntimeError(f"Komut basarisiz: {Path(args[0]).name}, exit={proc.returncode}")


def meta(conn: psycopg.Connection) -> dict:
    with conn.cursor() as cur:
        cur.execute("""SELECT tablename FROM pg_tables
            WHERE schemaname='cti' ORDER BY tablename""")
        tables = [t[0] for t in cur.fetchall()]
        cur.execute("""SELECT count(*) FROM pg_policies
            WHERE schemaname='cti'""")
        policy_count = cur.fetchone()[0]
        cur.execute("""SELECT count(*) FROM pg_proc p
            JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='cti'""")
        function_count = cur.fetchone()[0]
        # Compare definitions of authorization-relevant schema objects too.
        signature_queries = {
            "columns": """SELECT table_name,column_name,data_type,udt_name,
                    is_nullable,COALESCE(column_default,''),is_identity,
                    COALESCE(identity_generation,'')
                    FROM information_schema.columns WHERE table_schema='cti'
                    ORDER BY table_name,ordinal_position""",
            "constraints": """SELECT cl.relname,c.conname,pg_get_constraintdef(c.oid)
                    FROM pg_constraint c JOIN pg_class cl ON cl.oid=c.conrelid
                    JOIN pg_namespace ns ON ns.oid=cl.relnamespace
                    WHERE ns.nspname='cti' ORDER BY cl.relname,c.conname""",
            "policies": """SELECT tablename,policyname,permissive,roles::text,cmd,
                    COALESCE(qual,''),COALESCE(with_check,'')
                    FROM pg_policies WHERE schemaname='cti'
                    ORDER BY tablename,policyname""",
            "functions": """SELECT p.oid::regprocedure::text,
                    pg_get_userbyid(p.proowner),p.prosecdef,
                    pg_get_functiondef(p.oid)
                    FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                    WHERE n.nspname='cti' ORDER BY p.oid::regprocedure::text""",
            "indexes": """SELECT tablename,indexname,indexdef FROM pg_indexes
                    WHERE schemaname='cti' ORDER BY tablename,indexname""",
            "views": """SELECT viewname,definition FROM pg_views
                    WHERE schemaname='cti' ORDER BY viewname""",
            "triggers": """SELECT event_object_table,trigger_name,
                    event_manipulation,action_statement FROM information_schema.triggers
                    WHERE trigger_schema='cti'
                    ORDER BY event_object_table,trigger_name,event_manipulation""",
        }
        signatures = {}
        for section, query in signature_queries.items():
            cur.execute(query)
            data = cur.fetchall()
            serialized = json.dumps(data, ensure_ascii=False, default=str, separators=(',', ':'))
            signatures[section] = hashlib.sha256(serialized.encode('utf-8')).hexdigest()
        counts = {}
        for t in tables:
            cur.execute(sql.SQL('SELECT count(*) FROM {}.{}').format(sql.Identifier('cti'), sql.Identifier(t)))
            counts[t] = cur.fetchone()[0]
        return {
            "table_count": len(tables), "rls_policy_count": policy_count,
            "function_count": function_count, "table_rows": counts,
            "schema_fingerprints_sha256": signatures,
        }


def main() -> int:
    print("CTI v2 - GUVELI YEDEK VE AYRI TEST VERITABANI")
    print("Canli kaynak veritabani:", SOURCE_DB)
    print("Uyari: Yedek dosyasi hassas veriler icerebilir; GitHub'a yukleme.")
    username = input("PostgreSQL yonetici kullanicisi [postgres]: ").strip() or "postgres"
    password = getpass.getpass("PostgreSQL sifresi (ekranda gorunmez): ")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target = f"cti_platformu_v2_test_{stamp}"
    backup = Path(__file__).resolve().parent / f"cti_v2_oncesi_{stamp}.backup"
    summary = Path(__file__).resolve().parent / f"cti_v2_klon_dogrulama_{stamp}.json"
    print("\nOlusturulacak test DB:", target)
    print("Yedek dosyasi:", backup)
    print("Canli DB'ye yazilmayacak. Test DB yeni bir adla olusturulacak.")
    if input("Devam etmek icin EVET yaz: ").strip() != "EVET":
        print("Iptal edildi; hicbir islem baslatilmadi.")
        return 0

    env = os.environ.copy()
    env["PGPASSWORD"] = password  # process-local, never written to a file
    dump_bin = binary("pg_dump")
    restore_bin = binary("pg_restore")
    connection_kwargs = dict(host=HOST, port=PORT, user=username, password=password)

    with psycopg.connect(dbname=SOURCE_DB, **connection_kwargs) as live:
        original = meta(live)
        if original['table_count'] != 33 or original['rls_policy_count'] != 49 or original['function_count'] != 16:
            raise RuntimeError("Canli sema 33 tablo / 49 RLS / 16 fonksiyon beklenen envanterden farkli; islemi durdurdum.")
        print("Canli sema dogrulandi: 33 tablo, 49 RLS, 16 fonksiyon.")

    if backup.exists():
        raise RuntimeError("Yedek dosyasi zaten mevcut; uzerine yazilmadi.")
    print("\n[1/3] Yedek olusturuluyor...")
    run([dump_bin, "-h", HOST, "-p", str(PORT), "-U", username,
         "-d", SOURCE_DB, "--format=custom", "--file", str(backup)], env)
    if backup.stat().st_size == 0:
        raise RuntimeError("Olusturulan yedek dosyasi bos!")

    # Before CREATE DATABASE, refuse to touch any preexisting database.
    with psycopg.connect(dbname="postgres", autocommit=True, **connection_kwargs) as admin:
        with admin.cursor() as cur:
            cur.execute("SELECT 1 FROM pg_database WHERE datname=%s", (target,))
            if cur.fetchone():
                raise RuntimeError("Test DB zaten mevcut, var olan DB'ye dokunulmadi.")
            print("[2/3] Yalnizca yeni test DB olusturuluyor...")
            cur.execute(sql.SQL('CREATE DATABASE {} TEMPLATE template0').format(sql.Identifier(target)))

    # Roles are cluster-global and are already present on the same server.
    print("[3/3] Yedek test DB'ye yukleniyor...")
    run([restore_bin, "-h", HOST, "-p", str(PORT), "-U", username,
         "-d", target, "--exit-on-error", "--single-transaction", str(backup)], env)
    with psycopg.connect(dbname=target, **connection_kwargs) as test:
        restored = meta(test)

    differences = {}
    for key in ("table_count", "rls_policy_count", "function_count"):
        if original[key] != restored[key]:
            differences[key] = {"kaynak": original[key], "test": restored[key]}
    for part in original['schema_fingerprints_sha256']:
        if original['schema_fingerprints_sha256'][part] != restored['schema_fingerprints_sha256'][part]:
            differences[f"schema:{part}"] = {
                "source_sha256": original['schema_fingerprints_sha256'][part],
                "test_sha256": restored['schema_fingerprints_sha256'][part]
            }
    for tab in set(original['table_rows']) | set(restored['table_rows']):
        if original['table_rows'].get(tab) != restored['table_rows'].get(tab):
            differences[f"rows:{tab}"] = {"kaynak": original['table_rows'].get(tab), "test": restored['table_rows'].get(tab)}

    report = {"source": SOURCE_DB, "test_database": target,
              "backup_filename": backup.name, "source_metadata": original,
              "test_metadata": restored, "differences": differences,
              "verified": not bool(differences)}
    summary.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    if differences:
        print("DIKKAT: Test kopyasinda fark var, migration uygulama!", differences)
        print("Kontrol dosyasi:", summary)
        return 2
    print("\nBASARILI: TEST KOPYASI HAZIR. Canli veritabani degismedi.")
    print("TEST DB:", target)
    print("BACKUP:", backup)
    print("DOGRULAMA RAPORU:", summary)
    print("SIRADAKI ASAMA: Yetki v2 migrasyonunu yalnizca TEST DB uzerinde sinamak.")
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (psycopg.Error, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print("\nISLEM DURDURULDU:", exc)
        print("Mevcut kaynak CTI DB icin hicbir ALTER/DROP/UPDATE komutu calistirilmadi.")
        raise SystemExit(1)

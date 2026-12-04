CREATE OR REPLACE FUNCTION cti.import_validated_stix_item(p_item_id bigint)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'cti'
AS $function$
DECLARE
    v_item              cti.stix_ingestion_items%ROWTYPE;
    v_source_owner      BIGINT;
    v_payload           JSONB;
    v_stix_id           TEXT;
    v_object_type       TEXT;
    v_stix_created      TIMESTAMPTZ;
    v_stix_modified     TIMESTAMPTZ;
    v_normalized_key    TEXT;
    v_existing_type     TEXT;
    v_existing_version  BIGINT;
    v_existing_payload  JSONB;
    v_version_id        BIGINT;
    v_conflict_id       BIGINT;
    v_value             TEXT;
    v_ending_time       TIMESTAMPTZ;
    v_entry             RECORD;
    v_ref               RECORD;
    v_mark              RECORD;
    v_kv                RECORD;
BEGIN
    -- 1) Kuyruktaki TEK kaydi kilitle (ayni item iki kez islenmesin).
    SELECT * INTO v_item
    FROM cti.stix_ingestion_items AS si
    WHERE si.id = p_item_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Kabul kuyrugunda item bulunamadi: %', p_item_id;
    END IF;

    -- Tekrar cagrilinca yeni degisiklik olusturulmaz.
    IF v_item.status IN ('imported', 'duplicate', 'conflict') THEN
        RETURN jsonb_build_object(
            'status', v_item.status,
            'version_id', v_item.imported_version_id,
            'conflict_id', v_item.conflict_id,
            'already_processed', TRUE
        );
    END IF;

    -- 'validated' yalnizca guvenilir harici STIX validator sonrasi atanir.
    IF v_item.status <> 'validated' OR v_item.validated_at IS NULL THEN
        RAISE EXCEPTION 'Item % henuz validated durumunda degil (status=%).',
            p_item_id, v_item.status;
    END IF;

    v_payload := v_item.candidate_payload;
    IF v_payload IS NULL OR jsonb_typeof(v_payload) <> 'object' THEN
        RAISE EXCEPTION 'Item % icin gecerli JSON nesnesi yok.', p_item_id;
    END IF;
v_stix_id := NULLIF(btrim(v_payload ->> 'id'), '');
    v_object_type := NULLIF(btrim(v_payload ->> 'type'), '');

    IF v_stix_id IS NULL OR v_object_type IS NULL
       OR v_stix_id NOT LIKE v_object_type || '--%' THEN
        RAISE EXCEPTION 'Item %: STIX id/type temel kontrolu basarisiz.', p_item_id;
    END IF;

    IF v_item.stix_id_hint IS NOT NULL AND v_item.stix_id_hint <> v_stix_id THEN
        RAISE EXCEPTION 'Item %: stix_id_hint / JSON id uyusmuyor.', p_item_id;
    END IF;
    IF v_item.object_type_hint IS NOT NULL
       AND v_item.object_type_hint <> v_object_type THEN
        RAISE EXCEPTION 'Item %: object_type_hint / JSON type uyusmuyor.', p_item_id;
    END IF;

    -- Bu tarih cast'leri harici validator'in yerini tutmaz.
    v_stix_created := NULLIF(v_payload ->> 'created', '')::TIMESTAMPTZ;
    v_stix_modified := NULLIF(v_payload ->> 'modified', '')::TIMESTAMPTZ;

    -- 07 migrasyonundaki canonical-modified unique indeksle AYNI mantik.
    v_normalized_key := CASE
        WHEN v_payload ? 'modified' THEN
            regexp_replace(
                regexp_replace(v_payload ->> 'modified',
                    '(\.[0-9]*[1-9])0+Z$', '\1Z'),
                '\.0+Z$', 'Z')
        ELSE '@unversioned'
    END;

    -- Kaynak kurumunu guvenilir DB iliskisinden belirle.
    -- Veri kaynagi kurumsuzsa/kurumu pasifse FAIL CLOSED;
    -- bilinmeyen org icin otomatik sahiplik veya genel erisim tanimlama.
    SELECT ds.owner_organization_id
    INTO v_source_owner
    FROM cti.raw_documents AS rd
    JOIN cti.data_sources AS ds ON ds.id = rd.source_id
    JOIN cti.organizations AS org
      ON org.id = ds.owner_organization_id AND org.is_active = TRUE
    WHERE rd.id = v_item.document_id;

    IF v_source_owner IS NULL THEN
        RAISE EXCEPTION
            'Item %: kaynak belge icin aktif, tanimli kurum sahibi yok. Otomatik STIX sahipligi belirlenemez.',
            p_item_id;
    END IF;

	-- 2) Ayni STIX ID'yi eszamanli isleyen uygulama worker'larini sirala.
    -- Hash carpisma ihtimali baska ID'lerin SADECE beklemesine yol acabilir.
    PERFORM pg_advisory_xact_lock(hashtextextended(v_stix_id, 0));

    INSERT INTO cti.stix_objects (stix_id, object_type)
    VALUES (v_stix_id, v_object_type)
    ON CONFLICT (stix_id) DO NOTHING;

    SELECT so.object_type INTO v_existing_type
    FROM cti.stix_objects AS so
    WHERE so.stix_id = v_stix_id;

    IF v_existing_type IS DISTINCT FROM v_object_type THEN
        RAISE EXCEPTION 'STIX ID % mevcut nesne turu % ile celisiyor: %',
            v_stix_id, v_existing_type, v_object_type;
    END IF;

    -- Mikro-saniye TIMESTAMPTZ tekilligi yerine orijinal tarih metnini
    -- 07 migrasyonuyla ayni sekilde normalize ederek karsilastiriyoruz.
    SELECT sv.version_id, sv.payload
    INTO v_existing_version, v_existing_payload
    FROM cti.stix_object_versions AS sv
    WHERE sv.stix_id = v_stix_id
      AND (
        CASE WHEN sv.payload ? 'modified' THEN
          regexp_replace(
            regexp_replace(sv.payload ->> 'modified',
              '(\.[0-9]*[1-9])0+Z$', '\1Z'),
            '\.0+Z$', 'Z')
        ELSE '@unversioned' END
      ) = v_normalized_key
    LIMIT 1;
-- 3A) Mevcut surum: ayni JSON ise duplicate; farkliysa conflict.
    IF v_existing_version IS NOT NULL THEN
        v_ending_time := GREATEST(clock_timestamp(), v_item.received_at,
                                   v_item.validated_at);

        IF v_existing_payload = v_payload THEN
            -- Tekrar bulunan surume ait yeni belge/kaynak izini koru.
            INSERT INTO cti.object_sources
                (version_id, document_id, extraction_method)
            SELECT v_existing_version, v_item.document_id, 'validated_stix_import'
            WHERE NOT EXISTS (
                SELECT 1 FROM cti.object_sources AS os
                WHERE os.version_id = v_existing_version
                  AND os.document_id = v_item.document_id
                  AND os.extraction_method = 'validated_stix_import'
            );

            UPDATE cti.stix_ingestion_items
            SET status = 'duplicate',
                imported_version_id = v_existing_version,
                conflict_id = NULL,
                processed_at = v_ending_time,
                attempts = attempts + 1
            WHERE id = p_item_id;

            RETURN jsonb_build_object('status', 'duplicate',
                                      'version_id', v_existing_version);
        ELSE
            INSERT INTO cti.stix_version_conflicts
                (existing_version_id, stix_id, incoming_payload, document_id)
            VALUES (v_existing_version, v_stix_id, v_payload, v_item.document_id)
            RETURNING id INTO v_conflict_id;

            UPDATE cti.stix_ingestion_items
            SET status = 'conflict',
                imported_version_id = NULL,
                conflict_id = v_conflict_id,
                processed_at = v_ending_time,
                attempts = attempts + 1
            WHERE id = p_item_id;

            RETURN jsonb_build_object('status', 'conflict',
                'existing_version_id', v_existing_version,
                'conflict_id', v_conflict_id);
        END IF;
    END IF;
-- 3B) Yeni STIX surumu; tam kaynak JSON burada korunur.
    INSERT INTO cti.stix_object_versions
        (stix_id, object_type, payload, stix_created, stix_modified)
    VALUES (v_stix_id, v_object_type, v_payload,
            v_stix_created, v_stix_modified)
    RETURNING version_id INTO v_version_id;

    -- Relationship: ana veriyi tutarken sorgulanabilir alani da indeksle.
    IF v_object_type = 'relationship' THEN
        INSERT INTO cti.relationship_index
            (version_id, relationship_type, source_ref, target_ref)
        VALUES (v_version_id,
                v_payload ->> 'relationship_type',
                v_payload ->> 'source_ref',
                v_payload ->> 'target_ref');
    END IF;
	-- Basit SCO tipleri icin temel arama indeksi.
    -- URL path'i case-sensitive olabilecegi icin URL lower-case YAPILMAZ.
    IF v_object_type IN ('ipv4-addr', 'ipv6-addr', 'domain-name',
                         'url', 'email-addr', 'mac-addr') THEN
        v_value := NULLIF(btrim(v_payload ->> 'value'), '');
        IF v_value IS NOT NULL THEN
            INSERT INTO cti.observable_index
                (version_id, observable_type, primary_value, normalized_value)
            VALUES (v_version_id, v_object_type, v_value,
                CASE WHEN v_object_type IN ('domain-name', 'email-addr')
                     THEN lower(v_value) ELSE v_value END);
        END IF;
    END IF;

    -- Genel top-level *_ref / *_refs alanlarini sorgulanabilir kil.
    -- object_marking_refs ayrica object_markings tablosuna aktarilir.
    FOR v_kv IN
        SELECT key, value FROM jsonb_each(v_payload)
        WHERE key <> 'object_marking_refs'
          AND (key LIKE '%\_ref' ESCAPE '\'
               OR key LIKE '%\_refs' ESCAPE '\')
			   LOOP
        IF jsonb_typeof(v_kv.value) = 'string' THEN
            INSERT INTO cti.reference_index
                (version_id, field_name, item_index, referenced_stix_id)
            VALUES (v_version_id, v_kv.key, 0, v_kv.value #>> '{}');
        ELSIF jsonb_typeof(v_kv.value) = 'array' THEN
            FOR v_ref IN
                SELECT value AS ref, (ordinality - 1)::INTEGER AS pos
                FROM jsonb_array_elements_text(v_kv.value)
                    WITH ORDINALITY AS refs(value, ordinality)
            LOOP
                INSERT INTO cti.reference_index
                    (version_id, field_name, item_index, referenced_stix_id)
                VALUES (v_version_id, v_kv.key, v_ref.pos, v_ref.ref);
            END LOOP;
        END IF;
    END LOOP;

    IF jsonb_typeof(v_payload -> 'object_marking_refs') = 'array' THEN
        INSERT INTO cti.object_markings (version_id, marking_ref)
        SELECT v_version_id, value
        FROM jsonb_array_elements_text(v_payload -> 'object_marking_refs') AS marks(value)
        ON CONFLICT (version_id, marking_ref) DO NOTHING;
    END IF;


IF jsonb_typeof(v_payload -> 'external_references') = 'array' THEN
        FOR v_entry IN
            SELECT obj, (ordinality - 1)::INTEGER AS pos
            FROM jsonb_array_elements(v_payload -> 'external_references')
                WITH ORDINALITY AS er(obj, ordinality)
        LOOP
            INSERT INTO cti.external_references
                (version_id, item_index, source_name, external_id, url, description)
            VALUES (v_version_id, v_entry.pos,
                    v_entry.obj ->> 'source_name',
                    v_entry.obj ->> 'external_id',
                    v_entry.obj ->> 'url',
                    v_entry.obj ->> 'description');
        END LOOP;
    END IF;

    IF jsonb_typeof(v_payload -> 'granular_markings') = 'array' THEN
        FOR v_mark IN
            SELECT obj, (ordinality - 1)::INTEGER AS pos
            FROM jsonb_array_elements(v_payload -> 'granular_markings')
                WITH ORDINALITY AS gm(obj, ordinality)
        LOOP
            FOR v_ref IN
                SELECT value AS selector, (ordinality - 1)::INTEGER AS pos
                FROM jsonb_array_elements_text(v_mark.obj -> 'selectors')
                    WITH ORDINALITY AS sel(value, ordinality)
            LOOP
                INSERT INTO cti.granular_markings_index
                    (version_id, entry_index, selector_index,
                     selector, marking_ref, lang)
                VALUES (v_version_id, v_mark.pos, v_ref.pos,
                        v_ref.selector,
                        v_mark.obj ->> 'marking_ref',
                        v_mark.obj ->> 'lang');
            END LOOP;
        END LOOP;
    END IF;

	-- Kaynagin belgesi ile nesnenin surumunu iliskilendir.
    INSERT INTO cti.object_sources
        (version_id, document_id, extraction_method)
    VALUES (v_version_id, v_item.document_id, 'validated_stix_import');

    -- Yeni surume sahip kurumun PRIVATE erisimi.
    -- Kaynak lisansini otomatik yayim izni olarak YORUMLAMA.
    -- Bu satir ile STIX surumu ayni transaction icinde kaydedilir.
    INSERT INTO cti.object_access_policies
        (version_id, owner_organization_id, visibility,
         redistribution_allowed, embargo_until)
    VALUES (v_version_id, v_source_owner, 'private', FALSE, NULL);

    -- TAXII yayin karari, baska kurum granti, TLP lisans onayi YOKTUR.
    -- Duplicate branch'i mevcut sahipligi DEGISTIRMEZ.
    v_ending_time := GREATEST(clock_timestamp(), v_item.received_at,
                               v_item.validated_at);
    UPDATE cti.stix_ingestion_items
    SET status = 'imported',
        imported_version_id = v_version_id,
        conflict_id = NULL,
        processed_at = v_ending_time,
        attempts = attempts + 1
    WHERE id = p_item_id;

    RETURN jsonb_build_object('status', 'imported',
                              'version_id', v_version_id);
END;
$function$


CREATE OR REPLACE FUNCTION cti.submit_stix_validation(p_item_id bigint, p_expected_payload jsonb, p_is_valid boolean, p_issues jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'cti', 'pg_temp'
AS $function$
DECLARE
    v_item cti.stix_ingestion_items%ROWTYPE;
    v_now TIMESTAMPTZ;
    v_id TEXT;
    v_type TEXT;
BEGIN
    IF p_item_id IS NULL OR p_is_valid IS NULL THEN
        RAISE EXCEPTION 'Item kimligi ve dogrulama sonucu zorunludur';
    END IF;
    IF p_issues IS NULL OR jsonb_typeof(p_issues) <> 'array' THEN
        RAISE EXCEPTION 'p_issues JSON listesi olmalidir';
    END IF;

    SELECT * INTO v_item
    FROM cti.stix_ingestion_items
    WHERE id = p_item_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Kuyrukta item bulunamadi: %', p_item_id;
    END IF;
    IF v_item.status <> 'queued' THEN
        RAISE EXCEPTION 'Yalnizca queued kaydi islenebilir (item %, durum %)',
            p_item_id, v_item.status;
    END IF;
    IF v_item.candidate_payload IS DISTINCT FROM p_expected_payload THEN
        RAISE EXCEPTION 'Item %: validatorun gordugu JSON ile kuyruktaki JSON farkli', p_item_id;
    END IF;
    IF p_is_valid THEN
        IF p_expected_payload IS NULL OR jsonb_typeof(p_expected_payload) <> 'object' THEN
            RAISE EXCEPTION 'Gecerli sonuc icin nesne JSON zorunlu';
        END IF;
        v_id := NULLIF(btrim(p_expected_payload ->> 'id'), '');
        v_type := NULLIF(btrim(p_expected_payload ->> 'type'), '');
        IF v_id IS NULL OR v_type IS NULL OR v_id NOT LIKE v_type || '--%' THEN
            RAISE EXCEPTION 'Temel STIX id/type kontrolu basarisiz';
        END IF;
    ELSE
        IF jsonb_array_length(p_issues) = 0 THEN
            RAISE EXCEPTION 'Reddedilen STIX icin hata aciklamasi zorunludur';
        END IF;
    END IF;

    v_now := GREATEST(clock_timestamp(), v_item.received_at);
    UPDATE cti.stix_ingestion_items
    SET status = CASE WHEN p_is_valid THEN 'validated' ELSE 'rejected' END,
        validation_issues = p_issues,
        stix_id_hint = CASE WHEN p_is_valid THEN v_id ELSE NULL END,
        object_type_hint = CASE WHEN p_is_valid THEN v_type ELSE NULL END,
        validated_at = CASE WHEN p_is_valid THEN v_now ELSE NULL END,
        processed_at = CASE WHEN p_is_valid THEN NULL ELSE v_now END,
        attempts = attempts + 1
    WHERE id = p_item_id;

    RETURN jsonb_build_object(
        'item_id', p_item_id,
        'status', CASE WHEN p_is_valid THEN 'validated' ELSE 'rejected' END
    );
END;
$function$



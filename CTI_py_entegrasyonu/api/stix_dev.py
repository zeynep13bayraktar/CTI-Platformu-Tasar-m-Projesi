import logging
from datetime import datetime

import psycopg
from fastapi import Depends, HTTPException, Query, Response, Path
from pydantic import BaseModel

from api.auth_dev import (
    app,
    authenticated,
    load_credentials,
    HOST,
    PORT,
    DB,
    ROLE,
    USER_ID
)


logger = logging.getLogger("cti_api")


class StixVersion(BaseModel):
    version_id: int
    stix_id: str
    ingested_at: datetime


class StixListResponse(BaseModel):
    count: int
    limit: int
    oldest_first: bool
    items: list[StixVersion]


@app.get(
    "/api/v1/stix/versions",
    tags=["STIX"],
    response_model=StixListResponse
)
def list_stix_versions(
    response: Response,
    limit: int = Query(default=50, ge=1, le=100),
    oldest_first: bool = False,
    session=Depends(authenticated)
):
    response.headers["Cache-Control"] = "no-store"

    try:
        credentials = load_credentials()

        with psycopg.connect(
            host=HOST,
            hostaddr=HOST,
            port=PORT,
            dbname=DB,
            user=ROLE,
            password=credentials["db_password"],
            connect_timeout=8,
            options=(
                "-c default_transaction_read_only=on "
                "-c statement_timeout=30000 "
                "-c lock_timeout=3000 "
                "-c default_transaction_isolation=read\\ committed"
            )
        ) as conn:

            identity = conn.execute("""
                SELECT
                    current_database(),
                    current_setting('port'),
                    session_user,
                    current_user,
                    cti.v2_actor_id(),
                    current_setting('transaction_read_only')
            """).fetchone()

            if identity != (
                DB, str(PORT), ROLE, ROLE, USER_ID, "on"
            ):
                raise HTTPException(
                    status_code=401,
                    detail="Invalid database identity"
                )

            rows = conn.execute("""
                SELECT version_id, stix_id, ingested_at
                FROM cti.list_tenant_stix_versions(%s, %s)
            """, (oldest_first, limit)).fetchall()

        items = [
            StixVersion(
                version_id=row[0],
                stix_id=row[1],
                ingested_at=row[2]
            )
            for row in rows
        ]

        return StixListResponse(
            count=len(items),
            limit=limit,
            oldest_first=oldest_first,
            items=items
        )

    except HTTPException:
        raise

    except Exception as exc:
        logger.error(
            "STIX query failed: %s, SQLSTATE: %s",
            type(exc).__name__,
            getattr(exc, "sqlstate", None)
        )

        raise HTTPException(
            status_code=503,
            detail="STIX service unavailable"
        ) from None

    from fastapi import Path


class StixDetailResponse(BaseModel):
    version_id: int
    stix_id: str
    object_type: str
    ingested_at: datetime
    payload: dict


@app.get(
    "/api/v1/stix/versions/{version_id}",
    tags=["STIX"],
    response_model=StixDetailResponse
)
def get_stix_version(
    response: Response,
    version_id: int = Path(
        ge=1,
        le=9223372036854775807
    ),
    session=Depends(authenticated)
):
    response.headers["Cache-Control"] = "no-store"

    try:
        credentials = load_credentials()

        with psycopg.connect(
            host=HOST,
            hostaddr=HOST,
            port=PORT,
            dbname=DB,
            user=ROLE,
            password=credentials["db_password"],
            connect_timeout=8,
            options=(
                "-c default_transaction_read_only=on "
                "-c statement_timeout=30000 "
                "-c lock_timeout=3000 "
                "-c default_transaction_isolation=read\\ committed"
            )
        ) as conn:

            identity = conn.execute("""
                SELECT
                    current_database(),
                    current_setting('port'),
                    session_user,
                    current_user,
                    cti.v2_actor_id(),
                    current_setting('transaction_read_only')
            """).fetchone()

            if identity != (
                DB, str(PORT), ROLE, ROLE, USER_ID, "on"
            ):
                raise HTTPException(
                    status_code=401,
                    detail="Invalid database identity"
                )

            row = conn.execute("""
                SELECT
                    version_id,
                    stix_id,
                    object_type,
                    ingested_at,
                    payload
                FROM cti.stix_object_versions
                WHERE version_id = %s
            """, (version_id,)).fetchone()

        if row is None:
            raise HTTPException(
                status_code=404,
                detail="STIX version not found"
            )

        return StixDetailResponse(
            version_id=row[0],
            stix_id=row[1],
            object_type=row[2],
            ingested_at=row[3],
            payload=row[4]
        )

    except HTTPException:
        raise

from fastapi import Path


class StixDetailResponse(BaseModel):
    version_id: int
    stix_id: str
    object_type: str
    ingested_at: datetime
    payload: dict


@app.get(
    "/api/v1/stix/versions/{version_id}",
    tags=["STIX"],
    response_model=StixDetailResponse
)
def get_stix_version(
    response: Response,
    version_id: int = Path(
        ge=1,
        le=9223372036854775807
    ),
    session=Depends(authenticated)
):
    response.headers["Cache-Control"] = "no-store"

    try:
        credentials = load_credentials()

        with psycopg.connect(
            host=HOST,
            hostaddr=HOST,
            port=PORT,
            dbname=DB,
            user=ROLE,
            password=credentials["db_password"],
            connect_timeout=8,
            options=(
                "-c default_transaction_read_only=on "
                "-c statement_timeout=30000 "
                "-c lock_timeout=3000 "
                "-c default_transaction_isolation=read\\ committed"
            )
        ) as conn:

            identity = conn.execute("""
                SELECT
                    current_database(),
                    current_setting('port'),
                    session_user,
                    current_user,
                    cti.v2_actor_id(),
                    current_setting('transaction_read_only')
            """).fetchone()

            if identity != (
                DB, str(PORT), ROLE, ROLE, USER_ID, "on"
            ):
                raise HTTPException(
                    status_code=401,
                    detail="Invalid database identity"
                )

            row = conn.execute("""
                SELECT
                    version_id,
                    stix_id,
                    object_type,
                    ingested_at,
                    payload
                FROM cti.stix_object_versions
                WHERE version_id = %s
            """, (version_id,)).fetchone()

        if row is None:
            raise HTTPException(
                status_code=404,
                detail="STIX version not found"
            )

        return StixDetailResponse(
            version_id=row[0],
            stix_id=row[1],
            object_type=row[2],
            ingested_at=row[3],
            payload=row[4]
        )

    except HTTPException:
        raise

    except Exception as exc:
        logger.error(
            "STIX detail query failed: %s, SQLSTATE: %s",
            type(exc).__name__,
            getattr(exc, "sqlstate", None)
        )

        raise HTTPException(
            status_code=503,
            detail="STIX service unavailable"
        ) from None

 
 
 
 
class StixSearchItem(BaseModel):
    version_id: int
    stix_id: str
    object_type: str
    name: str | None
    ingested_at: datetime


class StixSearchResponse(BaseModel):
    count: int
    items: list[StixSearchItem]


@app.get(
    "/api/v1/stix/search",
    tags=["STIX"],
    response_model=StixSearchResponse
)
def search_stix(
    response: Response,
    q: str = Query(default="", max_length=200),
    object_type: str = Query(default="", max_length=100),
    limit: int = Query(default=50, ge=1, le=100),
    session=Depends(authenticated)
):
    response.headers["Cache-Control"] = "no-store"

    try:
        credentials = load_credentials()

        with psycopg.connect(
            host=HOST,
            hostaddr=HOST,
            port=PORT,
            dbname=DB,
            user=ROLE,
            password=credentials["db_password"],
            connect_timeout=8,
            options=(
                "-c default_transaction_read_only=on "
                "-c statement_timeout=30000 "
                "-c lock_timeout=3000 "
                "-c default_transaction_isolation=read\\ committed"
            )
        ) as conn:

            identity = conn.execute("""
                SELECT
                    current_database(),
                    current_setting('port'),
                    session_user,
                    current_user,
                    cti.v2_actor_id(),
                    current_setting('transaction_read_only')
            """).fetchone()

            if identity != (
                DB, str(PORT), ROLE, ROLE, USER_ID, "on"
            ):
                raise HTTPException(
                    status_code=401,
                    detail="Invalid database identity"
                )

            rows = conn.execute("""
                SELECT
                    version_id,
                    stix_id,
                    object_type,
                    payload->>'name',
                    ingested_at
                FROM cti.stix_object_versions
                WHERE (
                    %s = ''
                    OR object_type = %s
                )
                AND (
                    %s = ''
                    OR strpos(lower(stix_id), lower(%s)) > 0
                    OR strpos(
                        lower(coalesce(payload->>'name', '')),
                        lower(%s)
                    ) > 0
                )
                ORDER BY ingested_at DESC, version_id DESC
                LIMIT %s
            """, (
                object_type,
                object_type,
                q,
                q,
                q,
                limit
            )).fetchall()

        items = [
            StixSearchItem(
                version_id=row[0],
                stix_id=row[1],
                object_type=row[2],
                name=row[3],
                ingested_at=row[4]
            )
            for row in rows
        ]

        return StixSearchResponse(
            count=len(items),
            items=items
        )

    except HTTPException:
        raise

    except Exception as exc:
        logger.error(
            "STIX search failed: %s, SQLSTATE: %s",
            type(exc).__name__,
            getattr(exc, "sqlstate", None)
        )

        raise HTTPException(
            status_code=503,
            detail="STIX service unavailable"
        ) from None
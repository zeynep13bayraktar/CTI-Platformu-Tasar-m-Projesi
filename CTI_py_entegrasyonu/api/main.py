import logging

from fastapi import FastAPI, HTTPException

from api.db import open_connection


logger = logging.getLogger("cti_api")

app = FastAPI(
    title="CTI Platform API",
    description="Cyber Threat Intelligence Platform REST API",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    debug=False
)


@app.get("/", tags=["System"])
def root():
    return {
        "service": "CTI Platform API",
        "version": "1.0.0",
        "status": "running"
    }


@app.get("/api/v1/health", tags=["System"])
def health_check():
    return {
        "status": "healthy",
        "service": "cti-api"
    }


@app.get("/api/v1/ready", tags=["System"])
def readiness_check():
    try:
        with open_connection() as conn:
            result = conn.execute(
                "SELECT 1"
            ).fetchone()

            if result != (1,):
                raise RuntimeError(
                    "Database check failed"
                )

        return {
            "status": "ready",
            "database": "connected"
        }

    except Exception as exc:
        logger.error(
            "Database check failed: %s, SQLSTATE: %s",
            type(exc).__name__,
            getattr(exc, "sqlstate", None)
        )

        raise HTTPException(
            status_code=503,
            detail="Database unavailable"
        ) from None
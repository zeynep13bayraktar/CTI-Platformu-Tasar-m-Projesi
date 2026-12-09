import getpass
import hashlib
import json
import secrets
import time
import warnings
from collections import deque
from threading import Lock

import psycopg
from fastapi import FastAPI, Depends, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field

from api.db import dpapi, vault_path, plain_path, require


HOST = "127.0.0.1"
PORT = 55432
DB = "cti_api_dev"
ROLE = "cti_api_demo_login"

EMAIL = "demo@example.invalid"
USER_ID = 1
SESSION_SECONDS = 1800
ITERATIONS = 600_000

sessions = {}
attempts = deque()
lock = Lock()

bearer = HTTPBearer(auto_error=False)

app = FastAPI(
    title="CTI Development API",
    version="1.0.0",
    debug=False
)


def credential_path():
    return plain_path(
        vault_path(), True
    ) / "auth_dev.dpapi"


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS
    ).hex()


def load_credentials():
    path = plain_path(credential_path())

    require(
        0 < path.stat().st_size <= 65536,
        "invalid_credential_file"
    )

    return json.loads(
        dpapi(path.read_bytes(), False)
    )


def verify_actor(db_password):
    with psycopg.connect(
        host=HOST,
        hostaddr=HOST,
        port=PORT,
        dbname=DB,
        user=ROLE,
        password=db_password,
        connect_timeout=8,
        options=(
            "-c default_transaction_read_only=on "
            "-c statement_timeout=10000 "
            "-c default_transaction_isolation=read\\ committed"
        )
    ) as conn:

        result = conn.execute("""
            SELECT current_database(),
                   current_setting('port'),
                   session_user,
                   current_user,
                   cti.v2_actor_id(),
                   current_setting('transaction_read_only')
        """).fetchone()

        return result == (
            DB, str(PORT), ROLE, ROLE, USER_ID, "on"
        )


def enroll():
    path = credential_path()

    require(
        not path.exists(),
        "credentials_already_exist"
    )

    warnings.simplefilter(
        "error", getpass.GetPassWarning
    )

    db_password = getpass.getpass(
        "TEST demo PostgreSQL parolasi: "
    )

    require(
        verify_actor(db_password),
        "database_identity_mismatch"
    )

    password = getpass.getpass(
        "Yeni uygulama kullanici parolasi: "
    )

    confirmation = getpass.getpass(
        "Uygulama parolasini tekrar gir: "
    )

    require(
        password == confirmation
        and 15 <= len(password) <= 128
        and password != db_password,
        "invalid_application_password"
    )

    salt = secrets.token_bytes(32)

    credentials = {
        "db_password": db_password,
        "salt": salt.hex(),
        "password_hash": password_hash(
            password, salt
        )
    }

    encrypted = dpapi(
        json.dumps(credentials).encode("utf-8"),
        True
    )

    with path.open("xb") as file:
        file.write(encrypted)

    print("OK: Uygulama kullanicisi hazir")
    print("OK: Parola hash degeri olusturuldu")
    print("OK: Kimlik bilgileri DPAPI ile korundu")


class LoginRequest(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=128)


@app.exception_handler(RequestValidationError)
async def validation_error(request, exc):
    return JSONResponse(
        status_code=422,
        content={"detail": "Invalid request"}
    )


def unauthorized():
    return HTTPException(
        status_code=401,
        detail="Invalid credentials or session",
        headers={"WWW-Authenticate": "Bearer"}
    )


def token_key(token):
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def check_database(credentials):
    try:
        valid = verify_actor(
            credentials["db_password"]
        )
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable"
        ) from None

    if not valid:
        raise unauthorized()


@app.post("/api/v1/auth/login", tags=["Authentication"])
def login(data: LoginRequest):

    now = time.monotonic()

    with lock:
        while attempts and attempts[0] <= now - 60:
            attempts.popleft()

        if len(attempts) >= 5:
            raise HTTPException(
                status_code=429,
                detail="Too many login attempts"
            )

        attempts.append(now)

    credentials = load_credentials()

    calculated = password_hash(
        data.password,
        bytes.fromhex(credentials["salt"])
    )

    valid = secrets.compare_digest(
        calculated,
        credentials["password_hash"]
    )

    if not valid or data.email != EMAIL:
        raise unauthorized()

    check_database(credentials)

    token = secrets.token_urlsafe(32)

    with lock:
        for key, expiry in list(sessions.items()):
            if expiry <= now:
                sessions.pop(key)

        if len(sessions) >= 128:
            raise HTTPException(
                status_code=503,
                detail="Session limit reached"
            )

        sessions[token_key(token)] = (
            time.monotonic() + SESSION_SECONDS
        )

    return JSONResponse(
        content={
            "access_token": token,
            "token_type": "bearer",
            "expires_in": SESSION_SECONDS
        },
        headers={"Cache-Control": "no-store"}
    )


def authenticated(
    authorization: HTTPAuthorizationCredentials = Depends(bearer)
):
    if authorization is None:
        raise unauthorized()

    key = token_key(authorization.credentials)

    with lock:
        expiry = sessions.get(key)

        if expiry is None or expiry <= time.monotonic():
            sessions.pop(key, None)
            raise unauthorized()

    check_database(load_credentials())

    return key


@app.get("/api/v1/auth/me", tags=["Authentication"])
def me(session=Depends(authenticated)):
    return {
        "user_id": USER_ID,
        "email": EMAIL,
        "organization_id": 1,
        "authenticated": True
    }


@app.post("/api/v1/auth/logout", tags=["Authentication"])
def logout(session=Depends(authenticated)):
    with lock:
        sessions.pop(session, None)

    return {"status": "logged_out"}


if __name__ == "__main__":
    try:
        enroll()
    except Exception as exc:
        print("HATA:", type(exc).__name__)
        print("SQLSTATE:", getattr(exc, "sqlstate", None))
        raise SystemExit(1)
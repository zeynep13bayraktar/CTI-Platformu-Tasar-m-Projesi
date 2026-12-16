"""4.4.F isolated authentication-only ASGI application; no data routes."""
from collections import deque
from threading import Lock
import time

from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, ConfigDict

from api.auth_verify_dev import (authenticate, load_records, Principal,
                                 InvalidCredentials, AuthenticationUnavailable)
from api.auth_users_dev import check_actor
from api.auth_sessions_dev import SessionStore, InvalidSession, SessionCapacity

TITLE = 'CTI isolated multi-user auth DEV 4.4.F'


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=128, repr=False)


def revalidate(principal):
    """Verify current local record and actual DB actor; no profile table access."""
    matches = [r for r in load_records() if r.user_id == principal.user_id]
    if len(matches) != 1:
        raise InvalidSession('Invalid session')
    r = matches[0]
    if Principal(r.user_id, r.organization_id, r.email, r.db_role, r.db_role_oid) != principal:
        raise InvalidSession('Invalid session')
    oid = check_actor(r.db_role, r.db_password, r.user_id, r.db_role_oid)
    if type(oid) is not int or oid != r.db_role_oid:
        raise InvalidSession('Invalid session')


def unauthorized():
    return HTTPException(401, 'Invalid credentials or session', headers={'WWW-Authenticate':'Bearer'})


def unavailable():
    return HTTPException(503, 'Authentication service unavailable')


def create_app(*, verify=authenticate, validate=revalidate, store=None, clock=time.monotonic):
    # Separate app and separate session store; never import or mount stix_dev.
    app = FastAPI(title=TITLE, version='0.4.4', debug=False, docs_url=None, redoc_url=None)
    sessions = store if store is not None else SessionStore()
    attempts = deque()
    lock = Lock()
    bearer = HTTPBearer(auto_error=False)

    @app.middleware('http')
    async def no_cache(request: Request, call_next):
        response = await call_next(request)
        response.headers['Cache-Control'] = 'no-store'
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        return JSONResponse(status_code=422, content={'detail':'Invalid request'})

    def token_of(auth: HTTPAuthorizationCredentials = Depends(bearer)):
        if auth is None or auth.scheme.lower() != 'bearer':
            raise unauthorized()
        return auth.credentials

    @app.post('/api/v1/auth/login', tags=['Authentication'])
    def login(data: LoginRequest):
        # Preserve old global 5/min guard until 4.4.G hardening.
        with lock:
            now = clock()
            while attempts and attempts[0] <= now - 60:
                attempts.popleft()
            if len(attempts) >= 5:
                raise HTTPException(429, 'Too many login attempts', headers={'Retry-After':'60'})
            attempts.append(now)
        try:
            principal = verify(data.email, data.password)
            issued = sessions.issue(principal)
        except InvalidCredentials:
            raise unauthorized() from None
        except (AuthenticationUnavailable, SessionCapacity):
            raise unavailable() from None
        except Exception:
            raise unavailable() from None
        return {'access_token':issued.access_token, 'token_type':issued.token_type,
                'expires_in':issued.expires_in}

    @app.get('/api/v1/auth/me', tags=['Authentication'])
    def me(token: str = Depends(token_of)):
        try:
            principal = sessions.resolve(token)
            validate(principal)
            # Recheck expiry/logout after a potentially slow DB check.
            if sessions.resolve(token) != principal:
                raise InvalidSession('Invalid session')
        except InvalidSession:
            try:
                sessions.logout(token)
            except InvalidSession:
                pass
            raise unauthorized() from None
        except Exception:
            raise unavailable() from None
        return {'user_id':principal.user_id, 'email':principal.email,
                'organization_id':principal.organization_id, 'authenticated':True}

    @app.post('/api/v1/auth/logout', tags=['Authentication'])
    def logout(token: str = Depends(token_of)):
        # Revocation must work even if DB is unavailable.
        try:
            sessions.logout(token)
        except InvalidSession:
            raise unauthorized() from None
        return {'status':'logged_out'}

    return app


app = create_app()

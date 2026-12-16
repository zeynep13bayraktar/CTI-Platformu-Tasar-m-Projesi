"""4.4.G isolated authentication-only ASGI application; no data routes."""
from collections import deque
import hashlib
import math
import os
from threading import Lock
import time

from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, ConfigDict

from api.auth_verify_dev import InvalidCredentials, AuthenticationUnavailable
from api.auth_users_dev import normalize_email
from api.auth_sessions_dev import SessionStore, InvalidSession, SessionCapacity

TITLE = 'CTI isolated multi-user auth DEV 4.4.G'


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=128, repr=False)


class LoginLimiter:
    """Bounded rolling window; counts accepted attempts before expensive work."""
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.events = deque()
        self.lock = Lock()

    def admit(self, email):
        try:
            key = hashlib.sha256(normalize_email(email).encode('ascii')).digest()
        except Exception:
            key = None
        with self.lock:
            now = self.clock()
            while self.events and self.events[0][0] <= now - 60:
                self.events.popleft()
            matching = [t for t,k in self.events if k == key]
            delays = []
            if len(self.events) >= 5:
                delays.append(self.events[0][0] + 60 - now)
            if len(matching) >= 3:
                delays.append(matching[0] + 60 - now)
            if delays:
                return max(1, math.ceil(max(delays)))
            self.events.append((now,key))
            return None


def unauthorized():
    return HTTPException(401, 'Invalid credentials or session', headers={'WWW-Authenticate':'Bearer'})


def unavailable():
    return HTTPException(503, 'Authentication service unavailable')


def create_app(*, verify, validate, store=None, clock=time.monotonic):
    # Separate app and separate session store; never import or mount stix_dev.
    app = FastAPI(title=TITLE, version='0.4.4', debug=False, docs_url=None, redoc_url=None)
    sessions = store if store is not None else SessionStore()
    limiter = LoginLimiter(clock)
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
        delay = limiter.admit(data.email)
        if delay is not None:
            raise HTTPException(429, 'Too many login attempts', headers={'Retry-After':str(delay)})
        try:
            principal = verify(data.email, data.password)
            validate(principal)
            issued = sessions.issue(principal)
        except (InvalidCredentials, InvalidSession):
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



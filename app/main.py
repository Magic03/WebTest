"""DNS Record Checker — FastAPI application."""
import logging
import re
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from passlib.context import CryptContext
from pydantic import BaseModel, Field

from .config import settings
from .dns_check import RECORD_TYPES, check_domain
from . import storage

# ---------------------------------------------------------------- logging
LOG_FMT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"
logging.basicConfig(level=logging.DEBUG if settings.debug else logging.INFO,
                    format=LOG_FMT)
logger = logging.getLogger("dnscheck")
if settings.debug:
    logger.info("DEBUG mode is ON — full DNS responses will be logged")

pwd_ctx = CryptContext(schemes=["sha256_crypt"], deprecated="auto")
basic = HTTPBasic(auto_error=False)
bearer = HTTPBearer(auto_error=False)

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\.?$"
)


storage.init_db()  # idempotent, safe at import time too


@asynccontextmanager
async def lifespan(_: FastAPI) -> None:
    storage.init_db()
    yield


app = FastAPI(title="DNS Record Checker", version="1.0", lifespan=lifespan)


# ---------------------------------------------------------------- models
class LoginRequest(BaseModel):
    username: str
    password: str


class CheckRequest(BaseModel):
    domain: str = Field(..., max_length=255)
    type: str = Field(..., max_length=10)
    mode: str = Field("auto", pattern="^(auto|manual)$")


class ServerIn(BaseModel):
    name: str = Field(..., max_length=64)
    ip: str = Field(..., max_length=64)


class ServerPatch(BaseModel):
    name: str | None = Field(None, max_length=64)
    ip: str | None = Field(None, max_length=64)
    enabled: bool | None = None


# ---------------------------------------------------------------- auth
_ADMIN_HASH = pwd_ctx.hash(settings.admin_password)


def _check_password(password: str) -> bool:
    return pwd_ctx.verify(password, _ADMIN_HASH)


def require_admin(
    credentials: HTTPBasicCredentials | None = Depends(basic),
    token: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> str:
    """Accept either an issued JWT (Bearer) or HTTP Basic credentials."""
    if token is not None and token.scheme.lower() == "bearer":
        try:
            payload = jwt.decode(token.credentials, settings.secret_key,
                                 algorithms=["HS256"])
            if payload.get("sub") == settings.admin_user:
                return payload["sub"]
        except jwt.PyJWTError:
            pass
    if credentials is not None:
        if credentials.username == settings.admin_user and _check_password(credentials.password):
            return credentials.username
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Требуется авторизация администратора",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _issue_token(username: str) -> tuple[str, int]:
    exp = datetime.now(timezone.utc) + timedelta(minutes=settings.token_ttl_minutes)
    token = jwt.encode({"sub": username, "exp": exp}, settings.secret_key,
                       algorithm="HS256")
    return token, int(exp.timestamp())


@app.post("/api/login")
def login(body: LoginRequest):
    ok_user = body.username == settings.admin_user
    ok_pass = _check_password(body.password)
    if not (ok_user and ok_pass):
        logger.info("Failed login attempt for '%s'", body.username)
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    token, exp = _issue_token(body.username)
    logger.info("Admin '%s' logged in", body.username)
    return {"token": token, "expires_at": exp}


# ---------------------------------------------------------------- public API
@app.get("/api/record-types")
def record_types():
    return {"types": RECORD_TYPES}


@app.get("/api/health")
def health():
    return {"status": "ok", "debug": settings.debug}


@app.post("/api/check")
async def api_check(body: CheckRequest):
    domain = body.domain.strip().rstrip(".").lower()
    rtype = body.type.strip().upper()
    if not _DOMAIN_RE.match(domain):
        raise HTTPException(status_code=422, detail="Некорректное имя домена")
    if rtype not in RECORD_TYPES:
        raise HTTPException(status_code=422,
                            detail=f"Тип записи должен быть одним из: {', '.join(RECORD_TYPES)}")
    servers = storage.list_servers(enabled_only=True)
    start = time.perf_counter()
    out = await check_domain(domain, rtype, body.mode, servers)
    logger.info("CHECK %s/%s mode=%s rows=%d took %.0f ms",
                domain, rtype, body.mode, len(out["results"]),
                (time.perf_counter() - start) * 1000)
    return out


# ---------------------------------------------------------------- admin API
@app.get("/api/servers")
def get_servers(_: str = Depends(require_admin)):
    return {"servers": storage.list_servers()}


@app.post("/api/servers", status_code=201)
def post_server(body: ServerIn, _: str = Depends(require_admin)):
    try:
        return storage.add_server(body.name, body.ip)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.patch("/api/servers/{server_id}")
def patch_server(server_id: int, body: ServerPatch,
                 _: str = Depends(require_admin)):
    try:
        return storage.update_server(server_id, body.name, body.ip, body.enabled)
    except KeyError:
        raise HTTPException(status_code=404, detail="Сервер не найден")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.delete("/api/servers/{server_id}")
def del_server(server_id: int, _: str = Depends(require_admin)):
    if not storage.delete_server(server_id):
        raise HTTPException(status_code=404, detail="Сервер не найден")
    return {"deleted": server_id}


# ---------------------------------------------------------------- static UI
app.mount("/", StaticFiles(directory="app/static", html=True), name="static")

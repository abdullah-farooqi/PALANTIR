import asyncio
import logging
from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.exc import DataError
from models.node import MonitoredNode
from core.config import settings
from core.api_auth import get_api_role, require_read
from core.crypto import DataKeyMissing, encrypt_stored_host_keys
from core.database import AsyncSessionLocal, get_sync_session
from core.audit import audit_request
from core.request_guards import guard_request
from services.nodes import NodeService
from api.v1.nodes import router as nodes_router
from api.v1.stream import router as stream_router
from api.v1.metrics import router as metrics_router
from api.v1.alerts import router as alerts_router
from api.v1.investigations import host_router as host_evidence_router, router as investigations_router
from api.v1.cases import router as cases_router
from api.v1.uploads import router as uploads_router
from api.v1.views import router as views_router
from api.v1.fleet import router as fleet_router
from api.v1.events import router as events_router
from api.v1.catalog import router as metric_catalog_router
from api.v1.fleet_logs import router as fleet_logs_router
from api.v1.health import router as operational_health_router
from api.v1.settings import router as settings_router
from api.v1.copilot import router as copilot_router
from api.v1.prometheus import router as prometheus_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("palantir")


async def auto_register_local_node():
    """
    Optional zero-touch registration of a host collector next to the central stack.
    Only runs when LOCAL_COLLECTOR_URL is set (e.g. http://host.docker.internal:20000).
    """
    collector_url = settings.LOCAL_COLLECTOR_URL.strip()
    if not collector_url:
        return
    for attempt in range(1, 31):
        try:
            async with AsyncSessionLocal() as session:
                node = await NodeService.register_node(
                    hostname=settings.LOCAL_NODE_HOSTNAME,
                    collector_url=collector_url,
                    os_type="linux",
                    session=session,
                    agent_token=settings.AGENT_AUTH_TOKEN or None,  # this machine's own key, so it keeps working with the shared key off
                )
                logger.info(f"Auto-registered local host collector '{node.hostname}' (ID: {node.id})")
                return
        except Exception as exc:
            logger.debug(f"Waiting for local host collector ({attempt}/30): {exc}")
            await asyncio.sleep(2)
    logger.warning("Could not auto-register the local host collector within the timeout.")


def protect_stored_host_keys():
    """Encrypt host keys that were saved as plain text, once PALANTIR_DATA_KEY is set."""
    try:
        with get_sync_session() as session:
            if not settings.PALANTIR_DATA_KEY:
                logger.warning("PALANTIR_DATA_KEY is not set: host keys are stored in the database as plain text.")
            else:
                changed = encrypt_stored_host_keys(session)
                if changed:
                    logger.info("Encrypted %d stored host key(s).", changed)
            session.execute(select(MonitoredNode.agent_token)).all()  # decrypts every stored key: proves the data key fits them
    except DataKeyMissing as exc:
        logger.critical("%s. Node routes answer 503 until PALANTIR_DATA_KEY is the key that encrypted them.", exc)
    except Exception:  # a failure here must not stop the API; the keys simply stay as they were
        logger.exception("Could not encrypt the stored host keys")


async def warn_about_shared_key_hosts():
    """One line at startup: how many hosts still answer to the shared key, and what to do about it."""
    try:
        async with AsyncSessionLocal() as session:
            keyless = (await session.execute(
                select(func.count()).select_from(MonitoredNode).where(MonitoredNode.agent_token.is_(None), MonitoredNode.active.is_(True))
            )).scalar_one()
    except Exception as exc:  # the database may still be starting; this is only a reminder
        logger.debug("Could not count hosts on the shared key: %s", exc)
        return
    if keyless and settings.ALLOW_SHARED_AGENT_TOKEN:
        logger.warning("%d active host(s) still use the shared AGENT_AUTH_TOKEN. Run host setup again on each, then set "
                       "ALLOW_SHARED_AGENT_TOKEN=false (the node list shows which).", keyless)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await asyncio.to_thread(protect_stored_host_keys)
    await warn_about_shared_key_hosts()
    # Trigger background auto-registration task on startup
    asyncio.create_task(auto_register_local_node())
    yield


app = FastAPI(
    title=settings.PROJECT_NAME,
    description="PALANTIR Backend API — Host Collector & Autonomous Security Investigation Engine",
    version="1.0.0",
    lifespan=lifespan,
)

@app.exception_handler(DataKeyMissing)
async def say_the_data_key_is_wrong(_request: Request, exc: DataKeyMissing) -> JSONResponse:
    """A lost or wrong PALANTIR_DATA_KEY is an operator problem with one clear fix, not a crash."""
    return JSONResponse(status_code=503, content={"detail": f"{exc}. Set PALANTIR_DATA_KEY to the key that encrypted them."})


@app.exception_handler(DataError)
async def refuse_values_the_database_cannot_hold(_request: Request, exc: DataError) -> JSONResponse:
    """A NUL byte or a number beyond the column's range is the caller's mistake, not a server fault."""
    logger.info("Refused a request value the database cannot hold: %s", type(exc.orig).__name__)
    return JSONResponse(status_code=422, content={"detail": "A value in the request is out of range or not valid."})


# Registered before CORS so that CORS stays outermost and also decorates rejections.
app.middleware("http")(guard_request)
# Registered after the guard, so it wraps it and also records what the guard refuses.
app.middleware("http")(audit_request)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# Health endpoint
@app.get("/healthz", tags=["Health"])
async def healthz():
    return {"status": "ok", "app": settings.PROJECT_NAME}

@app.get(f"{settings.API_V1_STR}/me", tags=["Health"], dependencies=[Depends(require_read)])
async def whoami(role: str = Depends(get_api_role)):
    """The role this request runs as, so the UI can leave out what it would be refused."""
    return {"role": role}


# Public API v1 routers
app.include_router(nodes_router, prefix=settings.API_V1_STR)
app.include_router(stream_router, prefix=settings.API_V1_STR)  # signed by the host's key, no bearer token
app.include_router(host_evidence_router, prefix=settings.API_V1_STR)
app.include_router(metrics_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_read)])
app.include_router(alerts_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_read)])
app.include_router(fleet_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_read)])
app.include_router(events_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_read)])
app.include_router(fleet_logs_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_read)])
app.include_router(operational_health_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_read)])
app.include_router(metric_catalog_router, prefix=settings.API_V1_STR)
app.include_router(settings_router, prefix=settings.API_V1_STR)
app.include_router(copilot_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_read)])
app.include_router(
    investigations_router,
    prefix=settings.API_V1_STR,
    dependencies=[Depends(require_read)],
)
app.include_router(cases_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_read)])
app.include_router(uploads_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_read)])
app.include_router(views_router, prefix=settings.API_V1_STR, dependencies=[Depends(require_read)])
app.include_router(prometheus_router)

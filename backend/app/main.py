# App setup: CORS, routers, startup (tables + seed data)

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import config
from .database import Base, engine
from .routers import admin, auth, jobs, policies, rules, ws
from .seed import seed

logging.basicConfig(level=logging.INFO)


@asynccontextmanager
async def lifespan(app: FastAPI):
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    config.QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(engine)
    seed()
    if config.JWT_SECRET == config.DEV_SECRET or len(config.JWT_SECRET) < 32:
        logging.getLogger("chimera").warning("JWT_SECRET is the dev default or too short. Set a 32+ character secret in .env before sharing this server.")
    yield


app = FastAPI(title="CHIMERA API", version="0.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health():
    return {"ok": True, "dynamic_mode": config.DYNAMIC_MODE}


for r in (auth.router, jobs.router, policies.router, rules.router, admin.router, ws.router):
    app.include_router(r)

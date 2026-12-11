# Settings: read from .env, plus default policy and safety limits

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent


def _int(name, default):
    return int(os.getenv(name, default))


DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'data' / 'chimera.db'}")
DATA_DIR = Path(os.getenv("DATA_DIR", BASE_DIR / "data"))
QUARANTINE_DIR = Path(os.getenv("QUARANTINE_DIR", DATA_DIR / "quarantine"))
MAX_UPLOAD_MB = _int("MAX_UPLOAD_MB", 50)
UPLOADS_PER_MINUTE = _int("UPLOADS_PER_MINUTE", 10)
STATIC_TIMEOUT_S = _int("STATIC_TIMEOUT_S", 60)
STATIC_MEMORY_MB = _int("STATIC_MEMORY_MB", 1024)

DEV_SECRET = "dev-only-insecure-secret-change-me-0000"
JWT_SECRET = os.getenv("JWT_SECRET", DEV_SECRET)
JWT_EXPIRE_MINUTES = _int("JWT_EXPIRE_MINUTES", 480)

SEED_ADMIN_PASSWORD = os.getenv("SEED_ADMIN_PASSWORD", "admin")
SEED_ANALYST_PASSWORD = os.getenv("SEED_ANALYST_PASSWORD", "analyst")

CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",") if o.strip()]

DYNAMIC_MODE = os.getenv("DYNAMIC_MODE", "fake")
FAKE_DYNAMIC_SECONDS = float(os.getenv("FAKE_DYNAMIC_SECONDS", "8"))
REPLAY_FILE = os.getenv("REPLAY_FILE", "")
REDIS_URL = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")

DEFAULT_SAFETY_LIMITS = {
    "max_duration_s": 300,
    "max_vcpus": 2,
    "max_memory_mb": 2048,
    "max_disk_write_mb": 500,
    "max_packets_per_s": 1000,
}

DEFAULT_POLICY_BODY = {
    "category_weights": {
        "injection": 1.0,
        "dropper": 0.9,
        "persistence": 0.8,
        "network": 0.7,
        "process": 0.5,
        "packing": 0.5,
        "file": 0.4,
    },
    "source_reliability": {"rule": 0.85, "threshold": 0.75, "static": 0.5, "anomaly": 0.6},
    "confidence_weights": {"corroboration": 0.5, "reliability": 0.3, "rule_confidence": 0.2},
    "cutoffs": {
        "malicious_risk": 0.8,
        "malicious_confidence": 0.6,
        "suspicious_risk": 0.4,
        "benign_risk": 0.2,
        "benign_confidence": 0.7,
    },
    "coverage_factors": {
        "FULL": 1.0,
        "EXITED_EARLY": 0.7,
        "SAFETY_STOPPED": 0.6,
        "CRASHED": 0.5,
        "STALLED": 0.4,
        "EVASION_SUSPECTED": 0.3,
        "ANALYST_TERMINATED": 0.5,
    },
}

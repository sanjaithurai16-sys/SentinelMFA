"""Application configuration for SentinelMFA (v2 Enterprise Upgrade).

All sensitive defaults (such as SECRET_KEY) can be overridden via environment
variables in production. For local college project demonstration, a stable
persisted random secret key is generated in data/.secret_key so sessions,
CSRF tokens, trusted device cookies, and encrypted TOTP secrets remain valid
across server restarts.
"""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
FACES_DIR = DATA_DIR / "faces"
ML_DIR = BASE_DIR / "ml"

DATA_DIR.mkdir(parents=True, exist_ok=True)
FACES_DIR.mkdir(parents=True, exist_ok=True)
ML_DIR.mkdir(parents=True, exist_ok=True)


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("SENTINEL_SECRET_KEY")
    if env_key:
        return env_key
    key_file = DATA_DIR / ".secret_key"
    if key_file.exists():
        stored = key_file.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    return generated


class Config:
    SECRET_KEY = _load_or_create_secret_key()
    DATABASE_PATH = Path(os.environ.get("SENTINEL_DB_PATH", str(DATA_DIR / "mfa_system.db")))
    FACES_PATH = FACES_DIR
    ML_DATASET_PATH = ML_DIR / "login_risk_dataset.csv"
    ML_MODEL_PATH = ML_DIR / "risk_model.joblib"
    ML_METRICS_PATH = ML_DIR / "model_metrics.json"

    # Session & Cookie Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SENTINEL_HTTPS", "0") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # Trusted Device Cookie Policy
    TRUSTED_DEVICE_COOKIE_NAME = "sentinel_trusted_device"
    TRUSTED_DEVICE_DAYS = 14

    # CSRF Protection
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # OTP Policy
    OTP_LENGTH = 6
    OTP_EXPIRY_SECONDS = 120  # 2 minutes
    OTP_MAX_ATTEMPTS = 3
    OTP_RESEND_COOLDOWN_SECONDS = 15

    # Backup Recovery Codes Policy
    RECOVERY_CODE_COUNT = 8

    # Account Lockout & Recovery Policy
    RATE_LIMIT_MAX_FAILURES = 5
    RATE_LIMIT_WINDOW_SECONDS = 600  # 10 minutes
    ACCOUNT_LOCKOUT_MINUTES = 10
    RECOVERY_TOKEN_EXPIRY_SECONDS = 600  # 10 minutes

    # Face Authentication (OpenCV 2D matching - no liveness guarantee)
    FACE_MATCH_THRESHOLD = 0.72
    FACE_IMAGE_SIZE = 128
    FACE_MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
    FACE_MAX_ATTEMPTS = 3

    # Request size limit (prevents oversized base64 payloads)
    MAX_CONTENT_LENGTH = 6 * 1024 * 1024
    # Cache static CSS/JS assets for 1 hour in browsers for faster navigation
    SEND_FILE_MAX_AGE_DEFAULT = 3600

    # AI Risk Classification Thresholds (derived from ML model probabilities)
    RISK_MEDIUM_THRESHOLD = 35.0
    RISK_HIGH_THRESHOLD = 65.0

    # App Metadata
    APP_NAME = "SentinelMFA"
    APP_VERSION = "2.0"
    APP_TAGLINE = "AI-Powered Identity & Threat Defense Platform"
    DEMO_MODE = True  # Enables clearly-labeled local OTP / recovery email simulators


class TestConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = True
    OTP_RESEND_COOLDOWN_SECONDS = 0

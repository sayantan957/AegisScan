"""Application configuration for AegisScan."""

import os
import secrets
from datetime import timedelta


BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")


def _parse_csv_env(var_name: str) -> tuple[str, ...]:
    raw = os.environ.get(var_name, "")
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


def _parse_bool_env(var_name: str, default: bool) -> bool:
    raw = os.environ.get(var_name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _build_engine_options(db_uri: str) -> dict:
    """Return SQLAlchemy engine options appropriate for SQLite vs. client-server DBs."""
    if db_uri.lower().startswith("sqlite"):
        return {"connect_args": {"check_same_thread": False}}
    return {"pool_pre_ping": True, "pool_recycle": 300}


class Config:
    """Base configuration loaded from environment variables with safe local defaults."""

    ENV_NAME = "development"
    APP_NAME = "AegisScan"
    PROJECT_TITLE = "Automated Detection and Mitigation of Common Web Application Vulnerabilities"

    SECRET_KEY = os.environ.get("AEGIS_SECRET_KEY", "")

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "AEGIS_DATABASE_URI",
        f"sqlite:///{os.path.join(INSTANCE_DIR, 'aegisscan.db')}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = _build_engine_options(SQLALCHEMY_DATABASE_URI)

    # Session, Cookie & Transport Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _parse_bool_env("AEGIS_COOKIE_SECURE", False)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    PERMANENT_SESSION_LIFETIME = timedelta(hours=4)
    HSTS_ENABLED = _parse_bool_env("AEGIS_ENABLE_HSTS", False)
    TRUST_PROXY_COUNT = int(os.environ.get("AEGIS_TRUST_PROXY_COUNT", "0"))

    # CSRF Protection
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Rate Limiting & Worker Pool
    SCAN_RATE_LIMIT_PER_MINUTE = int(os.environ.get("AEGIS_SCAN_RATE_LIMIT", "10"))
    AUTH_RATE_LIMIT_PER_MINUTE = int(os.environ.get("AEGIS_AUTH_RATE_LIMIT", "20"))
    SCAN_WORKERS = int(os.environ.get("AEGIS_SCAN_WORKERS", "4"))

    # Scanner Safety & Resource Limits
    SCAN_MAX_DEPTH = int(os.environ.get("AEGIS_SCAN_MAX_DEPTH", "3"))
    SCAN_MAX_PAGES = int(os.environ.get("AEGIS_SCAN_MAX_PAGES", "40"))
    SCAN_REQUEST_TIMEOUT = float(os.environ.get("AEGIS_SCAN_REQUEST_TIMEOUT", "5.0"))
    SCAN_TOTAL_TIMEOUT = float(os.environ.get("AEGIS_SCAN_TOTAL_TIMEOUT", "90.0"))
    SCAN_USER_AGENT = "AegisScan-Defensive-Auditor/1.0 (+Authorized-Lab)"

    # Target Allowlist & SSRF Prevention
    ALLOW_LOCALHOST_TARGETS = _parse_bool_env("AEGIS_ALLOW_LOCALHOST_TARGETS", True)
    ALLOW_PUBLIC_TARGETS = _parse_bool_env("AEGIS_ALLOW_PUBLIC_TARGETS", True)
    ALLOWED_LOCALHOST_HOSTS = ("127.0.0.1", "localhost", "::1")
    AUTHORIZED_LAB_TARGETS = _parse_csv_env("AEGIS_AUTHORIZED_TARGETS")

    # Local Vulnerable & Secure Demo Lab
    DEMO_LAB_ENABLED = _parse_bool_env("AEGIS_DEMO_LAB_ENABLED", True)
    DEMO_VULNERABLE_HOST = "127.0.0.1"
    DEMO_VULNERABLE_PORT = int(os.environ.get("AEGIS_DEMO_VULNERABLE_PORT", "5001"))
    DEMO_SECURE_HOST = "127.0.0.1"
    DEMO_SECURE_PORT = int(os.environ.get("AEGIS_DEMO_SECURE_PORT", "5002"))

    # Report Storage
    REPORTS_DIR = os.path.join(INSTANCE_DIR, "reports")


class ProductionConfig(Config):
    """Hardened configuration profile for multi-user or Internet-facing deployments."""

    ENV_NAME = "production"
    SESSION_COOKIE_SECURE = _parse_bool_env("AEGIS_COOKIE_SECURE", True)
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    HSTS_ENABLED = _parse_bool_env("AEGIS_ENABLE_HSTS", True)
    TRUST_PROXY_COUNT = int(os.environ.get("AEGIS_TRUST_PROXY_COUNT", "1"))

    # In production, block scanning loopback/host services & disable Demo Lab unless opted in
    ALLOW_LOCALHOST_TARGETS = _parse_bool_env("AEGIS_ALLOW_LOCALHOST_TARGETS", False)
    ALLOW_PUBLIC_TARGETS = _parse_bool_env("AEGIS_ALLOW_PUBLIC_TARGETS", True)
    DEMO_LAB_ENABLED = _parse_bool_env("AEGIS_DEMO_LAB_ENABLED", False)


class TestingConfig(Config):
    """Configuration for automated test suite."""

    ENV_NAME = "testing"
    TESTING = True
    SECRET_KEY = "test-secret-key-for-unit-tests-only"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = _build_engine_options(SQLALCHEMY_DATABASE_URI)
    WTF_CSRF_ENABLED = True
    SCAN_RATE_LIMIT_PER_MINUTE = 100
    AUTH_RATE_LIMIT_PER_MINUTE = 100


def load_or_create_dev_secret(instance_dir: str = INSTANCE_DIR) -> str:
    """Return a persistent development SECRET_KEY stored under instance/ with 0600 permissions."""
    secret_path = os.path.join(instance_dir, ".secret_key")
    try:
        if os.path.exists(secret_path):
            with open(secret_path, "r", encoding="utf-8") as fh:
                existing = fh.read().strip()
            if len(existing) >= 32:
                return existing
        generated = secrets.token_hex(32)
        os.makedirs(instance_dir, exist_ok=True)
        fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(generated)
        return generated
    except OSError:
        return secrets.token_hex(32)


def get_config_from_env():
    """Return the active configuration class based on AEGIS_ENV."""
    env = os.environ.get("AEGIS_ENV", "development").strip().lower()
    if env in ("production", "prod"):
        return ProductionConfig
    if env in ("testing", "test"):
        return TestingConfig
    return Config

import logging
import os
import secrets
from pathlib import Path
from urllib.parse import quote_plus

PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parent

logger = logging.getLogger(__name__)

# The router supports up to three physical shards (see shard_config below).
MAX_SHARDS = 3


def _int_env(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _bool_env(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _secret_env(name: str) -> str:
    """Return a secret from the environment, or a random per-process value.

    A random fallback is safer than a well-known default: anyone who knows the
    default could forge tokens. The trade-off is that sessions do not survive a
    restart unless the secret is configured.
    """
    value = os.getenv(name)
    if value:
        return value
    logger.warning("%s is not set; using a random per-process value.", name)
    return secrets.token_urlsafe(48)


class Config:
    # Connection defaults; every shard can override host/port/database below.
    DB_USER = os.getenv("DB_USER", "root")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")
    DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
    DB_PORT = _int_env("DB_PORT", 3306)

    # Shard N lives in database "<SHARD_DB_PREFIX>_shard<N>" unless overridden.
    SHARD_DB_PREFIX = os.getenv("SHARD_DB_PREFIX", "safedocs_demo")

    # Shard 0 is the coordinator shard: it also stores the control-plane tables
    # (identities, sessions, audit log, shard directory) and the common tables.
    SHARD_COUNT = min(max(_int_env("SHARD_COUNT", 3), 1), MAX_SHARDS)
    COORDINATOR_SHARD_INDEX = _int_env("COORDINATOR_SHARD_INDEX", 0)

    SHARD_0_HOST = os.getenv("SHARD_0_HOST", DB_HOST)
    SHARD_0_PORT = _int_env("SHARD_0_PORT", DB_PORT)
    SHARD_0_DB_NAME = os.getenv("SHARD_0_DB_NAME", f"{SHARD_DB_PREFIX}_shard0")

    SHARD_1_HOST = os.getenv("SHARD_1_HOST", DB_HOST)
    SHARD_1_PORT = _int_env("SHARD_1_PORT", DB_PORT)
    SHARD_1_DB_NAME = os.getenv("SHARD_1_DB_NAME", f"{SHARD_DB_PREFIX}_shard1")

    SHARD_2_HOST = os.getenv("SHARD_2_HOST", DB_HOST)
    SHARD_2_PORT = _int_env("SHARD_2_PORT", DB_PORT)
    SHARD_2_DB_NAME = os.getenv("SHARD_2_DB_NAME", f"{SHARD_DB_PREFIX}_shard2")

    SECRET_KEY = _secret_env("FLASK_SECRET_KEY")
    JWT_SECRET = _secret_env("JWT_SECRET")
    JWT_ALGORITHM = "HS256"
    SESSION_TTL_MINUTES = _int_env("SESSION_TTL_MINUTES", 120)
    # Set to true whenever the app is served over HTTPS.
    SESSION_COOKIE_SECURE = _bool_env("SESSION_COOKIE_SECURE", False)

    # Optional bootstrap admin. Only created when a password is configured.
    DEFAULT_ADMIN_USERNAME = os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
    DEFAULT_ADMIN_PASSWORD = os.getenv("DEFAULT_ADMIN_PASSWORD", "")

    AUDIT_LOG_PATH = os.getenv("AUDIT_LOG_PATH", str(PROJECT_ROOT / "logs" / "audit.log"))

    @classmethod
    def shard_index_for_org(cls, organization_id: int) -> int:
        """Shard key routing rule: OrganizationID modulo the shard count."""
        if cls.SHARD_COUNT <= 0:
            return 0
        return int(organization_id) % cls.SHARD_COUNT

    @classmethod
    def shard_config(cls, shard_index: int) -> tuple[str, int, str]:
        if shard_index == 0:
            return cls.SHARD_0_HOST, cls.SHARD_0_PORT, cls.SHARD_0_DB_NAME
        if shard_index == 1:
            return cls.SHARD_1_HOST, cls.SHARD_1_PORT, cls.SHARD_1_DB_NAME
        if shard_index == 2:
            return cls.SHARD_2_HOST, cls.SHARD_2_PORT, cls.SHARD_2_DB_NAME
        raise ValueError(f"Unsupported shard index: {shard_index}")

    @classmethod
    def shard_database_url(cls, shard_index: int) -> str:
        host, port, db_name = cls.shard_config(shard_index)
        quoted_user = quote_plus(cls.DB_USER)
        quoted_password = quote_plus(cls.DB_PASSWORD)
        return f"mysql+pymysql://{quoted_user}:{quoted_password}@{host}:{port}/{db_name}"

    @classmethod
    def coordinator_database_url(cls) -> str:
        return cls.shard_database_url(cls.COORDINATOR_SHARD_INDEX)

    @classmethod
    def database_url(cls) -> str:
        return cls.coordinator_database_url()

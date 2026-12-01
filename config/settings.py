import logging
import os
import secrets
from pathlib import Path
from typing import List
from dotenv import load_dotenv

logger = logging.getLogger(__name__)

# Load .env from project root
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _resolve_secret_key() -> str:
    """Loads SECRET_KEY from environment or persists a local CSPRNG key in .vault_secret.key."""
    env_key = os.getenv("SECRET_KEY", "").strip()
    if env_key and "replace_with" not in env_key:
        return env_key

    key_file = BASE_DIR / ".vault_secret.key"
    try:
        if key_file.exists():
            stored = key_file.read_text(encoding="utf-8").strip()
            if stored:
                return stored
        generated = secrets.token_hex(32)
        key_file.write_text(generated, encoding="utf-8")
        logger.warning("SECRET_KEY not set in environment; generated local key in .vault_secret.key.")
        return generated
    except OSError as exc:
        logger.warning(f"Could not persist .vault_secret.key ({exc}); using ephemeral runtime key.")
        return secrets.token_hex(32)


def _parse_cors_origins() -> List[str]:
    raw = os.getenv("CORS_ORIGINS", "").strip()
    if raw:
        return [origin.strip() for origin in raw.split(",") if origin.strip()]
    port = os.getenv("APP_PORT", "8000").strip() or "8000"
    return [
        f"http://localhost:{port}",
        f"http://127.0.0.1:{port}",
    ]


class Settings:
    # Project metadata
    PROJECT_NAME: str = "VaultDB"
    VERSION: str = "2.0.0"
    DESCRIPTION: str = "Cryptographically Immutable Database Middleware with PostgreSQL & Cryptographic Merkle Ledger"

    # PostgreSQL Configuration (credentials must be supplied via .env / environment)
    POSTGRES_HOST: str = os.getenv("POSTGRES_HOST", "127.0.0.1")
    POSTGRES_PORT: int = int(os.getenv("POSTGRES_PORT", "5432"))
    POSTGRES_DB: str = os.getenv("POSTGRES_DB", "postgres")
    POSTGRES_USER: str = os.getenv("POSTGRES_USER", "vault_user")
    POSTGRES_PASSWORD: str = os.getenv("POSTGRES_PASSWORD", "")
    POSTGRES_ADMIN_USER: str = os.getenv("POSTGRES_ADMIN_USER", "postgres")
    POSTGRES_ADMIN_PASSWORD: str = os.getenv("POSTGRES_ADMIN_PASSWORD", "")
    POSTGRES_POOL_MIN: int = int(os.getenv("POSTGRES_POOL_MIN", "2"))
    POSTGRES_POOL_MAX: int = int(os.getenv("POSTGRES_POOL_MAX", "10"))

    # immudb Configuration
    IMMUDB_HOST: str = os.getenv("IMMUDB_HOST", "127.0.0.1")
    IMMUDB_PORT: int = int(os.getenv("IMMUDB_PORT", "3322"))
    IMMUDB_USER: str = os.getenv("IMMUDB_USER", "immudb")
    IMMUDB_PASSWORD: str = os.getenv("IMMUDB_PASSWORD", "immudb")
    IMMUDB_DATABASE: str = os.getenv("IMMUDB_DATABASE", "defaultdb")

    # Cryptographic Ledger Backend: "merkle" (default, native pure-Python Merkle tree ledger) or "immudb" (optional enterprise daemon)
    STORAGE_BACKEND: str = os.getenv("STORAGE_BACKEND", "merkle").lower()

    # Cryptographic & Security Settings
    SECRET_KEY: str = _resolve_secret_key()
    CORS_ORIGINS: List[str] = _parse_cors_origins()

    # API / Server Configuration
    APP_HOST: str = os.getenv("APP_HOST", "0.0.0.0")
    APP_PORT: int = int(os.getenv("APP_PORT", "8000"))
    DEBUG: bool = os.getenv("DEBUG", "False").lower() in ("true", "1", "yes")

    @property
    def postgres_conninfo(self) -> str:
        return f"host={self.POSTGRES_HOST} port={self.POSTGRES_PORT} dbname={self.POSTGRES_DB} user={self.POSTGRES_USER} password={self.POSTGRES_PASSWORD}"

    @property
    def postgres_admin_conninfo(self) -> str:
        return f"host={self.POSTGRES_HOST} port={self.POSTGRES_PORT} dbname={self.POSTGRES_DB} user={self.POSTGRES_ADMIN_USER} password={self.POSTGRES_ADMIN_PASSWORD}"

    @property
    def immudb_address(self) -> str:
        return f"{self.IMMUDB_HOST}:{self.IMMUDB_PORT}"

settings = Settings()

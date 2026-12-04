"""Application settings loaded from environment variables."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Admin login (backend management only; DNS check is open to everyone)
    admin_user: str = "admin"
    admin_password: str = "admin"

    # JWT
    secret_key: str = "change-me-please"
    token_ttl_minutes: int = 720

    # Debug: when true, full DNS responses are logged to container stdout
    debug: bool = False

    # DNS query behaviour
    dns_timeout: float = 3.0        # seconds per NS server
    dns_retries: int = 1            # UDP retries before TCP fallback / fail

    # Default NS servers used when auto-discovery of domain NS is disabled
    default_ns_servers: str = "8.8.8.8,1.1.1.1,9.9.9.9"

    db_path: str = "/data/dnscheck.db"


settings = Settings()

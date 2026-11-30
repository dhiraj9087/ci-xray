from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Read from environment variables (XRAY_*) or a local .env file."""
    model_config = SettingsConfigDict(env_file=".env", env_prefix="XRAY_", extra="ignore")

    database_url: str = "postgresql+psycopg://xray:xray@127.0.0.1:5432/xray"
    redis_url: str = "redis://127.0.0.1:6379/0"


settings = Settings()
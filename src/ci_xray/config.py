from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Read from environment variables (XRAY_*) or a local .env file."""
    model_config = SettingsConfigDict(env_file=".env", env_prefix="XRAY_", extra="ignore")

    database_url: str = "postgresql+psycopg://xray:xray@127.0.0.1:5432/xray"
    redis_url: str = "redis://127.0.0.1:6379/0"
    # Set to an image name (e.g. ci-xray-scanners:0.1) to run every scanner in a
    # locked-down container. Unset: scanners run directly on this machine (dev only).
    sandbox_image: str | None = None
    # The address people reach the site at; used in share links and link previews.
    public_url: str = "http://localhost:8000"
    # AI fixes. Ollama runs the model locally: no API key, no bill.
    ollama_url: str = "http://127.0.0.1:11434"
    fix_model: str = "qwen2.5-coder:7b"
    # Scratch space for clones. It must be inside your home folder on a Mac,
    # because Colima only shares the home folder with containers.
    work_dir: Path = Path.home() / ".cache" / "ci-xray"


settings = Settings()

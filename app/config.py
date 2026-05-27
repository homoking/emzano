from typing import List
from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    DATABASE_URL: str = "sqlite:///./emzano.db"

    JWT_SECRET: str = Field(..., min_length=8)
    JWT_ALG: str = "HS256"
    JWT_EXPIRE_MIN: int = 1440

    FERNET_KEY: str = Field(..., description="Base64 urlsafe key for Fernet")

    MAX_UPLOAD_MB: int = 8
    ALLOWED_CONTRACT_MIME: List[str] = ["application/pdf"]

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings

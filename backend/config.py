from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "ScamShield AI"
    app_version: str = "1.0.0"
    environment: str = "development"
    database_url: str
    jwt_secret_key: str | None = None
    access_token_expire_minutes: int = 60

    allowed_origins: str = (
        "http://127.0.0.1:5500,"
        "http://localhost:5500,"
        "http://127.0.0.1:5501,"
        "http://localhost:5501"
    )
    rate_limit: str = "30/minute"
    max_request_size: int = 32768

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def cors_origins(self):
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]


settings = Settings()

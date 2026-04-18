from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FB_CONTROL_", env_file=".env")

    host: str = "0.0.0.0"
    port: int = 8080
    rules_path: str = "/etc/fluentbit/rules.json"

    otlp_endpoint: str = "http://localhost:4317"
    service_name: str = "fluentbit-control"

    agent_ttl_seconds: int = 90


settings = Settings()

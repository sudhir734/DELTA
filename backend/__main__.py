import uvicorn

from backend.app import create_app
from bot.config import Settings


def main() -> None:
    settings = Settings.from_env(require_telegram_token=False)
    app = create_app(settings)
    uvicorn.run(
        app,
        host=settings.api_host,
        port=settings.api_port,
        log_level="info",
    )


if __name__ == "__main__":
    main()

"""
FastAPI Application Configuration and Lifecycle
"""

from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse

from config.settings import settings
from src.vault_db.api.dependencies import get_engine, set_engine, close_engine
from src.vault_db.api.routes import api_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: initialize engine
    engine = get_engine()
    set_engine(engine)
    yield
    # Shutdown: clean up connection pools and sessions
    close_engine()


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.PROJECT_NAME,
        version=settings.VERSION,
        description=settings.DESCRIPTION,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    # CORS configuration (explicitly restricted to configured local/trusted origins)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )

    # Include modular API router
    app.include_router(api_router)

    # Static files and root UI
    base_dir = Path(__file__).resolve().parent.parent.parent.parent
    static_dir = base_dir / "static"
    templates_dir = base_dir / "templates"

    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", include_in_schema=False)
    @app.get("/index.html", include_in_schema=False)
    async def serve_ui():
        index_file = templates_dir / "index.html"
        if not index_file.exists():
            index_file = base_dir / "index.html"
        if not index_file.exists():
            index_file = static_dir / "index.html"
        if index_file.exists():
            return HTMLResponse(content=index_file.read_text(encoding="utf-8"), media_type="text/html")
        return HTMLResponse("<h1>VaultDB Workstation UI</h1>", media_type="text/html")

    return app


app = create_app()

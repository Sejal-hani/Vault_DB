"""
VaultDB Application Server
Entrypoint to serve the FastAPI web API and Dashboard UI.
"""

import argparse
import uvicorn
from config.settings import settings
from src.vault_db.api.app import app

def main():
    parser = argparse.ArgumentParser(description="VaultDB Application Server")
    parser.add_argument("--port", "-p", type=int, default=None, help="Port to run the web server on")
    parser.add_argument("--host", "-H", type=str, default=None, help="Host to bind to")
    args, _ = parser.parse_known_args()

    port = args.port or settings.APP_PORT
    host = args.host or settings.APP_HOST

    print("=" * 65)
    print(f" VaultDB Dashboard running at http://localhost:{port}")
    print("=" * 65)

    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="info"
    )

if __name__ == "__main__":
    main()

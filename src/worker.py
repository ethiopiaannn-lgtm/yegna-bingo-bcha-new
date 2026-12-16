"""Cloudflare Python Worker entrypoint for the Yegna Bingo Flask app."""

import asyncio
import os
import sys
from pathlib import Path
from urllib.parse import quote

from workers import WorkerEntrypoint, wsgi

# Make the src directory available so this entrypoint imports src/bingo_site.py.
APP_DIR = str(Path(__file__).resolve().parent)
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

# Set this before importing Flask so startup does not create local database files.
os.environ["CLOUDFLARE_WORKERS"] = "1"
from bingo_site import app  # noqa: E402

# Serialize synchronous pg8000 database operations within this isolate.
_request_lock = None


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        hd = self.env.HYPERDRIVE
        user = quote(str(hd.user), safe="")
        password = quote(str(hd.password), safe="")
        database = quote(str(hd.database), safe="")
        os.environ["DATABASE_URL"] = (
            f"postgresql://{user}:{password}@{hd.host}:{hd.port}/{database}?sslmode=disable"
        )
        os.environ["CLOUDFLARE_WORKERS"] = "1"
        os.environ["BINGO_HTTPS"] = "1"

        keys = (
            "BINGO_SECRET",
            "BINGO_ADMIN_SETUP_TOKEN",
            "BINGO_ADMIN_PHONE",
            "TELEGRAM_BOT_TOKEN",
            "TELEGRAM_BOT_USERNAME",
            "TELEGRAM_WEBAPP_URL",
            "TELEGRAM_WEBHOOK_URL",
            "TELEGRAM_WEBHOOK_SECRET",
            "SMSETHIOPIA_API_KEY",
        )
        for key in keys:
            value = getattr(self.env, key, None)
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = str(value)

        secret = os.environ.get("BINGO_SECRET", "").strip()
        if len(secret) < 32:
            raise RuntimeError(
                "BINGO_SECRET must be configured as a secret of at least 32 characters."
            )
        if not os.environ.get("BINGO_ADMIN_PHONE", "").strip():
            raise RuntimeError("Missing BINGO_ADMIN_PHONE.")
        if not os.environ.get("BINGO_ADMIN_SETUP_TOKEN", "").strip():
            raise RuntimeError("Missing BINGO_ADMIN_SETUP_TOKEN.")

        app.secret_key = secret
        # Create the lock on the first live request, not at module import.
        # Cloudflare snapshots module globals during deployment validation.
        global _request_lock
        if _request_lock is None:
            _request_lock = asyncio.Lock()
        async with _request_lock:
            return await wsgi.fetch(app, request, self.env)

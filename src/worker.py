
"""Cloudflare Python Worker entrypoint for Yegna Bingo."""

import asyncio
import os
import sys
from pathlib import Path
from urllib.parse import quote

from workers import WorkerEntrypoint, wsgi

APP_DIR = str(Path(__file__).resolve().parent)
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

os.environ["CLOUDFLARE_WORKERS"] = "1"

_request_lock = None
_app = None


class Default(WorkerEntrypoint):

    async def fetch(self, request):
        global _request_lock, _app

        hd = self.env.HYPERDRIVE

        user = quote(str(hd.user), safe="")
        password = quote(str(hd.password), safe="")
        database = quote(str(hd.database), safe="")

        os.environ["DATABASE_URL"] = (
            f"postgresql://{user}:{password}"
            f"@{hd.host}:{hd.port}/{database}?sslmode=disable"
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
                "BINGO_SECRET must contain at least 32 characters."
            )

        if not os.environ.get("BINGO_ADMIN_PHONE", "").strip():
            raise RuntimeError("Missing BINGO_ADMIN_PHONE.")

        if not os.environ.get("BINGO_ADMIN_SETUP_TOKEN", "").strip():
            raise RuntimeError("Missing BINGO_ADMIN_SETUP_TOKEN.")

        # Import the application lazily.
        if _app is None:
            from bingo_site import app
            _app = app
            _app.secret_key = secret

        if _request_lock is None:
            _request_lock = asyncio.Lock()

        async with _request_lock:
            return await wsgi.fetch(_app, request, self.env)

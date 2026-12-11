"""Cloudflare Python Worker entrypoint for the Yegna Bingo Flask app.

The Flask app is imported at module load so Cloudflare can include it in the
Worker startup snapshot instead of paying the import cost on a live request.
"""

import asyncio
import os
from urllib.parse import quote

from workers import WorkerEntrypoint, wsgi

# This flag must be set before importing the Flask module: its initialization
# path must not try to create persistent files in the Worker filesystem.
os.environ["CLOUDFLARE_WORKERS"] = "1"
from bingo_site import app  # noqa: E402

# The PostgreSQL DB-API driver is synchronous. Serialize database work in
# this Python Worker isolate to avoid concurrent socket use.
_request_lock = asyncio.Lock()


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        # All environment values are the same for every request in this Worker
        # deployment. Populate them before Flask opens the session or handles
        # the request.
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
            raise RuntimeError("BINGO_SECRET must be configured as a secret of at least 32 characters.")
        if not os.environ.get("BINGO_ADMIN_PHONE", "").strip():
            raise RuntimeError("Missing BINGO_ADMIN_PHONE.")
        if not os.environ.get("BINGO_ADMIN_SETUP_TOKEN", "").strip():
            raise RuntimeError("Missing BINGO_ADMIN_SETUP_TOKEN.")

        # Flask reads its signing key before before_request hooks run.
        app.secret_key = secret
        async with _request_lock:
            return await wsgi.fetch(app, request, self.env)

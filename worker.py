"""Cloudflare Python Worker entrypoint for Yegna Bingo."""

import asyncio
import importlib.machinery
import os
import sys
import types
from pathlib import Path
from urllib.parse import quote

from workers import WorkerEntrypoint, wsgi

APP_DIR = str(Path(__file__).resolve().parent)
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

os.environ["CLOUDFLARE_WORKERS"] = "1"

_request_lock = None
_app = None


def _skip_expensive_werkzeug_package_initializer():
    """Skip Werkzeug's heavy package initializer but expose Flask's API.

    Werkzeug's normal __init__ imports its optional testing stack, which is
    expensive in the Cloudflare Pyodide runtime. Flask's CLI module still
    expects the public ``werkzeug.run_simple`` symbol, so load only the
    serving submodule and expose that symbol on the lightweight package.
    """
    if "werkzeug" in sys.modules:
        return

    for entry in sys.path:
        package_dir = Path(entry) / "werkzeug"
        if not (package_dir / "local.py").is_file():
            continue

        package = types.ModuleType("werkzeug")
        package.__file__ = str(package_dir / "__init__.py")
        package.__package__ = "werkzeug"
        package.__path__ = [str(package_dir)]
        package.__version__ = "3.1.9"
        spec = importlib.machinery.ModuleSpec(
            "werkzeug", loader=None, is_package=True
        )
        spec.submodule_search_locations = [str(package_dir)]
        package.__spec__ = spec
        sys.modules["werkzeug"] = package

        # Flask 3.1 imports this symbol from the Werkzeug package in
        # flask.cli. Loading werkzeug.serving directly avoids werkzeug.test.
        import importlib
        serving = importlib.import_module("werkzeug.serving")
        package.run_simple = serving.run_simple
        return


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

        # Avoid importing Werkzeug's optional testing stack on cold requests.
        _skip_expensive_werkzeug_package_initializer()

        # Import the application lazily and cache it for this isolate.
        if _app is None:
            from bingo_site import app
            _app = app
            _app.secret_key = secret

        if _request_lock is None:
            _request_lock = asyncio.Lock()

        async with _request_lock:
            return await wsgi.fetch(_app, request, self.env)

# Yegna Bingo — Cloudflare Workers + Neon PostgreSQL

This repository contains the Yegna Bingo Flask application prepared for Cloudflare Python Workers, Cloudflare Hyperdrive, and a fresh Neon PostgreSQL database.

## Preserved application behavior

The existing Flask pages, styling, banner assets, player login/registration, Telegram contact linking and Mini App routes, wallet/deposit/withdrawal flows, admin receipt review, and Bingo room logic are retained. Bingo uses the existing five independent stake rooms (5, 10, 25, 50, and 100 ETB), a 500-cartela pool per room, tap-to-select/tap-again-to-cancel with a full refund, and a 2-second number-call interval.

No player records or database contents are included in this repository. The new Neon database starts empty. The first successful application request creates the required PostgreSQL tables and indexes.

## Architecture

- Cloudflare Python Worker runs the existing Flask app using Cloudflare's WSGI adapter.
- Cloudflare Hyperdrive connects the Worker to Neon PostgreSQL.
- Neon stores player accounts, balances, transactions, Bingo state, and uploaded payment receipt bytes.
- Static banner images remain in `src/static/banners/`.

The Worker imports Flask at module startup for Cloudflare's startup snapshot, then injects Hyperdrive credentials and Cloudflare secrets before dispatching requests. The owner setup token and phone are read at request time so Cloudflare secrets are not accidentally captured as empty values during module import.

## Create the GitHub repository

Create a new empty GitHub repository named `yegna-bingo-cloudflare` (or another name you prefer). Upload the **contents** of this project folder to the repository root, not the ZIP file itself. Do not commit `.env`, `.dev.vars`, database connection strings, Telegram bot tokens, or other secrets.

## Cloudflare configuration

1. Create a Hyperdrive configuration using the Neon PostgreSQL connection string for your new `production` branch and `neondb` database.
2. Copy the Hyperdrive configuration ID into `wrangler.jsonc`, replacing `REPLACE_WITH_NEW_HYPERDRIVE_CONFIG_ID`. Keep the binding name `HYPERDRIVE` unchanged.
3. In the Worker's Variables and Secrets settings, add:

Required secrets:
- `BINGO_SECRET` — a unique random secret of at least 32 characters.
- `BINGO_ADMIN_SETUP_TOKEN` — a separate long one-time setup token.

Required variable:
- `BINGO_ADMIN_PHONE` — the owner's phone number, preferably in `+251...` format.

Telegram settings (add after the first web deployment is healthy):
- `TELEGRAM_BOT_TOKEN` — secret; use the token for the new BotFather bot.
- `TELEGRAM_BOT_USERNAME` — variable; `Yegnabingoa_bot` (without `@`).
- `TELEGRAM_WEBAPP_URL` — variable; `https://YOUR-WORKER.workers.dev/telegram/app`.
- `TELEGRAM_WEBHOOK_SECRET` — secret; use a long random value.

Do not put any secret in GitHub, this README, or chat. Do not set `TELEGRAM_WEBHOOK_URL` initially; the app derives `/telegram/webhook` from `TELEGRAM_WEBAPP_URL`.

## Install and test locally

Requirements: Node.js, `uv`, and a PostgreSQL connection for local testing.

```bash
uv sync
uv run pywrangler dev
```

Local development needs `DATABASE_URL`, `BINGO_SECRET`, `BINGO_ADMIN_SETUP_TOKEN`, and `BINGO_ADMIN_PHONE` in your local environment. Never commit those values.

## Deploy

After replacing the Hyperdrive ID and adding Cloudflare secrets/variables:

```bash
uv run pywrangler deploy
```

Open the returned `workers.dev` URL. The first successful request initializes the schema. Then open `/admin-setup` and create the first admin login using the configured phone and setup token. Sign in at `/admin/login`.

Only configure Telegram after the site and database have passed the initial checks. Set `TELEGRAM_WEBAPP_URL` to the actual deployed `/telegram/app` URL, then verify the webhook and Mini App.

## Important production checks

Before accepting real deposits or withdrawals, test registration, login, balance display, deposit receipt submission, admin receipt viewing, deposit approval/rejection, withdrawal request/rejection/payment, cartela reservation/cancellation/refund, independent stake rooms, number calling, Bingo claims, and prize credits. Use test accounts and test amounts only until every financial flow has been verified.

## Notes

- This is a fresh database deployment. It does not migrate any old player or wallet data.
- Do not delete old hosting or old database resources until the new deployment is fully tested.
- This repository does not contain live credentials.

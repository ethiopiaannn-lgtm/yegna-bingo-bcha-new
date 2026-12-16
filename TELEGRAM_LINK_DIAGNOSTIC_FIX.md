# Telegram contact-link diagnostic correction

This update corrects the diagnostic logger in both `src/bingo_site.py` and the root `bingo_site.py`. The prior logger called `traceback.format_exc()` inside a helper; in the deployed Python Worker it produced an empty traceback entry. The helper now receives the caught exception explicitly and formats its traceback from `exc.__traceback__`, while redacting configured secrets and the shared phone number. The message sent to Telegram remains generic.

## Android / GitHub update

For the Cloudflare deployment configured by `wrangler.jsonc` (`main: src/worker.py`), update only `src/bingo_site.py` in the GitHub repository. Open `src/bingo_site.py`, tap Edit, replace its contents with this ZIP's `src/bingo_site.py`, then tap **Commit changes**. Cloudflare should deploy from `main` if automatic deployment is enabled.

The root `bingo_site.py` is also updated in this ZIP for consistency, but it is not the file imported by the configured Worker. No database schema, migration, player data, balance, transaction, game, or wallet logic is changed.

## What this does and does not prove

This is a logging correction, not yet a confirmed account-linking fix. After deployment, test contact sharing once and inspect the error log. It should now include exception type, sanitized message, and traceback. Do not share secrets or full database URLs in screenshots. Live Neon and Telegram operations still require testing against the user's services.

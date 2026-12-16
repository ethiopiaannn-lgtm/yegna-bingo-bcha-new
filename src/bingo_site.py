#!/usr/bin/env python3
"""
Yegna Bingo targeted Cloudflare startup fix.

Run this from the extracted project folder:
    python apply_fix.py

It removes Telegram webhook registration from Flask's per-isolate
before_request initialization hook. It does not change the game, routes,
database schema, registration, wallet, or UI.
"""
from pathlib import Path
import re
import sys

candidates = [
    Path("src/bingo_site.py"),
    Path("bingo_site.py"),
]
target = next((p for p in candidates if p.is_file()), None)

if target is None:
    print("ERROR: Could not find src/bingo_site.py or bingo_site.py.")
    print("Extract this ZIP into your existing project folder, then run it there.")
    sys.exit(1)

source = target.read_text(encoding="utf-8")

pattern = re.compile(
    r"(@app\.before_request\s*\ndef initialize_runtime_once\(\):\n"
    r"\s+global _runtime_initialized\n"
    r"\s+if not _runtime_initialized:\n"
    r"\s+setup\(\)\n"
    r")\s+register_telegram_webhook\(\)\n"
    r"(\s+_runtime_initialized = True)",
    re.MULTILINE,
)

updated, count = pattern.subn(r"\1\2", source, count=1)

if count != 1:
    print("ERROR: Expected startup hook was not found exactly as expected.")
    print("No file was changed. Check that this is the matching project version.")
    sys.exit(2)

backup = target.with_suffix(target.suffix + ".before-crash-fix.bak")
if not backup.exists():
    backup.write_text(source, encoding="utf-8")

target.write_text(updated, encoding="utf-8")
print(f"SUCCESS: Updated {target}")
print(f"Backup saved as {backup}")
print("Only the startup webhook call was removed from before_request.")
print("The local __main__ webhook registration remains unchanged.")

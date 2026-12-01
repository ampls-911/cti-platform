"""One-time interactive Telegram login. Run it in a terminal:
    docker compose run --rm collectors python telegram_login.py
Telegram sends a code to the account's app (or by SMS); type it when asked.
If two-step verification is enabled, the password is asked too. Nothing is printed
except the account's display name, to confirm the login worked.
"""
from telethon.sync import TelegramClient

from telegram_collector import SESSION, credentials

api_id, api_hash = credentials()
if not api_id:
    raise SystemExit("Set TELEGRAM_API_ID and TELEGRAM_API_HASH in .env first")
with TelegramClient(SESSION, api_id, api_hash) as client:   # asks for the phone number and code
    me = client.get_me()
    print(f"Logged in as {me.first_name}. The session is saved; the collector can now run.")

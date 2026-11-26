"""Configure and run the bot with one or both transports."""

from __future__ import annotations

import argparse
import logging
import os
import signal
from importlib.util import find_spec
from pathlib import Path
from threading import Event, Thread

from .checker import RelayChecker
from .commands import Router
from .crypto import license_signing_secret, load_master_secret
from .feishu import FeishuClient, make_server
from .scheduler import Watchdog
from .storage import Store
from .telegram import TelegramClient


def _setting(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _number(name: str, default: int, minimum: int, maximum: int) -> int:
    value = _setting(name, str(default))
    if value.isascii() and value.isdecimal() and len(value) <= 10 and minimum <= int(value) <= maximum:
        return int(value)
    raise ValueError(f"{name} must be an integer from {minimum} to {maximum}.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run inferdiff-bot using environment configuration.")
    parser.parse_args()
    telegram_token = _setting("TELEGRAM_BOT_TOKEN")
    feishu_token = _setting("FEISHU_VERIFICATION_TOKEN")
    feishu_app_id = _setting("FEISHU_APP_ID")
    feishu_app_secret = _setting("FEISHU_APP_SECRET")
    if not telegram_token and not feishu_token:
        parser.error("Set TELEGRAM_BOT_TOKEN or configure the Feishu app and FEISHU_VERIFICATION_TOKEN.")
    if any((feishu_token, feishu_app_id, feishu_app_secret)) and not all((feishu_token, feishu_app_id, feishu_app_secret)):
        parser.error("Set FEISHU_APP_ID, FEISHU_APP_SECRET and FEISHU_VERIFICATION_TOKEN together.")
    if find_spec("inferdiff") is None:
        parser.error("Install inferdiff>=0.1.1 or add an inferdiff source tree to PYTHONPATH.")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    os.umask(0o077)
    data_dir = Path(_setting("INFERDIFF_DATA_DIR", "data"))
    try:
        cooldown = _number("WATCHDOG_COOLDOWN_SECONDS", 1800, 0, 7 * 86400)
        port = _number("FEISHU_PORT", 8080, 1, 65535) if feishu_token else 8080
        master_secret = load_master_secret(data_dir / "app.secret")
        signing_secret = license_signing_secret(master_secret)
        store = Store(data_dir / "bot.sqlite3", master_secret)
        checker = RelayChecker(allow_private=_setting("ALLOW_PRIVATE_URLS") == "1")
        router = Router(store, checker, signing_secret)
        telegram = TelegramClient(
            telegram_token, _setting("TELEGRAM_API_BASE", "https://api.telegram.org"),
            bot_username=_setting("TELEGRAM_BOT_USERNAME") or None,
        ) if telegram_token else None
        feishu = FeishuClient(
            feishu_app_id, feishu_app_secret,
            api_base=_setting("FEISHU_API_BASE", "https://open.feishu.cn"),
            webhook_url=_setting("FEISHU_WEBHOOK_URL"),
            webhook_chat_id=_setting("FEISHU_WEBHOOK_CHAT_ID"),
            webhook_secret=_setting("FEISHU_WEBHOOK_SECRET"),
        ) if feishu_token else None
        server = make_server(_setting("FEISHU_HOST", "127.0.0.1"), port,
                             feishu_token, router.dispatch, feishu) if feishu else None
    except (ValueError, OSError) as error:
        parser.error(str(error))

    def send(owner: str, text: str) -> None:
        if owner.startswith("telegram:") and telegram is not None:
            telegram.send(owner, text)
        elif owner.startswith("feishu:") and feishu is not None:
            feishu.send(owner, text)
        else:
            raise RuntimeError("Owner transport unavailable")

    stop = Event()

    def stop_handler(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, stop_handler)
    watchdog = Watchdog(store, checker, send, cooldown_seconds=cooldown)
    threads = [Thread(target=watchdog.run, args=(stop,), name="watchdog", daemon=True)]
    if telegram:
        threads.append(Thread(target=telegram.run, args=(router.dispatch, stop), name="telegram", daemon=True))
    if server:
        threads.append(Thread(target=server.serve_forever, name="feishu", daemon=True))
    for thread in threads:
        thread.start()
    try:
        while not stop.wait(1):
            for thread in threads:
                if not thread.is_alive():
                    raise SystemExit(f"{thread.name} service stopped unexpectedly.")
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        if server:
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=2)


if __name__ == "__main__":
    main()

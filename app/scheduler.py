"""Poll due monitors and deliver queued Watchdog alerts to their owners."""

from __future__ import annotations

import logging
import sqlite3
import time
from collections.abc import Callable
from threading import Event

from .checker import FAILED_CHECK, CheckResult
from .commands import localized
from .storage import Alert, Store


logger = logging.getLogger(__name__)


def format_alert(alert: Alert, lang: str) -> str:
    label = f"{alert.label} (#{alert.monitor_id})"
    if alert.action == "RECOVERED":
        return localized(lang, f"✅ RECOVERED · {label} · Grade {alert.grade}",
                         f"✅ RECOVERED 已恢复 · {label} · 评级 {alert.grade}")
    return localized(lang, f"🚨 FAIL · {label} · Grade {alert.grade} · {alert.p0_count} P0",
                     f"🚨 FAIL 检测失败 · {label} · 评级 {alert.grade} · {alert.p0_count} 项 P0")


class Watchdog:
    def __init__(self, store: Store, check: Callable[[str, str, str], CheckResult],
                 send: Callable[[str, str], None], *, clock: Callable[[], float] = time.time,
                 cooldown_seconds: int = 1800):
        self.store = store
        self.check = check
        self.send = send
        self.clock = clock
        self.cooldown_seconds = cooldown_seconds

    def run_once(self) -> int:
        self._deliver()
        due = self.store.claim_due(self.clock())
        for monitor in due:
            try:
                key = self.store.read_key(monitor)
                try:
                    result = self.check(monitor.url, monitor.model, key)
                finally:
                    del key
            except ValueError:
                result = FAILED_CHECK
            self.store.record_run(monitor, result, self.clock(), self.cooldown_seconds)
        if due:
            self._deliver()
        return len(due)

    def _deliver(self) -> None:
        # Bound each drain so a backlog cannot starve the next check.
        for _ in range(20):
            alert = self.store.claim_alert(self.clock())
            if alert is None:
                return
            delivered = False
            try:
                self.send(alert.owner, format_alert(alert, self.store.get_lang(alert.owner)))
                delivered = True
            except Exception:
                logger.warning("Watchdog alert delivery failed. Will retry.")
            self.store.ack_alert(alert, self.clock(), delivered)

    def run(self, stop: Event, *, poll_seconds: float = 5) -> None:
        while not stop.is_set():
            try:
                if self.run_once():
                    continue
            except sqlite3.Error:
                logger.warning("Watchdog storage unavailable. Will retry.")
            stop.wait(poll_seconds)

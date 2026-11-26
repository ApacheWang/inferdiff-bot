"""Watchdog summary and shared credential redaction tests."""

import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote

from app.checker import CheckResult
from app.storage import Store


class RedactionTests(unittest.TestCase):
    def test_masks_credentials_and_preserves_json(self):
        from app.privacy import redact_secrets

        text = ('x-api-key: short\nAuthorization: Basic cHJpdmF0ZQ==\n'
                '密钥Bearer opaque-token#suffix\n密钥sk-demo-secret%more\n'
                'x-api-key: "unterminated-secret')
        redacted = redact_secrets(text)
        for credential in ('short', 'cHJpdmF0ZQ==', 'opaque-token', 'suffix', 'sk-demo-secret', 'more',
                           'unterminated-secret'):
            self.assertNotIn(credential, redacted)
        self.assertEqual(len(redacted.splitlines()), 5)
        self.assertEqual(redacted, redact_secrets(redacted))

        data = {'x-api-key': 'space separated', 'arguments': '{"x-goog-api-key":"inner-value"}'}
        redacted = json.loads(redact_secrets(json.dumps(data)))
        self.assertEqual(redacted['x-api-key'], '[redacted]')
        self.assertEqual(json.loads(redacted['arguments']), {'x-goog-api-key': '[redacted]'})


class WatchSummaryTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / 'bot.sqlite3'
        self.store = Store(self.db, b'watch summary testing secret')
        self.owner = 'telegram:10'
        self.now = 1_700_000_000
        self.expiry = self.now + 3600
        self.store.activate(self.owner, self.expiry)

    def add_monitor(self, label, owner=None, key='test-only-credential'):
        return self.store.add_monitor(
            owner or self.owner, label, 'https://relay.example/v1', 'test-model', key, 1, self.now,
        )

    def test_summary_uses_owned_runs_and_includes_pending_watches(self):
        started = self.add_monitor('edge')
        passed = CheckResult('A+', ('PASS',))
        failed = CheckResult('F', ('FAIL',), 1)
        for offset, result in enumerate((failed, passed, passed, failed, failed)):
            now = self.now + offset * 60
            monitor = self.store.claim_due(now)[0] if offset else started
            self.store.record_run(monitor, result, now, 0, initial=offset == 0)
        pending = self.add_monitor('pending')
        other = 'feishu:10'
        self.store.activate(other, self.expiry)
        self.add_monitor('other tenant', other)

        summary = self.store.watch_summary(self.owner)
        self.assertEqual(summary.expiry, self.expiry)
        latest, waiting = summary.monitors
        self.assertEqual((latest.id, latest.label), (started.id, 'edge'))
        self.assertEqual((latest.last_grade, latest.last_status), ('F', 'FAIL'))
        self.assertEqual(latest.last_checked_at, self.now + 240)
        self.assertEqual(latest.consecutive_failures, 2)
        self.assertEqual(latest.uptime_pct, 40)
        self.assertEqual((waiting.id, waiting.label), (pending.id, 'pending'))
        self.assertIsNone(waiting.last_checked_at)
        self.assertIsNone(waiting.last_grade)
        self.assertIsNone(waiting.last_status)
        self.assertIsNone(waiting.uptime_pct)
        self.assertEqual(waiting.consecutive_failures, 0)
        self.assertEqual(self.store.watch_summary('telegram:11').monitors, ())
        self.assertIsNone(self.store.watch_summary('telegram:11').expiry)

    def test_legacy_label_masks_exact_encoded_keys_and_marked_credentials(self):
        key = 'legacy%opaque/credential'
        monitor = self.add_monitor('legacy', key=key)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute('UPDATE monitors SET label = ? WHERE id = ?', (
                f'edge\n{key} {quote(key, safe="")} \u202eBearer session-opaque '
                'x-api-key: header-key sk-other-secret', monitor.id,
            ))

        latest, = self.store.watch_summary(self.owner).monitors
        for value in (key, quote(key, safe=''), 'session-opaque', 'header-key', 'sk-other-secret', '\n', '\u202e'):
            self.assertNotIn(value, latest.label)
        self.assertTrue(latest.label.startswith('edge '))

    def test_unreadable_key_hides_legacy_label(self):
        monitor = self.add_monitor('legacy')
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute('UPDATE monitors SET label = ?, api_key = ? WHERE id = ?', (
                'unexpected-legacy-credential', 'invalid ciphertext', monitor.id,
            ))

        latest, = self.store.watch_summary(self.owner).monitors
        self.assertEqual(latest.label, '[redacted]')

    def test_store_rejects_credentials_in_new_monitor_metadata(self):
        self.add_monitor('existing', key='another-opaque-key')
        for label in ('edge x-api-key: short-token', 'edge another-opaque-key', 'edge sk%2Dexample-key',
                      'edge test%2Donly%2Dcredential'):
            with self.subTest(label=label), self.assertRaises(ValueError):
                self.add_monitor(label)
        self.assertEqual(len(self.store.list_monitors(self.owner)), 1)

    def test_legacy_labels_mask_other_owned_keys_in_summary_and_alert(self):
        key = 'second-opaque-key'
        monitor = self.add_monitor('edge')
        self.add_monitor('secondary', key=key)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute('UPDATE monitors SET label = ? WHERE id = ?', (f'edge {key}', monitor.id))
        self.store.record_run(monitor, CheckResult('F', ('FAIL',), 1), self.now, 0)

        latest, _ = self.store.watch_summary(self.owner).monitors
        self.assertEqual(latest.label, 'edge [redacted]')
        alert = self.store.claim_alert(self.now)
        self.assertEqual(alert.label, latest.label)

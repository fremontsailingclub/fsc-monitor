#!/usr/bin/env python3
"""Unit tests for monitor.py (uses stdlib unittest and a local HTTP server)."""

from __future__ import annotations

import datetime as dt
import http.server
import io
import socketserver
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import monitor


class _Handler(http.server.BaseHTTPRequestHandler):
    status = 200
    body = b"<html><head><title>Fremont Sailing Club - Home</title></head><body>Welcome</body></html>"

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(self.status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass


class MonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.server = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        _Handler.status = 200
        _Handler.body = b"<html><head><title>Fremont Sailing Club - Home</title></head><body>Welcome</body></html>"
        self.cfg = {
            "url": f"http://127.0.0.1:{self.port}/",
            "timeout_seconds": 5,
            "retries": 1,
            "retry_delay_seconds": 0,
            "expected_status": 200,
            "expected_text": "Fremont Sailing Club",
            "ssl_warn_days": 14,
            "user_agent": "fsc-monitor-test/1.0",
            "db_path": str(self.tmp_path / "monitor.db"),
            "log_path": str(self.tmp_path / "monitor.log"),
            "notify": True,
            "notify_on_ssl_warning": True,
            "ssl_warn_cooldown_hours": 24,
        }

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def test_format_duration(self) -> None:
        self.assertEqual(monitor.format_duration(0), "0s")
        self.assertEqual(monitor.format_duration(65), "1m 5s")
        self.assertEqual(monitor.format_duration(3661), "1h 1m 1s")
        self.assertEqual(monitor.format_duration(90061), "1d 1h 1m 1s")

    @mock.patch("monitor.send_notification", return_value=True)
    def test_transitions_and_notifications(self, mock_notify: mock.Mock) -> None:
        conn = monitor.init_db(Path(self.cfg["db_path"]))
        try:
            # Initial UP should not notify
            up1 = monitor.run_check(self.cfg)
            self.assertTrue(up1.is_up)
            self.assertTrue(up1.content_ok)
            self.assertEqual(up1.page_title, "Fremont Sailing Club - Home")
            monitor.persist_and_notify(conn, self.cfg, up1)
            mock_notify.assert_not_called()

            # Repeated UP should not notify
            up2 = monitor.run_check(self.cfg)
            monitor.persist_and_notify(conn, self.cfg, up2)
            mock_notify.assert_not_called()

            # Transition UP -> DOWN notifies critically
            _Handler.status = 503
            down1 = monitor.run_check(self.cfg)
            self.assertFalse(down1.is_up)
            self.assertEqual(down1.http_status, 503)
            self.assertEqual(down1.attempts, 2)
            monitor.persist_and_notify(conn, self.cfg, down1)
            self.assertEqual(mock_notify.call_count, 1)
            self.assertIn("DOWN", mock_notify.call_args.args[0])
            self.assertEqual(mock_notify.call_args.kwargs["urgency"], "critical")

            # Repeated DOWN should not re-notify
            down2 = monitor.run_check(self.cfg)
            monitor.persist_and_notify(conn, self.cfg, down2)
            self.assertEqual(mock_notify.call_count, 1)
            self.assertEqual(monitor.get_state(conn, "consecutive_failures"), "2")

            # Content mismatch with HTTP 200 is treated as DOWN
            _Handler.status = 200
            _Handler.body = b"<html><head><title>Maintenance</title></head><body>Down</body></html>"
            bad_content = monitor.run_check(self.cfg)
            self.assertFalse(bad_content.is_up)
            self.assertFalse(bad_content.content_ok)
            self.assertEqual(bad_content.http_status, 200)
            self.assertIn("not found", bad_content.error or "")

            # Transition DOWN -> UP notifies recovery
            _Handler.body = b"<html><head><title>Fremont Sailing Club - Home</title></head><body>Welcome</body></html>"
            up3 = monitor.run_check(self.cfg)
            self.assertTrue(up3.is_up)
            monitor.persist_and_notify(conn, self.cfg, up3)
            self.assertEqual(mock_notify.call_count, 2)
            self.assertIn("RECOVERED", mock_notify.call_args.args[0])
            self.assertEqual(monitor.get_state(conn, "consecutive_failures"), "0")
        finally:
            conn.close()

    @mock.patch("monitor.send_notification", return_value=True)
    def test_ssl_warning_cooldown(self, mock_notify: mock.Mock) -> None:
        conn = monitor.init_db(Path(self.cfg["db_path"]))
        try:
            now = monitor.utc_now()
            first = monitor.CheckResult(
                timestamp_utc=monitor.iso_utc(now),
                url="https://example.com/",
                is_up=True,
                http_status=200,
                latency_ms=120.0,
                content_ok=True,
                content_size=100,
                page_title="Example",
                ssl_expires_at=monitor.iso_utc(now + dt.timedelta(days=5)),
                ssl_days_remaining=5,
                error=None,
                attempts=1,
            )
            monitor.persist_and_notify(conn, self.cfg, first)
            self.assertEqual(mock_notify.call_count, 1)
            self.assertIn("SSL Warning", mock_notify.call_args.args[0])

            # 1 hour later: still inside 24h cooldown
            second = monitor.CheckResult(**{**first.__dict__, "timestamp_utc": monitor.iso_utc(now + dt.timedelta(hours=1))})
            monitor.persist_and_notify(conn, self.cfg, second)
            self.assertEqual(mock_notify.call_count, 1)

            # 25 hours later: cooldown elapsed, notifies again
            third = monitor.CheckResult(**{**first.__dict__, "timestamp_utc": monitor.iso_utc(now + dt.timedelta(hours=25))})
            monitor.persist_and_notify(conn, self.cfg, third)
            self.assertEqual(mock_notify.call_count, 2)
        finally:
            conn.close()

    def test_cli_status_and_history(self) -> None:
        self.cfg["notify"] = False
        rc = monitor.cmd_check(self.cfg, exit_status=True)
        self.assertEqual(rc, 0)
        buf = io.StringIO()
        with redirect_stdout(buf):
            monitor.cmd_status(self.cfg)
        out = buf.getvalue()
        self.assertIn("UP", out)
        self.assertIn("100.00%", out)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            monitor.cmd_history(self.cfg, limit=5)
        self.assertIn("200", buf2.getvalue())


if __name__ == "__main__":
    unittest.main()

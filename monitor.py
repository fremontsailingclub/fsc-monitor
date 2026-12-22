#!/usr/bin/env python3
"""Availability monitor for Fremont Sailing Club (zero external dependencies)."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import html as html_lib
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.json"

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


@dataclasses.dataclass
class CheckResult:
    timestamp_utc: str
    url: str
    is_up: bool
    http_status: int | None
    latency_ms: float | None
    content_ok: bool
    content_size: int | None
    page_title: str | None
    ssl_expires_at: str | None
    ssl_days_remaining: int | None
    error: str | None
    attempts: int


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_utc(ts: dt.datetime | None = None) -> str:
    return (ts or utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(value: str) -> dt.datetime:
    return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=dt.timezone.utc
    )


def format_duration(seconds: float) -> str:
    total = max(0, int(round(seconds)))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if secs or not parts:
        parts.append(f"{secs}s")
    return " ".join(parts)


def load_config(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        cfg = json.load(f)
    base = path.resolve().parent
    for key in ("db_path", "log_path"):
        raw = Path(cfg[key])
        cfg[key] = str(raw if raw.is_absolute() else (base / raw))
    return cfg


def init_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_utc TEXT NOT NULL,
            url TEXT NOT NULL,
            is_up INTEGER NOT NULL,
            http_status INTEGER,
            latency_ms REAL,
            content_ok INTEGER NOT NULL,
            content_size INTEGER,
            page_title TEXT,
            ssl_expires_at TEXT,
            ssl_days_remaining INTEGER,
            error TEXT,
            attempts INTEGER NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_checks_ts ON checks (timestamp_utc)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_utc TEXT NOT NULL,
            event_type TEXT NOT NULL,
            summary TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def get_state(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def set_state(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        """
        INSERT INTO state (key, value) VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        (key, value),
    )


def get_ssl_expiry(url: str, timeout: float) -> tuple[str | None, int | None, str | None]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None, None, None
    host = parsed.hostname
    port = parsed.port or 443
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
        not_after = cert.get("notAfter") if cert else None
        if not not_after:
            return None, None, "SSL certificate missing notAfter"
        expiry_dt = dt.datetime.fromtimestamp(
            ssl.cert_time_to_seconds(not_after), tz=dt.timezone.utc
        )
        days_remaining = int((expiry_dt - utc_now()).total_seconds() // 86400)
        return iso_utc(expiry_dt), days_remaining, None
    except Exception as exc:
        return None, None, f"SSL check error: {exc}"


def extract_title(body: str) -> str | None:
    match = TITLE_RE.search(body)
    if not match:
        return None
    title = re.sub(r"\s+", " ", html_lib.unescape(match.group(1))).strip()
    return title[:200] if title else None


def perform_single_attempt(cfg: dict) -> tuple[bool, int | None, float | None, bool, int | None, str | None, str | None]:
    url = cfg["url"]
    timeout = float(cfg.get("timeout_seconds", 15))
    expected_status = int(cfg.get("expected_status", 200))
    expected_text = (cfg.get("expected_text") or "").strip()
    user_agent = cfg.get("user_agent", "fsc-monitor/1.0")

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        },
        method="GET",
    )

    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            latency_ms = round((time.monotonic() - start) * 1000.0, 1)
            status = resp.getcode()
            charset = resp.headers.get_content_charset() or "utf-8"
            body = raw.decode(charset, errors="replace")
            title = extract_title(body)
            content_size = len(raw)

            if status != expected_status:
                return (
                    False,
                    status,
                    latency_ms,
                    False,
                    content_size,
                    title,
                    f"Unexpected HTTP status {status} (expected {expected_status})",
                )

            if expected_text and expected_text.lower() not in body.lower():
                return (
                    False,
                    status,
                    latency_ms,
                    False,
                    content_size,
                    title,
                    f"Expected text {expected_text!r} not found in response",
                )

            return True, status, latency_ms, True, content_size, title, None

    except urllib.error.HTTPError as exc:
        latency_ms = round((time.monotonic() - start) * 1000.0, 1)
        code, reason = exc.code, exc.reason
        exc.close()
        return False, code, latency_ms, False, None, None, f"HTTP {code}: {reason}"
    except Exception as exc:
        latency_ms = round((time.monotonic() - start) * 1000.0, 1)
        return False, None, latency_ms, False, None, None, str(exc)


def run_check(cfg: dict) -> CheckResult:
    retries = max(0, int(cfg.get("retries", 2)))
    retry_delay = max(0.0, float(cfg.get("retry_delay_seconds", 3)))
    total_attempts = 1 + retries
    timeout = float(cfg.get("timeout_seconds", 15))

    last_tuple = (False, None, None, False, None, None, "No attempt executed")
    attempts_used = 0
    for attempt in range(1, total_attempts + 1):
        attempts_used = attempt
        last_tuple = perform_single_attempt(cfg)
        if last_tuple[0]:
            break
        if attempt < total_attempts and retry_delay > 0:
            time.sleep(retry_delay)

    is_up, status, latency_ms, content_ok, content_size, title, error = last_tuple
    ssl_expires_at, ssl_days_remaining, ssl_err = get_ssl_expiry(cfg["url"], timeout)
    if ssl_err and error is None:
        # Don't mark an HTTP-200 site down solely for an SSL inspection hiccup,
        # unless the certificate actually failed verification during HTTP too.
        error = ssl_err

    return CheckResult(
        timestamp_utc=iso_utc(),
        url=cfg["url"],
        is_up=is_up,
        http_status=status,
        latency_ms=latency_ms,
        content_ok=content_ok,
        content_size=content_size,
        page_title=title,
        ssl_expires_at=ssl_expires_at,
        ssl_days_remaining=ssl_days_remaining,
        error=error,
        attempts=attempts_used,
    )


def append_log(log_path: Path, result: CheckResult) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    status_label = "UP" if result.is_up else "DOWN"
    parts = [
        result.timestamp_utc,
        status_label,
        f"http={result.http_status if result.http_status is not None else '-'}",
        f"latency={result.latency_ms:.1f}ms" if result.latency_ms is not None else "latency=-",
        f"content={'ok' if result.content_ok else 'fail'}",
        f"attempts={result.attempts}",
    ]
    if result.ssl_days_remaining is not None:
        parts.append(f"ssl={result.ssl_days_remaining}d")
    if result.error:
        parts.append(f'error="{result.error}"')
    with log_path.open("a", encoding="utf-8") as f:
        f.write(" ".join(parts) + "\n")


def send_notification(title: str, body: str, urgency: str = "normal") -> bool:
    if not shutil.which("notify-send"):
        print("notify-send not found; skipping desktop notification", file=sys.stderr)
        return False
    env = os.environ.copy()
    if "DBUS_SESSION_BUS_ADDRESS" not in env:
        bus_path = f"/run/user/{os.getuid()}/bus"
        if os.path.exists(bus_path):
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus_path}"
    cmd = [
        "notify-send",
        "--app-name=FSC Monitor",
        f"--urgency={urgency}",
        title,
        body,
    ]
    try:
        subprocess.run(cmd, env=env, check=True, timeout=10)
        return True
    except Exception as exc:
        print(f"Failed to send desktop notification: {exc}", file=sys.stderr)
        return False


def persist_and_notify(conn: sqlite3.Connection, cfg: dict, result: CheckResult) -> None:
    conn.execute(
        """
        INSERT INTO checks (
            timestamp_utc, url, is_up, http_status, latency_ms,
            content_ok, content_size, page_title, ssl_expires_at,
            ssl_days_remaining, error, attempts
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            result.timestamp_utc,
            result.url,
            int(result.is_up),
            result.http_status,
            result.latency_ms,
            int(result.content_ok),
            result.content_size,
            result.page_title,
            result.ssl_expires_at,
            result.ssl_days_remaining,
            result.error,
            result.attempts,
        ),
    )

    prev_status = get_state(conn, "last_status")
    prev_change = get_state(conn, "last_change_utc")
    prev_failures = int(get_state(conn, "consecutive_failures") or "0")
    new_status = "up" if result.is_up else "down"
    notify_enabled = bool(cfg.get("notify", True))

    if result.is_up:
        set_state(conn, "consecutive_failures", "0")
        set_state(conn, "last_error", "")
    else:
        set_state(conn, "consecutive_failures", str(prev_failures + 1))
        set_state(conn, "last_error", result.error or "Unknown failure")

    if prev_status is None:
        set_state(conn, "last_status", new_status)
        set_state(conn, "last_change_utc", result.timestamp_utc)
        if not result.is_up:
            summary = f"{result.url} is DOWN on initial check: {result.error or 'unknown error'}"
            conn.execute(
                "INSERT INTO events (timestamp_utc, event_type, summary) VALUES (?, ?, ?)",
                (result.timestamp_utc, "down", summary),
            )
            if notify_enabled:
                send_notification("Fremont Sailing Club DOWN", summary, urgency="critical")
    elif prev_status != new_status:
        downtime_note = ""
        if prev_change:
            elapsed = (parse_iso_utc(result.timestamp_utc) - parse_iso_utc(prev_change)).total_seconds()
            if new_status == "up":
                downtime_note = f" after {format_duration(elapsed)} down"
            else:
                downtime_note = f" (was up for {format_duration(elapsed)})"

        set_state(conn, "last_status", new_status)
        set_state(conn, "last_change_utc", result.timestamp_utc)

        if new_status == "down":
            summary = f"{result.url} is DOWN{downtime_note}: {result.error or 'unknown error'}"
            conn.execute(
                "INSERT INTO events (timestamp_utc, event_type, summary) VALUES (?, ?, ?)",
                (result.timestamp_utc, "down", summary),
            )
            if notify_enabled:
                send_notification("Fremont Sailing Club DOWN", summary, urgency="critical")
        else:
            latency_str = f"{result.latency_ms:.0f}ms" if result.latency_ms is not None else "n/a"
            summary = f"{result.url} is back UP{downtime_note} (HTTP {result.http_status}, {latency_str})"
            conn.execute(
                "INSERT INTO events (timestamp_utc, event_type, summary) VALUES (?, ?, ?)",
                (result.timestamp_utc, "up", summary),
            )
            if notify_enabled:
                send_notification("Fremont Sailing Club RECOVERED", summary, urgency="normal")

    # SSL expiry warning (throttled)
    ssl_warn_days = int(cfg.get("ssl_warn_days", 14))
    if (
        notify_enabled
        and cfg.get("notify_on_ssl_warning", True)
        and result.ssl_days_remaining is not None
        and result.ssl_days_remaining <= ssl_warn_days
    ):
        cooldown_hours = float(cfg.get("ssl_warn_cooldown_hours", 24))
        last_warn = get_state(conn, "last_ssl_warn_utc")
        should_warn = True
        if last_warn:
            hours_since = (parse_iso_utc(result.timestamp_utc) - parse_iso_utc(last_warn)).total_seconds() / 3600.0
            should_warn = hours_since >= cooldown_hours
        if should_warn:
            urgency = "critical" if result.ssl_days_remaining <= 3 else "normal"
            summary = (
                f"SSL certificate for {result.url} expires in "
                f"{result.ssl_days_remaining} day(s) ({result.ssl_expires_at})"
            )
            conn.execute(
                "INSERT INTO events (timestamp_utc, event_type, summary) VALUES (?, ?, ?)",
                (result.timestamp_utc, "ssl_warning", summary),
            )
            send_notification("Fremont Sailing Club SSL Warning", summary, urgency=urgency)
            set_state(conn, "last_ssl_warn_utc", result.timestamp_utc)

    conn.commit()


def format_result_line(result: CheckResult) -> str:
    state = "UP" if result.is_up else "DOWN"
    code = str(result.http_status) if result.http_status is not None else "-"
    lat = f"{result.latency_ms:.1f}ms" if result.latency_ms is not None else "-"
    ssl_str = f"{result.ssl_days_remaining}d" if result.ssl_days_remaining is not None else "-"
    line = f"[{result.timestamp_utc}] {state} | HTTP {code} | {lat} | content={'ok' if result.content_ok else 'fail'} | SSL {ssl_str} | attempts={result.attempts}"
    if result.error:
        line += f" | {result.error}"
    return line


def cmd_check(cfg: dict, exit_status: bool) -> int:
    conn = init_db(Path(cfg["db_path"]))
    try:
        result = run_check(cfg)
        persist_and_notify(conn, cfg, result)
        append_log(Path(cfg["log_path"]), result)
        print(format_result_line(result))
        if exit_status and not result.is_up:
            return 1
        return 0
    finally:
        conn.close()


def uptime_stats(conn: sqlite3.Connection, since_iso: str | None) -> tuple[int, int, float | None, float | None, float | None]:
    if since_iso:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                COALESCE(SUM(is_up), 0) AS up_count,
                AVG(CASE WHEN is_up = 1 THEN latency_ms END) AS avg_lat,
                MAX(CASE WHEN is_up = 1 THEN latency_ms END) AS max_lat
            FROM checks
            WHERE timestamp_utc >= ?
            """,
            (since_iso,),
        ).fetchone()
    else:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                COALESCE(SUM(is_up), 0) AS up_count,
                AVG(CASE WHEN is_up = 1 THEN latency_ms END) AS avg_lat,
                MAX(CASE WHEN is_up = 1 THEN latency_ms END) AS max_lat
            FROM checks
            """
        ).fetchone()
    total = int(row["total"])
    up_count = int(row["up_count"])
    pct = (up_count / total * 100.0) if total else None
    return total, up_count, pct, row["avg_lat"], row["max_lat"]


def cmd_status(cfg: dict) -> int:
    db_path = Path(cfg["db_path"])
    if not db_path.exists():
        print("No checks recorded yet. Run: monitor.py check")
        return 0
    conn = init_db(db_path)
    try:
        latest = conn.execute("SELECT * FROM checks ORDER BY id DESC LIMIT 1").fetchone()
        if not latest:
            print("No checks recorded yet. Run: monitor.py check")
            return 0
        last_status = get_state(conn, "last_status") or ("up" if latest["is_up"] else "down")
        last_change = get_state(conn, "last_change_utc")
        consecutive_failures = int(get_state(conn, "consecutive_failures") or "0")

        print(f"URL:        {latest['url']}")
        state_str = last_status.upper()
        if last_change:
            dur = format_duration((utc_now() - parse_iso_utc(last_change)).total_seconds())
            state_str += f" (for {dur}, since {last_change})"
        print(f"Status:     {state_str}")
        if consecutive_failures:
            print(f"Failures:   {consecutive_failures} consecutive")
        lat_str = f"{latest['latency_ms']:.1f}ms" if latest["latency_ms"] is not None else "-"
        print(f"Last check: {latest['timestamp_utc']} | HTTP {latest['http_status'] or '-'} | {lat_str} | title={latest['page_title']!r}")
        if latest["ssl_expires_at"]:
            print(f"SSL cert:   expires {latest['ssl_expires_at']} ({latest['ssl_days_remaining']} days remaining)")
        if latest["error"]:
            print(f"Last error: {latest['error']}")

        print("\nUptime:")
        now = utc_now()
        windows = [
            ("24h", iso_utc(now - dt.timedelta(hours=24))),
            ("7d", iso_utc(now - dt.timedelta(days=7))),
            ("30d", iso_utc(now - dt.timedelta(days=30))),
            ("all", None),
        ]
        for label, since in windows:
            total, up_count, pct, avg_lat, max_lat = uptime_stats(conn, since)
            if total == 0:
                print(f"  {label:<4} no data")
            else:
                avg_s = f"{avg_lat:.1f}ms" if avg_lat is not None else "-"
                max_s = f"{max_lat:.1f}ms" if max_lat is not None else "-"
                print(f"  {label:<4} {pct:6.2f}% ({up_count}/{total} up)  avg={avg_s}  max={max_s}")

        events = conn.execute(
            "SELECT timestamp_utc, event_type, summary FROM events ORDER BY id DESC LIMIT 10"
        ).fetchall()
        print("\nRecent events:")
        if not events:
            print("  (none)")
        else:
            for ev in events:
                print(f"  {ev['timestamp_utc']} [{ev['event_type'].upper()}] {ev['summary']}")
        return 0
    finally:
        conn.close()


def cmd_history(cfg: dict, limit: int) -> int:
    db_path = Path(cfg["db_path"])
    if not db_path.exists():
        print("No checks recorded yet. Run: monitor.py check")
        return 0
    conn = init_db(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM checks ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        if not rows:
            print("No checks recorded yet.")
            return 0
        print(f"{'TIMESTAMP (UTC)':<20} {'STATE':<5} {'HTTP':<4} {'LATENCY':>9} {'SSL':>5} {'CNT':<4} ERROR")
        for r in rows:
            state = "UP" if r["is_up"] else "DOWN"
            code = str(r["http_status"]) if r["http_status"] is not None else "-"
            lat = f"{r['latency_ms']:.1f}ms" if r["latency_ms"] is not None else "-"
            ssl_s = f"{r['ssl_days_remaining']}d" if r["ssl_days_remaining"] is not None else "-"
            cnt = "ok" if r["content_ok"] else "fail"
            err = r["error"] or ""
            print(f"{r['timestamp_utc']:<20} {state:<5} {code:<4} {lat:>9} {ssl_s:>5} {cnt:<4} {err}")
        return 0
    finally:
        conn.close()


def cmd_test_notify(cfg: dict) -> int:
    ok = send_notification(
        "FSC Monitor Test",
        f"Desktop notifications are working for {cfg['url']}",
        urgency="normal",
    )
    print("Notification sent." if ok else "Notification failed.")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Monitor Fremont Sailing Club availability.")
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help="Path to config.json",
    )
    sub = parser.add_subparsers(dest="command")

    check_p = sub.add_parser("check", help="Run a single availability check (default)")
    check_p.add_argument(
        "--exit-status",
        action="store_true",
        help="Return exit code 1 if the site is down",
    )

    sub.add_parser("status", help="Show current status, uptime stats, and recent events")

    hist_p = sub.add_parser("history", help="Show recent check history")
    hist_p.add_argument("--limit", type=int, default=20, help="Number of rows to show")

    sub.add_parser("test-notify", help="Send a test desktop notification")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    cmd = args.command or "check"

    if cmd == "check":
        return cmd_check(cfg, exit_status=getattr(args, "exit_status", False))
    if cmd == "status":
        return cmd_status(cfg)
    if cmd == "history":
        return cmd_history(cfg, limit=args.limit)
    if cmd == "test-notify":
        return cmd_test_notify(cfg)
    parser.error(f"Unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

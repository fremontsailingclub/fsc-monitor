# fsc-monitor

Lightweight, zero-dependency availability monitor for <https://www.fremontsailingclub.org/>.

Checks every 10 minutes via a systemd user timer:
- HTTP status code (expects `200`)
- Response content contains `"Fremont Sailing Club"`
- Response latency (ms)
- TLS certificate expiry (warns when `<= 14` days remain, max once per 24h)
- Retries up to 2 times before declaring the site down
- Desktop notifications via `notify-send` on status changes (`UP -> DOWN`, `DOWN -> UP`)

## Files

- `monitor.py` — checker, SQLite history store, log writer, notification sender, and CLI
- `config.json` — URL, timeouts, retries, expected content, and notification settings
- `systemd/fsc-monitor.service` — oneshot systemd user unit
- `systemd/fsc-monitor.timer` — systemd user timer (`OnCalendar=*:0/10`)
- `data/monitor.db` — SQLite database of checks, state, and events (created automatically)
- `data/monitor.log` — append-only plain-text check log (created automatically)

## Usage

```bash
cd /home/ralf/Work/fsc-monitor

# Run one check now (exits 0 when check completes; add --exit-status to exit 1 if down)
./monitor.py check

# Current status, uptime stats (24h / 7d / 30d / all), SSL expiry, recent events
./monitor.py status

# Recent check rows
./monitor.py history --limit 20

# Send a test desktop notification
./monitor.py test-notify
```

## Manage the Timer

```bash
# Timer status and next run time
systemctl --user status fsc-monitor.timer
systemctl --user list-timers fsc-monitor.timer

# View recent logs from the service
journalctl --user -u fsc-monitor.service -n 30 --no-pager

# Trigger a run immediately via systemd
systemctl --user start fsc-monitor.service

# Pause / resume
systemctl --user disable --now fsc-monitor.timer
systemctl --user enable --now fsc-monitor.timer
```

After editing `systemd/fsc-monitor.service` or `systemd/fsc-monitor.timer`, reinstall and reload:

```bash
install -m 644 systemd/fsc-monitor.service systemd/fsc-monitor.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user restart fsc-monitor.timer
```

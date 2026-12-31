"""CLI and daemon scheduler for Homelab Fleet AI (Phases 1-3)."""

from __future__ import annotations

import argparse
import datetime
import json
import logging
import signal
import sys
import threading
from zoneinfo import ZoneInfo

from .collectors import collect_all
from .config import Config, load_config
from .daily_briefing import run_daily_briefing
from .ntfy_triage import NtfyTriageListener, triage_message
from .weekly_security import run_weekly_security
from .wiki_drift import run_wiki_drift

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("fleet_ai")

_STOP_EVENT = threading.Event()
DAY_MAP = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}


def _handle_signal(signum: int, _frame) -> None:
    log.info("Received signal %d — shutting down cleanly", signum)
    _STOP_EVENT.set()


def _touch_heartbeat(cfg: Config) -> None:
    try:
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        (cfg.data_dir / "heartbeat").touch()
    except Exception as exc:
        log.warning("Failed to update heartbeat: %s", exc)


def _parse_hhmm(spec: str) -> tuple[int, int]:
    parts = spec.strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"Invalid HH:MM schedule time: {spec!r}")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"Out of range schedule time: {spec!r}")
    return hour, minute


def _parse_weekly(spec: str) -> tuple[int, int, int]:
    parts = spec.strip().lower().split()
    if len(parts) != 2 or parts[0][:3] not in DAY_MAP:
        raise ValueError(f"Invalid weekly schedule (expected 'mon 08:30'): {spec!r}")
    h, m = _parse_hhmm(parts[1])
    return DAY_MAP[parts[0][:3]], h, m


def run_daemon(cfg: Config) -> int:
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    tz = ZoneInfo(cfg.tz)
    daily_h, daily_m = _parse_hhmm(cfg.daily_schedule_time)
    sec_d, sec_h, sec_m = _parse_weekly(cfg.weekly_security_schedule)
    wiki_d, wiki_h, wiki_m = _parse_weekly(cfg.weekly_wiki_drift_schedule)

    last_run: dict[str, str] = {}

    # Phase 2: Live ntfy Alert Explainer thread
    ntfy_thread: threading.Thread | None = None
    if cfg.ntfy_enabled:
        listener = NtfyTriageListener(cfg, _STOP_EVENT)
        ntfy_thread = threading.Thread(target=listener.run_forever, name="ntfy-triage", daemon=True)
        ntfy_thread.start()

    log.info(
        "fleet-ai daemon started (daily=%02d:%02d, security=%s, wiki_drift=%s, ntfy_triage=%s, model=%s)",
        daily_h,
        daily_m,
        cfg.weekly_security_schedule,
        cfg.weekly_wiki_drift_schedule,
        cfg.ntfy_enabled,
        cfg.ollama_model,
    )
    _touch_heartbeat(cfg)

    while not _STOP_EVENT.is_set():
        _touch_heartbeat(cfg)
        now = datetime.datetime.now(tz)
        today = now.strftime("%Y-%m-%d")

        # Phase 1: Daily Fleet Briefing
        if now.hour == daily_h and now.minute == daily_m and last_run.get("daily") != today:
            last_run["daily"] = today
            try:
                res = run_daily_briefing(cfg, dry_run=False)
                log.info("Daily briefing complete: %s (%s in %.1fs)", res["subject"], res["model_used"], res["llm_seconds"])
            except Exception:
                log.exception("Daily briefing run failed")

        # Phase 3 (Module C): Weekly Security, Updates & Backup Rollup
        if now.weekday() == sec_d and now.hour == sec_h and now.minute == sec_m and last_run.get("security") != today:
            last_run["security"] = today
            try:
                res = run_weekly_security(cfg, dry_run=False)
                log.info("Weekly security rollup complete: %s (%s in %.1fs)", res["subject"], res["model_used"], res["elapsed"])
            except Exception:
                log.exception("Weekly security rollup failed")

        # Phase 3 (Module D): Weekly Wiki Drift Audit
        if now.weekday() == wiki_d and now.hour == wiki_h and now.minute == wiki_m and last_run.get("wiki") != today:
            last_run["wiki"] = today
            try:
                res = run_wiki_drift(cfg, dry_run=False)
                log.info("Weekly wiki drift complete: %s (%s in %.1fs)", res["subject"], res["model_used"], res["elapsed"])
            except Exception:
                log.exception("Weekly wiki drift audit failed")

        _STOP_EVENT.wait(timeout=25)

    if ntfy_thread is not None:
        ntfy_thread.join(timeout=5)
    log.info("fleet-ai daemon stopped")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Homelab Fleet AI")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--daemon", action="store_true", help="Run scheduled daemon + live ntfy triage listener")
    group.add_argument("--run-now", action="store_true", help="Run daily briefing now and send email")
    group.add_argument("--dry-run", action="store_true", help="Run daily briefing without sending email")
    group.add_argument("--json-only", action="store_true", help="Run deterministic collectors and print JSON")
    group.add_argument("--run-security", action="store_true", help="Run weekly security rollup now (email + BookStack)")
    group.add_argument("--dry-run-security", action="store_true", help="Dry-run weekly security rollup")
    group.add_argument("--run-wiki-drift", action="store_true", help="Run weekly wiki drift audit now (email + BookStack)")
    group.add_argument("--dry-run-wiki-drift", action="store_true", help="Dry-run weekly wiki drift audit")
    group.add_argument(
        "--test-triage",
        nargs=3,
        metavar=("TOPIC", "TITLE", "MESSAGE"),
        help="Test Phase 2 alert triage (use --live to also post to ntfy)",
    )
    parser.add_argument("--live", action="store_true", help="With --test-triage, actually publish reply to ntfy")
    args = parser.parse_args()

    cfg = load_config()

    if args.json_only:
        print(json.dumps(collect_all(cfg), indent=2))
        return 0
    if args.dry_run:
        res = run_daily_briefing(cfg, dry_run=True)
        print(res["plain_preview"])
        print(f"\n[DRY-RUN] Subject: {res['subject']} ({res['model_used']}, {res['llm_seconds']}s)")
        return 0
    if args.run_now:
        res = run_daily_briefing(cfg, dry_run=False)
        print(f"Sent: {res['subject']} ({res['model_used']}, {res['llm_seconds']}s)")
        return 0
    if args.dry_run_security:
        res = run_weekly_security(cfg, dry_run=True)
        print(res["markdown"])
        print(f"[DRY-RUN] Subject: {res['subject']} ({res['model_used']}, {res['elapsed']}s)")
        return 0
    if args.run_security:
        res = run_weekly_security(cfg, dry_run=False)
        print(f"Sent: {res['subject']} | BookStack: {res['bookstack_url']} ({res['model_used']}, {res['elapsed']}s)")
        return 0
    if args.dry_run_wiki_drift:
        res = run_wiki_drift(cfg, dry_run=True)
        print(res["markdown"])
        print(f"[DRY-RUN] Subject: {res['subject']} ({res['model_used']}, {res['elapsed']}s)")
        return 0
    if args.run_wiki_drift:
        res = run_wiki_drift(cfg, dry_run=False)
        print(f"Sent: {res['subject']} | BookStack: {res['bookstack_url']} ({res['model_used']}, {res['elapsed']}s)")
        return 0
    if args.test_triage:
        topic, title, message = args.test_triage
        sample = {"event": "message", "topic": topic, "title": title, "message": message, "tags": ["warning"]}
        print(json.dumps(triage_message(cfg, sample, dry_run=not args.live), indent=2))
        return 0

    return run_daemon(cfg)


if __name__ == "__main__":
    sys.exit(main())

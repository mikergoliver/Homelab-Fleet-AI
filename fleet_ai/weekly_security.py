"""Phase 3 (Module C): Weekly Security, Updates & Backup Rollup -> Gmail + BookStack."""

from __future__ import annotations

import datetime
import html
import json
import logging
import re
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from .bookstack_client import BookStackClient
from .collectors import collect_prometheus, collect_scrutiny, collect_wud
from .config import Config
from .daily_briefing import STATUS_RANK, _max_status, send_email
from .ollama_client import chat_json

log = logging.getLogger("fleet_ai.weekly_security")

SECURITY_SYSTEM_PROMPT_TEMPLATE = """You are a practical homelab security & infrastructure SRE writing a weekly rollup.
Fleet context: {fleet_context}
Services are private (LAN / VPN only, not port-forwarded to the public internet unless stated).

You receive VERIFIED JSON covering:
1. Trivy CRITICAL CVE counts per container across all hosts + latest cron run alerts.
2. ClamAV weekly scan summary (if available).
3. Backup ages across all hosts + Restic backup log summary (if available).
4. WUD held-back major updates & pending updates across all hosts.
5. Scrutiny 6-drive S.M.A.R.T. health.

STRICT RULES:
1. Never invent CVEs, container names, or backup dates not in the input JSON.
2. Prioritize by REAL homelab risk (e.g., Vaultwarden/Nextcloud/Immich/AdGuard/Postgres matter more than upstream base-image CVEs in internal helper containers like flaresolverr or whisper).
3. Keep it crisp, scannable, and ADHD-friendly.
4. `overall_status` must be "GREEN", "AMBER", or "RED" and must NOT be lower than `deterministic_floor`.

Return ONLY valid JSON matching this schema:
{
  "overall_status": "GREEN" | "AMBER" | "RED",
  "headline": "One clear sentence summarizing this week's security, backup, and update posture.",
  "priority_actions": [
    {
      "severity": "RED" | "AMBER" | "INFO",
      "host": "<hostname> | fleet",
      "area": "Trivy | ClamAV | Backups | Updates | Storage",
      "title": "Short scannable title",
      "summary": "1-2 short sentences explaining the risk and context.",
      "next_step": "Concrete 1-sentence action."
    }
  ],
  "trivy_overview": "2-3 concise sentences summarizing CVE posture across all hosts and separating real priorities from upstream base-image noise.",
  "backups_and_av_summary": "2 concise sentences covering backup freshness across all hosts, Restic snapshot health, and ClamAV status.",
  "updates_summary": "1-2 concise sentences summarizing WUD status and any held-back major updates."
}"""


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _parse_clamav(text: str) -> dict[str, Any]:
    if not text.strip():
        return {"available": False}
    out: dict[str, Any] = {"available": True}
    for key, pat in (
        ("scanned_files", r"Scanned files:\s*(\d+)"),
        ("infected_files", r"Infected files:\s*(\d+)"),
        ("data_scanned", r"Data scanned:\s*(.+)"),
        ("start_date", r"Start Date:\s*(.+)"),
        ("end_date", r"End Date:\s*(.+)"),
    ):
        m = re.search(pat, text)
        if m:
            val = m.group(1).strip()
            out[key] = int(val) if key in ("scanned_files", "infected_files") else val
    return out


def _parse_restic_tail(text: str) -> dict[str, Any]:
    if not text.strip():
        return {"available": False}
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    completed_lines = [l for l in lines if "Backup completed" in l]
    error_lines = [l for l in lines if re.search(r"(?i)\b(fatal|error|failed)\b", l)]
    snap_lines = [l for l in lines if re.match(r"^[0-9a-f]{8}\s+\d{4}-\d{2}-\d{2}", l)]
    return {
        "available": True,
        "last_completed": completed_lines[-1] if completed_lines else None,
        "snapshot_lines": snap_lines[-5:],
        "error_lines": error_lines[-5:],
    }


def _parse_trivy_host(host_dir: Path) -> dict[str, Any]:
    base_txt = _read_text(host_dir / "trivy-baseline.json")
    cron_txt = _read_text(host_dir / "trivy-cron-tail.txt")
    info: dict[str, Any] = {"available": bool(base_txt or cron_txt)}

    if base_txt:
        try:
            data = json.loads(base_txt)
            by_c = data.get("criticalByContainer") or {}
            nonzero = sorted(
                ((k, len(v), v[:5]) for k, v in by_c.items() if isinstance(v, list) and len(v) > 0),
                key=lambda x: x[1],
                reverse=True,
            )
            info["containers_scanned"] = len(by_c)
            info["containers_with_critical"] = len(nonzero)
            info["total_critical_cves"] = sum(x[1] for x in nonzero)
            info["top_affected"] = [
                {"container": c, "critical_count": n, "sample_cves": sample}
                for c, n, sample in nonzero[:8]
            ]
        except Exception as exc:
            info["baseline_error"] = str(exc)

    if cron_txt:
        alerts = [l.strip() for l in cron_txt.splitlines() if "ALERT sent" in l or "new CRIT" in l or "ERROR" in l]
        done = [l.strip() for l in cron_txt.splitlines() if "Done." in l]
        info["last_run"] = done[-1] if done else None
        info["recent_alerts"] = alerts[-5:]
    return info


def collect_security_snapshot(cfg: Config) -> dict[str, Any]:
    snap_root = cfg.data_dir / "host-snapshots"
    synced_at = _read_text(snap_root / "synced_at.txt").strip() or None

    trivy: dict[str, Any] = {}
    for h in cfg.expected_hosts:
        trivy[h] = _parse_trivy_host(snap_root / h)

    clamav: dict[str, Any] = {"available": False}
    restic: dict[str, Any] = {"available": False}
    for h in cfg.expected_hosts:
        c_txt = _read_text(snap_root / h / "clamav-last-scan.log")
        if c_txt.strip():
            clamav = {**_parse_clamav(c_txt), "host": h}
        r_txt = _read_text(snap_root / h / "restic-backup-tail.txt")
        if r_txt.strip():
            restic = {**_parse_restic_tail(r_txt), "host": h}

    prom = {}
    try:
        prom = collect_prometheus(cfg)
        prom.pop("_known_containers", None)
    except Exception as exc:
        prom = {"error": str(exc)}

    scrutiny = {}
    try:
        scrutiny = collect_scrutiny(cfg)
    except Exception as exc:
        scrutiny = {"error": str(exc)}

    wud = {}
    try:
        wud = collect_wud(cfg)
    except Exception as exc:
        wud = {"error": str(exc)}

    backups_by_host = [
        {
            "host": h["host"],
            "backup_age_days": h.get("backup_age_days"),
            "backup_last_iso": h.get("backup_last_iso"),
        }
        for h in (prom.get("hosts") or [])
    ]

    return {
        "collected_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "host_snapshots_synced_at": synced_at,
        "trivy": trivy,
        "clamav": clamav,
        "restic": restic,
        "backups_by_host": backups_by_host,
        "wud": wud,
        "scrutiny": scrutiny,
    }


def evaluate_security_floor(cfg: Config, snap: dict[str, Any]) -> tuple[str, list[str]]:
    floor = "GREEN"
    notes: list[str] = []

    clam = snap.get("clamav") or {}
    if clam.get("infected_files", 0) > 0:
        floor = _max_status(floor, "RED")
        notes.append(f"ClamAV found {clam['infected_files']} infected file(s)!")

    scr = snap.get("scrutiny") or {}
    if scr.get("failed", 0) > 0:
        floor = _max_status(floor, "RED")
        notes.append(f"Scrutiny reports {scr['failed']} failed drive(s).")

    for b in snap.get("backups_by_host") or []:
        age = b.get("backup_age_days")
        if age is not None:
            if age >= cfg.backup_crit_days:
                floor = _max_status(floor, "RED")
                notes.append(f"Backup on {b['host']} is {age}d old.")
            elif age >= cfg.backup_warn_days:
                floor = _max_status(floor, "AMBER")
                notes.append(f"Backup on {b['host']} is {age}d old.")

    restic = snap.get("restic") or {}
    if restic.get("error_lines"):
        floor = _max_status(floor, "AMBER")
        notes.append("Restic backup log contains error line(s).")

    for host, t in (snap.get("trivy") or {}).items():
        if t.get("recent_alerts"):
            floor = _max_status(floor, "AMBER")
            notes.append(f"Trivy on {host} triggered alert: {t['recent_alerts'][-1]}")

    for wh in (snap.get("wud") or {}).get("hosts") or []:
        if wh.get("major_held"):
            floor = _max_status(floor, "AMBER")
            names = ", ".join(u["name"] for u in wh["major_held"])
            notes.append(f"WUD on {wh['host']} holding major update(s): {names}")

    return floor, notes


def _build_markdown_report(
    now_local: datetime.datetime, snap: dict[str, Any], report: dict[str, Any], model_used: str, elapsed: float
) -> str:
    lines = [
        f"# Weekly Security, Updates & Backup Rollup — {now_local.strftime('%Y-%m-%d')}",
        "",
        f"**Status:** `{report['overall_status']}`  ",
        f"**Generated:** {now_local.strftime('%A, %d %B %Y %H:%M %Z')} · Model: `{model_used}` ({elapsed:.1f}s)",
        "",
        f"> {report['headline']}",
        "",
    ]
    actions = report.get("priority_actions") or []
    if actions:
        lines.append("## Priority Actions")
        for a in actions:
            lines.append(
                f"- **[{a.get('severity','INFO')}] {a.get('host','fleet')} / {a.get('area','')} — {a.get('title','')}**: "
                f"{a.get('summary','')} *Next:* {a.get('next_step','')}"
            )
        lines.append("")

    lines.append("## Trivy Vulnerability Summary")
    lines.append(report.get("trivy_overview") or "")
    lines.append("")
    lines.append("| Host | Containers Scanned | With Critical CVEs | Total Critical CVEs | Last Run |")
    lines.append("| --- | ---: | ---: | ---: | --- |")
    for host, t in (snap.get("trivy") or {}).items():
        lines.append(
            f"| `{host}` | {t.get('containers_scanned', '—')} | {t.get('containers_with_critical', '—')} | "
            f"{t.get('total_critical_cves', '—')} | {t.get('last_run') or '—'} |"
        )
    lines.append("")

    lines.append("## Backups & ClamAV")
    lines.append(report.get("backups_and_av_summary") or "")
    lines.append("")
    for b in snap.get("backups_by_host") or []:
        lines.append(f"- **`{b['host']}`**: last backup `{b.get('backup_last_iso') or 'unknown'}` ({b.get('backup_age_days', '—')}d ago)")
    clam = snap.get("clamav") or {}
    if clam.get("available"):
        lines.append(
            f"- **ClamAV (`{clam.get("host", "host")}`)**: {clam.get('scanned_files', '?')} files scanned, "
            f"**{clam.get('infected_files', '?')} infected** ({clam.get('end_date', 'unknown')})"
        )
    lines.append("")

    lines.append("## WUD Container Updates")
    lines.append(report.get("updates_summary") or "")
    return "\n".join(lines) + "\n"


def render_security_email(
    cfg: Config,
    now_local: datetime.datetime,
    snap: dict[str, Any],
    report: dict[str, Any],
    model_used: str,
    elapsed: float,
    bookstack_url: str | None = None,
) -> tuple[str, str, str]:
    status = report["overall_status"]
    st_map = {
        "GREEN": ("🟢", "#dcfce7", "#166534", "#22c55e", "HEALTHY"),
        "AMBER": ("🟡", "#fef3c7", "#92400e", "#f59e0b", "REVIEW"),
        "RED": ("🔴", "#fee2e2", "#991b1b", "#ef4444", "ACTION NEEDED"),
    }
    emoji, pill_bg, pill_fg, border, label = st_map.get(status, st_map["AMBER"])
    subject = f"[Homelab Security] {emoji} Weekly Rollup — {label} ({now_local.strftime('%d %b %Y')})"

    actions = report.get("priority_actions") or []
    action_cards = []
    for a in actions:
        sev = str(a.get("severity") or "INFO").upper()
        c_border = "#ef4444" if sev == "RED" else ("#f59e0b" if sev == "AMBER" else "#3b82f6")
        c_bg = "#fee2e2" if sev == "RED" else ("#fef3c7" if sev == "AMBER" else "#dbeafe")
        c_fg = "#991b1b" if sev == "RED" else ("#92400e" if sev == "AMBER" else "#1e40af")
        action_cards.append(
            f"""
            <div style="background:#ffffff;border:1px solid #e2e8f0;border-left:5px solid {c_border};
                        border-radius:10px;padding:13px 16px;margin:0 0 10px 0;">
              <div style="margin:0 0 5px 0;">
                <span style="display:inline-block;background:{c_bg};color:{c_fg};font-size:11px;font-weight:700;padding:2px 7px;border-radius:4px;margin-right:6px;">{html.escape(sev)}</span>
                <span style="display:inline-block;background:#e2e8f0;color:#334155;font-size:11px;font-weight:700;padding:2px 7px;border-radius:4px;margin-right:6px;">{html.escape(str(a.get('host','fleet')))}</span>
                <span style="font-size:12px;color:#64748b;">{html.escape(str(a.get('area','')))}</span>
              </div>
              <div style="font-size:15px;font-weight:700;color:#0f172a;margin:0 0 4px 0;">{html.escape(str(a.get('title','')))}</div>
              <div style="font-size:13px;line-height:1.45;color:#334155;margin:0 0 5px 0;">{html.escape(str(a.get('summary','')))}</div>
              <div style="font-size:13px;color:#0f172a;"><strong>Next:</strong> {html.escape(str(a.get('next_step','')))}</div>
            </div>"""
        )

    trivy_rows = []
    for host, t in (snap.get("trivy") or {}).items():
        top_str = ", ".join(f"{x['container']} ({x['critical_count']})" for x in (t.get("top_affected") or [])[:4]) or "None"
        trivy_rows.append(
            f"<tr>"
            f"<td style='padding:7px 8px;border-bottom:1px solid #f1f5f9;font-weight:700;color:#0f172a;'>{html.escape(host)}</td>"
            f"<td style='padding:7px 6px;border-bottom:1px solid #f1f5f9;color:#334155;'>{t.get('containers_scanned', '—')}</td>"
            f"<td style='padding:7px 6px;border-bottom:1px solid #f1f5f9;color:#334155;'>{t.get('total_critical_cves', '—')}</td>"
            f"<td style='padding:7px 6px;border-bottom:1px solid #f1f5f9;color:#64748b;font-size:12px;'>{html.escape(top_str)}</td>"
            f"</tr>"
        )

    bs_link_html = (
        f'<div style="text-align:center;margin:10px 0;"><a href="{html.escape(bookstack_url)}" '
        f'style="display:inline-block;background:#0f172a;color:#ffffff;font-size:13px;font-weight:600;'
        f'padding:8px 16px;border-radius:8px;text-decoration:none;">View Archived Report in BookStack →</a></div>'
        if bookstack_url
        else ""
    )

    html_body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <div style="max-width:640px;margin:0 auto;padding:20px 12px;">
    <div style="background:#0f172a;color:#f8fafc;border-radius:12px;padding:20px 22px;margin-bottom:14px;">
      <div style="font-size:12px;text-transform:uppercase;letter-spacing:1px;color:#94a3b8;margin-bottom:6px;">
        {now_local.strftime('%A, %d %B %Y · %H:%M %Z')} · Weekly Rollup
      </div>
      <div style="margin:0 0 8px 0;">
        <span style="display:inline-block;background:{pill_bg};color:{pill_fg};font-size:11px;font-weight:800;padding:3px 9px;border-radius:999px;margin-right:8px;">{emoji} {label}</span>
        <span style="font-size:20px;font-weight:700;color:#ffffff;">Security, Backups &amp; Updates</span>
      </div>
      <div style="font-size:14px;line-height:1.45;color:#cbd5e1;">{html.escape(report['headline'])}</div>
    </div>

    {(''.join(action_cards)) if action_cards else '<div style="background:#f0fdf4;border:1px solid #bbf7d0;border-left:5px solid #22c55e;border-radius:10px;padding:13px 16px;margin:0 0 14px 0;color:#166534;font-size:14px;"><strong>No urgent security or backup actions this week.</strong></div>'}

    <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 16px;margin:0 0 14px 0;">
      <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;color:#475569;margin:0 0 8px 0;">Trivy CVE Posture</div>
      <div style="font-size:13px;line-height:1.5;color:#334155;margin:0 0 10px 0;">{html.escape(report.get('trivy_overview',''))}</div>
      <table style="width:100%;border-collapse:collapse;font-size:13px;">
        <thead><tr style="text-align:left;font-size:11px;color:#64748b;text-transform:uppercase;">
          <th style="padding:4px 8px;border-bottom:2px solid #e2e8f0;">Host</th>
          <th style="padding:4px 6px;border-bottom:2px solid #e2e8f0;">Scanned</th>
          <th style="padding:4px 6px;border-bottom:2px solid #e2e8f0;">Crit CVEs</th>
          <th style="padding:4px 6px;border-bottom:2px solid #e2e8f0;">Top Containers</th>
        </tr></thead>
        <tbody>{''.join(trivy_rows)}</tbody>
      </table>
    </div>

    <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 16px;margin:0 0 14px 0;">
      <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;color:#475569;margin:0 0 8px 0;">Backups, ClamAV &amp; WUD Updates</div>
      <div style="font-size:13px;line-height:1.5;color:#334155;margin:0 0 8px 0;">{html.escape(report.get('backups_and_av_summary',''))}</div>
      <div style="font-size:13px;line-height:1.5;color:#334155;">{html.escape(report.get('updates_summary',''))}</div>
    </div>

    {bs_link_html}
    <div style="text-align:center;font-size:11px;color:#94a3b8;padding:4px 0 12px 0;">
      fleet-ai ({html.escape(cfg.instance_name)}) · Summarized locally by {html.escape(model_used)} ({elapsed:.1f}s) ·
      <a href="{html.escape(cfg.portal_url)}" style="color:#2563eb;text-decoration:none;">Homelab AI Portal</a>
    </div>
  </div>
</body></html>"""

    plain = _build_markdown_report(now_local, snap, report, model_used, elapsed)
    return subject, plain, html_body


def run_weekly_security(cfg: Config, dry_run: bool = False) -> dict[str, Any]:
    now_local = datetime.datetime.now(ZoneInfo(cfg.tz))
    snap = collect_security_snapshot(cfg)
    floor, floor_notes = evaluate_security_floor(cfg, snap)
    log.info("Weekly security snapshot collected (floor=%s, notes=%d)", floor, len(floor_notes))

    payload = {"deterministic_floor": floor, "deterministic_notes": floor_notes, **snap}
    user_prompt = "Generate this week's homelab security, backup & update rollup JSON:\n" + json.dumps(
        payload, separators=(",", ":")
    )

    try:
        raw, model_used, elapsed = chat_json(cfg, SECURITY_SYSTEM_PROMPT_TEMPLATE.replace("{fleet_context}", cfg.fleet_description()), user_prompt, num_predict=2400, temperature=0.2)
        status = str(raw.get("overall_status") or floor).upper().strip()
        if status not in STATUS_RANK:
            status = floor
        report = {
            "overall_status": _max_status(floor, status),
            "headline": str(raw.get("headline") or "Weekly security, backup & update summary.").strip(),
            "priority_actions": [a for a in (raw.get("priority_actions") or []) if isinstance(a, dict)],
            "trivy_overview": str(raw.get("trivy_overview") or "").strip(),
            "backups_and_av_summary": str(raw.get("backups_and_av_summary") or "").strip(),
            "updates_summary": str(raw.get("updates_summary") or "").strip(),
        }
    except Exception as exc:
        log.warning("Ollama failed for weekly security rollup: %s", exc)
        model_used, elapsed = "deterministic-fallback", 0.0
        report = {
            "overall_status": _max_status(floor, "AMBER"),
            "headline": f"Deterministic weekly security summary ({len(floor_notes)} note(s)); Ollama unreachable.",
            "priority_actions": [
                {"severity": "AMBER", "host": "fleet", "area": "Check", "title": n[:60], "summary": n, "next_step": "Review in Grafana / SSH."}
                for n in floor_notes
            ],
            "trivy_overview": "See Trivy counts table below.",
            "backups_and_av_summary": "See backup and ClamAV details below.",
            "updates_summary": "See WUD status on each host.",
        }

    md = _build_markdown_report(now_local, snap, report, model_used, elapsed)
    bs_url: str | None = None
    if not dry_run and cfg.bookstack_archive_enabled:
        bs = BookStackClient(cfg)
        if bs.configured:
            try:
                book = bs.ensure_book(
                    cfg.bookstack_reports_book,
                    "Automated weekly security rollups and wiki drift audits generated by fleet-ai.",
                )
                page_name = f"{now_local.strftime('%Y-%m-%d')} — Weekly Security & Backup Rollup"
                page = bs.upsert_page(int(book["id"]), page_name, md)
                bs_url = page.get("web_url")
            except Exception as exc:
                log.warning("BookStack archive failed: %s", exc)

    subject, plain_body, html_body = render_security_email(cfg, now_local, snap, report, model_used, elapsed, bs_url)

    try:
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        (cfg.data_dir / "last_weekly_security.html").write_text(html_body, encoding="utf-8")
        (cfg.data_dir / "last_weekly_security.md").write_text(md, encoding="utf-8")
    except Exception as exc:
        log.warning("Could not write weekly security artifacts: %s", exc)

    if dry_run:
        log.info("DRY RUN — skipping email/BookStack publish. Subject: %s", subject)
    else:
        send_email(cfg, subject, plain_body, html_body)

    return {
        "subject": subject,
        "status": report["overall_status"],
        "model_used": model_used,
        "elapsed": round(elapsed, 1),
        "bookstack_url": bs_url,
        "markdown": md,
    }

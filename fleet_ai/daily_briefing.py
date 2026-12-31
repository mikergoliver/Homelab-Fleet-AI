"""Phase 1: Daily Fleet Health & Loki Error Triage Briefing."""

from __future__ import annotations

import datetime
import html
import json
import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr
from typing import Any
from zoneinfo import ZoneInfo

from .collectors import collect_all
from .config import Config
from .ollama_client import chat_json

log = logging.getLogger("fleet_ai.daily")

STATUS_RANK = {"GREEN": 0, "AMBER": 1, "RED": 2}
CORE_CONTAINERS = {
    "adguardhome",
    "prometheus",
    "loki",
    "grafana",
    "ntfy",
    "uptime-kuma",
    "vaultwarden",
    "ollama",
    "open-webui",
    "bookstack",
    "bookstack_db",
    "restic-server",
}


def _max_status(a: str, b: str) -> str:
    return a if STATUS_RANK.get(a, 0) >= STATUS_RANK.get(b, 0) else b


def evaluate_snapshot(cfg: Config, snap: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    """Deterministically compute alert flags and minimum status floor (GREEN/AMBER/RED)."""
    flags: list[dict[str, Any]] = []
    floor = "GREEN"

    def add_flag(sev: str, host: str, component: str, title: str, detail: str, agy_prompt: str = "") -> None:
        nonlocal floor
        sev_u = sev.upper()
        floor = _max_status(floor, sev_u)
        flags.append(
            {
                "severity": sev_u,
                "host": host,
                "component": component,
                "title": title,
                "detail": detail,
                "agy_prompt": agy_prompt or f"Investigate {component} on {host}: {title}",
            }
        )

    # Collector failures
    for err in snap.get("collector_errors") or []:
        add_flag(
            "AMBER",
            "fleet",
            "collector",
            "Telemetry source unreachable",
            err,
            f"Check why fleet-ai telemetry collection failed: {err}",
        )

    # Prometheus host checks
    prom = snap.get("prometheus") or {}
    if not prom.get("error"):
        for h in prom.get("hosts") or []:
            host = h["host"]
            if not h.get("up"):
                add_flag(
                    "RED",
                    host,
                    "node-exporter",
                    f"{host} is unreachable in Prometheus",
                    f"node-exporter scrape for {host} is DOWN (up=0).",
                    f"Check host reachability, Tailscale, and node-exporter on {host}.",
                )
                continue

            for c in h.get("containers_non_running") or []:
                cname = c.get("name", "?")
                cstate = c.get("state", "unknown")
                sev = "RED" if cname in CORE_CONTAINERS else "AMBER"
                add_flag(
                    sev,
                    host,
                    cname,
                    f"Container {cname} is {cstate}",
                    f"Docker container '{cname}' on {host} is in state '{cstate}' instead of running.",
                    f"Check docker ps -a and logs for container {cname} on {host}.",
                )

            for d in h.get("disks") or []:
                pct = d.get("used_pct", 0.0)
                mp = d.get("mount", "?")
                free_gb = d.get("free_gb", 0.0)
                if pct >= cfg.disk_crit_pct:
                    add_flag(
                        "RED",
                        host,
                        f"disk:{mp}",
                        f"Disk {mp} critically full ({pct}%)",
                        f"{host}:{mp} is {pct}% used ({free_gb} GB free).",
                        f"Find what is filling {mp} on {host} (du -xhd2 {mp}).",
                    )
                elif pct >= cfg.disk_warn_pct:
                    add_flag(
                        "AMBER",
                        host,
                        f"disk:{mp}",
                        f"Disk {mp} getting full ({pct}%)",
                        f"{host}:{mp} is {pct}% used ({free_gb} GB free).",
                        f"Check top disk consumers on {host}:{mp}.",
                    )

            mem_pct = h.get("mem_used_pct")
            if mem_pct is not None:
                if mem_pct >= cfg.mem_crit_pct:
                    add_flag(
                        "RED",
                        host,
                        "memory",
                        f"Memory critically high ({mem_pct}%)",
                        f"{host} RAM usage is {mem_pct}% ({h.get('mem_avail_gb')} GB free).",
                        f"Check top memory consumers on {host}.",
                    )
                elif mem_pct >= cfg.mem_warn_pct:
                    add_flag(
                        "AMBER",
                        host,
                        "memory",
                        f"Memory elevated ({mem_pct}%)",
                        f"{host} RAM usage is {mem_pct}% ({h.get('mem_avail_gb')} GB free).",
                        f"Check memory usage on {host}.",
                    )

            temp = h.get("peak_temp_c")
            if temp is not None:
                if temp >= cfg.temp_crit_c:
                    add_flag(
                        "RED",
                        host,
                        "thermals",
                        f"High temperature ({temp}°C)",
                        f"{host} peak hwmon sensor is {temp}°C.",
                        f"Inspect sensors and top CPU/GPU processes on {host}.",
                    )
                elif temp >= cfg.temp_warn_c:
                    add_flag(
                        "AMBER",
                        host,
                        "thermals",
                        f"Warm temperature ({temp}°C)",
                        f"{host} peak hwmon sensor is {temp}°C.",
                        f"Check sensors and workload on {host}.",
                    )

            b_age = h.get("backup_age_days")
            if b_age is not None:
                if b_age >= cfg.backup_crit_days:
                    add_flag(
                        "RED",
                        host,
                        "backups",
                        f"Backup overdue ({b_age} days old)",
                        f"Last successful backup on {host} was {b_age} days ago ({h.get('backup_last_iso')}).",
                        f"Check backup cron logs and restic-backup.log on {host}.",
                    )
                elif b_age >= cfg.backup_warn_days:
                    add_flag(
                        "AMBER",
                        host,
                        "backups",
                        f"Backup aging ({b_age} days old)",
                        f"Last successful backup on {host} was {b_age} days ago ({h.get('backup_last_iso')}).",
                        f"Verify weekly backup ran cleanly on {host}.",
                    )

        dns = prom.get("dns_failover") or {}
        ag_hosts = dns.get("adguard_hosts") or []
        sync_hosts = dns.get("sync_hosts") or []
        if sync_hosts and len(ag_hosts) < 2:
            add_flag(
                "RED",
                "dns",
                "dns-failover",
                "AdGuard Home DNS redundancy degraded",
                f"adguardhome-sync is running on {sync_hosts}, but fewer than 2 adguardhome instances are active ({ag_hosts}).",
                "Check adguardhome containers across your DNS hosts.",
            )
        elif len(ag_hosts) >= 2 and not sync_hosts:
            add_flag(
                "AMBER",
                "dns",
                "adguardhome-sync",
                "AdGuard Home sync container not running",
                f"Multiple AdGuard Home instances are running ({ag_hosts}), but adguardhome-sync is not running.",
                "Check adguardhome-sync container logs.",
            )

    # Scrutiny S.M.A.R.T. checks
    scr = snap.get("scrutiny") or {}
    if not scr.get("error"):
        for drv in scr.get("drives") or []:
            if drv.get("status_code", 0) != 0:
                add_flag(
                    "RED",
                    drv["host"],
                    f"smart:{drv['device']}",
                    f"Drive S.M.A.R.T. alert on {drv['model']}",
                    f"{drv['host']} /dev/{drv['device']} ({drv['model']}) status: {drv['status']}.",
                    f"Inspect S.M.A.R.T. attributes for /dev/{drv['device']} on {drv['host']} in Scrutiny.",
                )
            dtemp = drv.get("temp_c")
            if dtemp is not None and dtemp >= cfg.drive_temp_warn_c:
                add_flag(
                    "AMBER",
                    drv["host"],
                    f"smart:{drv['device']}",
                    f"Drive running warm ({dtemp}°C)",
                    f"{drv['host']} /dev/{drv['device']} ({drv['model']}) is at {dtemp}°C.",
                    f"Check airflow and disk I/O on {drv['host']} /dev/{drv['device']}.",
                )

    # Uptime Kuma checks
    kuma = snap.get("uptime_kuma") or {}
    if not kuma.get("error"):
        for m in kuma.get("down_now") or []:
            add_flag(
                "RED",
                m.get("group", "fleet"),
                m.get("name", "monitor"),
                f"Uptime Kuma monitor DOWN: {m.get('name')}",
                f"{m.get('name')} ({m.get('group')}) is currently DOWN. Msg: {m.get('msg') or 'n/a'}",
                f"Check why {m.get('name')} is failing Uptime Kuma health check.",
            )
        for m in kuma.get("flapped_24h") or []:
            add_flag(
                "AMBER",
                m.get("group", "fleet"),
                m.get("name", "monitor"),
                f"Recent flaps on {m.get('name')} ({m.get('uptime_24h_pct')}% 24h)",
                f"{m.get('name')} had {m.get('recent_down_beats')} recent down heartbeat(s), 24h uptime {m.get('uptime_24h_pct')}%.",
                f"Check Loki logs for {m.get('name')} over the last 24h for restarts or timeouts.",
            )

    return floor, flags


SYSTEM_PROMPT_TEMPLATE = """You are a concise, no-fluff homelab SRE writing a daily morning status briefing.
Fleet context: {fleet_context}

You receive VERIFIED deterministic JSON telemetry, deterministic alert flags, and deduplicated 24h Loki error log clusters.

STRICT RULES:
1. Never invent metrics, hostnames, drives, or container names that are not in the input JSON.
2. Every item in `deterministic_flags` MUST appear in `needs_attention`.
3. For `loki.top_clusters`, triage the most relevant clusters (up to 10) into:
   - "action": real failure, crash loop, auth/DB error, or broken sync needing attention (ALSO add to `needs_attention` and set overall_status at least AMBER).
   - "watch": recurring warning worth keeping an eye on, not urgent today.
   - "noise": harmless background chatter (e.g., transient network/client hiccups, benign scanner probes, expected app chatter).
4. Keep every string short, plain-English, and ADHD-friendly (scannable in 20 seconds).
5. `overall_status` must be "GREEN", "AMBER", or "RED" and must NOT be lower than `deterministic_floor`.

Return ONLY valid JSON matching this exact schema:
{
  "overall_status": "GREEN" | "AMBER" | "RED",
  "headline": "One punchy sentence summarizing the whole fleet.",
  "needs_attention": [
    {
      "severity": "RED" | "AMBER",
      "host": "<hostname> | fleet",
      "component": "container or subsystem name",
      "title": "Short scannable title (max 8 words)",
      "summary": "1-2 short sentences explaining what is wrong and why it matters.",
      "suggested_action": "Concrete 1-sentence next step.",
      "agy_prompt": "Short prompt the operator can paste into Homelab AI Portal to investigate."
    }
  ],
  "loki_triage": [
    {
      "host": "<hostname>",
      "container": "container name",
      "count": 12,
      "verdict": "action" | "watch" | "noise",
      "explanation": "1 short plain-English sentence explaining what this error means."
    }
  ],
  "updates_and_backups_note": "1-2 concise sentences covering backup freshness and any pending/held-back WUD updates."
}"""


def build_offline_fallback(
    snap: dict[str, Any], floor: str, flags: list[dict[str, Any]], llm_error: str
) -> dict[str, Any]:
    """Deterministic fallback briefing if Ollama is unreachable."""
    status = _max_status(floor, "AMBER")
    needs: list[dict[str, Any]] = [
        {
            "severity": "AMBER",
            "host": "ollama",
            "component": "ollama",
            "title": "Local LLM unavailable (fallback summary)",
            "summary": f"Ollama could not be reached ({llm_error[:140]}), so this report was generated deterministically without AI log triage.",
            "suggested_action": "Check the Ollama container/service (docker ps / docker logs ollama).",
            "agy_prompt": "Check why Ollama failed during the morning fleet briefing.",
        }
    ]
    for f in flags:
        needs.append(
            {
                "severity": f["severity"],
                "host": f["host"],
                "component": f["component"],
                "title": f["title"],
                "summary": f["detail"],
                "suggested_action": "Inspect the affected host/service via Grafana or Homelab AI Portal.",
                "agy_prompt": f["agy_prompt"],
            }
        )

    loki_triage = []
    for c in ((snap.get("loki") or {}).get("top_clusters") or [])[:8]:
        loki_triage.append(
            {
                "host": c["host"],
                "container": c["container"],
                "count": c["count"],
                "verdict": "watch" if c.get("severe") else "noise",
                "explanation": c["sample"][:150],
            }
        )

    return {
        "overall_status": status,
        "headline": f"Deterministic fleet report ({len(flags)} metric flag(s)); local LLM was unreachable.",
        "needs_attention": needs,
        "loki_triage": loki_triage,
        "updates_and_backups_note": "See the vitals and WUD sections below for backup ages and pending updates.",
    }


def synthesize_briefing(
    cfg: Config, snap: dict[str, Any], floor: str, flags: list[dict[str, Any]]
) -> tuple[dict[str, Any], str, float]:
    """Ask local Ollama to synthesize the fleet briefing, enforcing deterministic guardrails."""
    llm_input = {
        "collected_at_utc": snap.get("collected_at_utc"),
        "deterministic_floor": floor,
        "deterministic_flags": flags,
        "prometheus": snap.get("prometheus"),
        "scrutiny": snap.get("scrutiny"),
        "uptime_kuma": snap.get("uptime_kuma"),
        "wud": snap.get("wud"),
        "loki": snap.get("loki"),
    }
    user_prompt = "Generate today's morning fleet briefing JSON from this telemetry:\n" + json.dumps(
        llm_input, separators=(",", ":")
    )

    try:
        result, model_used, elapsed = chat_json(cfg, SYSTEM_PROMPT_TEMPLATE.replace("{fleet_context}", cfg.fleet_description()), user_prompt, num_predict=3072, temperature=0.2)
    except Exception as exc:
        log.warning("Falling back to deterministic briefing: %s", exc)
        return build_offline_fallback(snap, floor, flags, str(exc)), "deterministic-fallback", 0.0

    # Sanitize and enforce deterministic floor
    raw_status = str(result.get("overall_status") or floor).upper().strip()
    if raw_status not in STATUS_RANK:
        raw_status = floor
    final_status = _max_status(floor, raw_status)

    needs = result.get("needs_attention")
    if not isinstance(needs, list):
        needs = []

    # Ensure no deterministic flag was dropped by the LLM
    existing_keys = {(str(n.get("host", "")).lower(), str(n.get("component", "")).lower()) for n in needs if isinstance(n, dict)}
    for f in flags:
        if (f["host"].lower(), f["component"].lower()) not in existing_keys:
            needs.append(
                {
                    "severity": f["severity"],
                    "host": f["host"],
                    "component": f["component"],
                    "title": f["title"],
                    "summary": f["detail"],
                    "suggested_action": "Inspect the affected service on the host.",
                    "agy_prompt": f["agy_prompt"],
                }
            )

    triage = result.get("loki_triage")
    if not isinstance(triage, list):
        triage = []

    if any(isinstance(t, dict) and str(t.get("verdict", "")).lower() == "action" for t in triage):
        final_status = _max_status(final_status, "AMBER")

    normalized = {
        "overall_status": final_status,
        "headline": str(result.get("headline") or "Morning fleet health summary.").strip(),
        "needs_attention": [n for n in needs if isinstance(n, dict)],
        "loki_triage": [t for t in triage if isinstance(t, dict)][:12],
        "updates_and_backups_note": str(result.get("updates_and_backups_note") or "").strip(),
    }
    return normalized, model_used, elapsed


def _fmt_pct(val: float | None) -> str:
    return f"{val:.0f}%" if val is not None else "—"


def _fmt_temp(val: float | None) -> str:
    return f"{val:.0f}°C" if val is not None else "—"


def _fmt_days(val: float | None) -> str:
    if val is None:
        return "—"
    if val < 1.0:
        return f"{val * 24:.0f}h"
    return f"{val:.1f}d"


def render_daily_email(
    cfg: Config,
    snap: dict[str, Any],
    brief: dict[str, Any],
    model_used: str,
    llm_seconds: float,
) -> tuple[str, str, str]:
    """Render ADHD-friendly HTML + plain-text email matching tech-briefing aesthetic."""
    now_local = datetime.datetime.now(ZoneInfo(cfg.tz))
    status = brief["overall_status"]

    status_styles = {
        "GREEN": {
            "emoji": "🟢",
            "pill_bg": "#dcfce7",
            "pill_fg": "#166534",
            "border": "#22c55e",
            "label": "ALL CLEAR",
        },
        "AMBER": {
            "emoji": "🟡",
            "pill_bg": "#fef3c7",
            "pill_fg": "#92400e",
            "border": "#f59e0b",
            "label": "ITEMS TO CHECK",
        },
        "RED": {
            "emoji": "🔴",
            "pill_bg": "#fee2e2",
            "pill_fg": "#991b1b",
            "border": "#ef4444",
            "label": "ACTION NEEDED",
        },
    }
    st = status_styles.get(status, status_styles["AMBER"])

    hosts = (snap.get("prometheus") or {}).get("hosts") or []
    total_containers = sum(h.get("containers_running", 0) for h in hosts)
    up_hosts = sum(1 for h in hosts if h.get("up"))
    date_short = now_local.strftime("%a %d %b")

    if status == "GREEN":
        subject = f"[Homelab Fleet] {st['emoji']} All Clear — {up_hosts}/{len(hosts)} hosts · {total_containers} containers ({date_short})"
    elif status == "AMBER":
        n_items = len(brief["needs_attention"])
        subject = f"[Homelab Fleet] {st['emoji']} {n_items} Item(s) to Check — {up_hosts}/{len(hosts)} hosts ({date_short})"
    else:
        first_title = brief["needs_attention"][0].get("title", "Fleet alert") if brief["needs_attention"] else "Fleet alert"
        subject = f"[Homelab Fleet] {st['emoji']} Action Needed: {first_title} ({date_short})"

    # --- Needs Attention / All Clear section ---
    needs = brief.get("needs_attention") or []
    if needs:
        cards = []
        for item in needs:
            sev = str(item.get("severity") or "AMBER").upper()
            ist = status_styles["RED"] if sev == "RED" else status_styles["AMBER"]
            host_lbl = html.escape(str(item.get("host") or "fleet"))
            comp_lbl = html.escape(str(item.get("component") or "system"))
            title = html.escape(str(item.get("title") or "Issue detected"))
            summary = html.escape(str(item.get("summary") or ""))
            action = html.escape(str(item.get("suggested_action") or ""))
            agy_prompt = html.escape(str(item.get("agy_prompt") or ""))

            prompt_html = ""
            if agy_prompt:
                prompt_html = (
                    f'<div style="margin-top:8px;padding:8px 10px;background:#f8fafc;border:1px dashed #cbd5e1;'
                    f'border-radius:6px;font-size:12px;color:#334155;">'
                    f'<span style="font-weight:700;color:#0f172a;">AI Portal prompt:</span> '
                    f'<code style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#1e293b;">{agy_prompt}</code> '
                    f'· <a href="{html.escape(cfg.portal_url)}" style="color:#2563eb;font-weight:600;text-decoration:none;">Open Portal →</a>'
                    f"</div>"
                )

            cards.append(
                f"""
                <div style="background:#ffffff;border:1px solid #e2e8f0;border-left:5px solid {ist['border']};
                            border-radius:10px;padding:14px 16px;margin:0 0 12px 0;">
                  <div style="margin:0 0 6px 0;">
                    <span style="display:inline-block;background:{ist['pill_bg']};color:{ist['pill_fg']};
                                 font-size:11px;font-weight:700;padding:2px 8px;border-radius:4px;margin-right:6px;">{sev}</span>
                    <span style="display:inline-block;background:#e2e8f0;color:#334155;
                                 font-size:11px;font-weight:700;padding:2px 8px;border-radius:4px;margin-right:6px;">{host_lbl}</span>
                    <span style="font-size:12px;color:#64748b;">{comp_lbl}</span>
                  </div>
                  <div style="font-size:15px;font-weight:700;color:#0f172a;margin:0 0 5px 0;">{title}</div>
                  <div style="font-size:13px;line-height:1.45;color:#334155;margin:0 0 6px 0;">{summary}</div>
                  {f'<div style="font-size:13px;color:#0f172a;"><strong>Next step:</strong> {action}</div>' if action else ''}
                  {prompt_html}
                </div>"""
            )
        attention_html = (
            '<div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;'
            'color:#475569;margin:16px 0 8px 2px;">Needs Attention</div>' + "".join(cards)
        )
    else:
        attention_html = (
            '<div style="background:#f0fdf4;border:1px solid #bbf7d0;border-left:5px solid #22c55e;'
            'border-radius:10px;padding:14px 16px;margin:0 0 14px 0;color:#166534;font-size:14px;">'
            "<strong>All Clear:</strong> No hosts down, no failed containers, all S.M.A.R.T. drives passed, "
            "and no actionable errors in the last 24 hours.</div>"
        )

    # --- 3-Host Vitals Table ---
    host_rows = []
    disk_bars = []
    for h in hosts:
        dot = "🟢" if h.get("up") else "🔴"
        top_disk = max((d["used_pct"] for d in h.get("disks") or []), default=None)
        non_run = len(h.get("containers_non_running") or [])
        c_str = f"{h.get('containers_running', 0)}" + (f" ({non_run} stopped)" if non_run else "")
        host_rows.append(
            f"""
            <tr>
              <td style="padding:8px 8px;border-bottom:1px solid #f1f5f9;font-weight:700;color:#0f172a;">{dot} {html.escape(h['host'])}</td>
              <td style="padding:8px 6px;border-bottom:1px solid #f1f5f9;color:#334155;">{_fmt_pct(h.get('cpu_1h_pct'))}</td>
              <td style="padding:8px 6px;border-bottom:1px solid #f1f5f9;color:#334155;">{_fmt_pct(h.get('mem_used_pct'))}</td>
              <td style="padding:8px 6px;border-bottom:1px solid #f1f5f9;color:#334155;">{_fmt_pct(top_disk)}</td>
              <td style="padding:8px 6px;border-bottom:1px solid #f1f5f9;color:#334155;">{_fmt_temp(h.get('peak_temp_c'))}</td>
              <td style="padding:8px 6px;border-bottom:1px solid #f1f5f9;color:#334155;">{html.escape(c_str)}</td>
              <td style="padding:8px 6px;border-bottom:1px solid #f1f5f9;color:#334155;">{_fmt_days(h.get('backup_age_days'))}</td>
            </tr>"""
        )
        for d in h.get("disks") or []:
            pct = d["used_pct"]
            bar_col = "#ef4444" if pct >= cfg.disk_crit_pct else ("#f59e0b" if pct >= cfg.disk_warn_pct else "#3b82f6")
            disk_bars.append(
                f'<div style="margin:0 0 6px 0;font-size:12px;color:#334155;">'
                f'<span style="font-weight:600;color:#0f172a;">{html.escape(h["host"])}:{html.escape(d["mount"])}</span> '
                f'— {pct:.0f}% used ({d["free_gb"]:.0f} GB free / {d["total_gb"]:.0f} GB)'
                f'<div style="background:#e2e8f0;height:6px;border-radius:4px;overflow:hidden;margin-top:3px;">'
                f'<div style="background:{bar_col};width:{min(100, pct):.0f}%;height:6px;"></div></div></div>'
            )

    vitals_html = f"""
    <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 16px;margin:0 0 14px 0;">
      <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;color:#475569;margin:0 0 10px 0;">
        Fleet Vitals ({len(hosts)} Server{"s" if len(hosts) != 1 else ""})
      </div>
      <table style="width:100%;border-collapse:collapse;font-size:13px;">
        <thead>
          <tr style="text-align:left;font-size:11px;color:#64748b;text-transform:uppercase;">
            <th style="padding:4px 8px;border-bottom:2px solid #e2e8f0;">Host</th>
            <th style="padding:4px 6px;border-bottom:2px solid #e2e8f0;">CPU 1h</th>
            <th style="padding:4px 6px;border-bottom:2px solid #e2e8f0;">RAM</th>
            <th style="padding:4px 6px;border-bottom:2px solid #e2e8f0;">Disk</th>
            <th style="padding:4px 6px;border-bottom:2px solid #e2e8f0;">Temp</th>
            <th style="padding:4px 6px;border-bottom:2px solid #e2e8f0;">Dockers</th>
            <th style="padding:4px 6px;border-bottom:2px solid #e2e8f0;">Backup</th>
          </tr>
        </thead>
        <tbody>{''.join(host_rows)}</tbody>
      </table>
      <div style="margin-top:12px;padding-top:10px;border-top:1px solid #f1f5f9;">
        {''.join(disk_bars)}
      </div>
    </div>"""

    # --- Scrutiny & Uptime Kuma & WUD compact card ---
    scr = snap.get("scrutiny") or {}
    drive_pills = []
    for drv in scr.get("drives") or []:
        ok = drv.get("status_code", 0) == 0
        bg = "#f0fdf4" if ok else "#fee2e2"
        fg = "#166534" if ok else "#991b1b"
        t_str = f" · {drv['temp_c']}°C" if drv.get("temp_c") is not None else ""
        drive_pills.append(
            f'<span style="display:inline-block;background:{bg};color:{fg};border:1px solid #e2e8f0;'
            f'font-size:11px;font-weight:600;padding:3px 8px;border-radius:6px;margin:0 6px 6px 0;">'
            f'{"✓" if ok else "✗"} {html.escape(drv["host"])}/{html.escape(drv["device"])}{t_str}</span>'
        )

    kuma = snap.get("uptime_kuma") or {}
    kuma_line = (
        f"{kuma.get('up_count', 0)}/{kuma.get('total_status_page', 0)} status-page endpoints UP"
        if not kuma.get("error")
        else f"Uptime Kuma check failed: {kuma.get('error')}"
    )

    wud_parts = []
    for wh in (snap.get("wud") or {}).get("hosts") or []:
        if wh.get("error"):
            wud_parts.append(f"{wh['host']}: err")
        else:
            maj = len(wh.get("major_held") or [])
            oth = len(wh.get("other_pending") or [])
            if maj or oth:
                names = [u["name"] for u in (wh.get("major_held") or []) + (wh.get("other_pending") or [])]
                wud_parts.append(f"{wh['host']}: {len(names)} pending ({', '.join(names[:4])})")
            else:
                wud_parts.append(f"{wh['host']}: up to date")
    wud_line = " · ".join(wud_parts) if wud_parts else "No WUD data"

    dns = (snap.get("prometheus") or {}).get("dns_failover") or {}
    ag_h = dns.get("adguard_hosts") or []
    sy_h = dns.get("sync_hosts") or []
    dns_line = (f"AdGuard active on {', '.join(ag_h)}" + (f" (sync on {', '.join(sy_h)})" if sy_h else "")) if ag_h else "Not configured"

    updates_note = brief.get("updates_and_backups_note") or ""
    infra_html = f"""
    <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 16px;margin:0 0 14px 0;">
      <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;color:#475569;margin:0 0 8px 0;">
        Storage, Uptime, DNS &amp; Updates
      </div>
      <div style="margin:0 0 8px 0;">{''.join(drive_pills) if drive_pills else '<span style="font-size:12px;color:#64748b;">No Scrutiny drive data</span>'}</div>
      <div style="font-size:13px;line-height:1.5;color:#334155;">
        <div><strong>Uptime Kuma:</strong> {html.escape(kuma_line)}</div>
        <div><strong>DNS Failover:</strong> {html.escape(dns_line)}</div>
        <div><strong>WUD Updates:</strong> {html.escape(wud_line)}</div>
        {f'<div style="margin-top:6px;color:#0f172a;">{html.escape(updates_note)}</div>' if updates_note else ''}
      </div>
    </div>"""

    # --- Loki 24h Error Log Triage ---
    loki = snap.get("loki") or {}
    per_host_err = loki.get("per_host_error_lines") or {}
    err_counts_str = " · ".join(f"{h}: {per_host_err.get(h, 0)}" for h in cfg.expected_hosts)
    triage_items = brief.get("loki_triage") or []

    verdict_badge = {
        "action": ("#fee2e2", "#991b1b", "ACTION"),
        "watch": ("#fef3c7", "#92400e", "WATCH"),
        "noise": ("#f1f5f9", "#475569", "NOISE"),
    }
    triage_rows = []
    for t in triage_items:
        v = str(t.get("verdict") or "noise").lower()
        bg, fg, lbl = verdict_badge.get(v, verdict_badge["noise"])
        triage_rows.append(
            f'<div style="padding:7px 0;border-bottom:1px solid #f1f5f9;font-size:13px;line-height:1.4;">'
            f'<span style="display:inline-block;background:{bg};color:{fg};font-size:10px;font-weight:700;'
            f'padding:2px 6px;border-radius:4px;margin-right:6px;">{lbl}</span>'
            f'<strong style="color:#0f172a;">{html.escape(str(t.get("host","?")))}/{html.escape(str(t.get("container","?")))}</strong> '
            f'<span style="color:#64748b;font-size:12px;">(×{html.escape(str(t.get("count","?")))})</span> — '
            f'<span style="color:#334155;">{html.escape(str(t.get("explanation","")))}</span></div>'
        )

    loki_html = f"""
    <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 16px;margin:0 0 14px 0;">
      <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;color:#475569;margin:0 0 4px 0;">
        Loki 24h Error Log Triage
      </div>
      <div style="font-size:12px;color:#64748b;margin:0 0 8px 0;">
        Matched lines ({html.escape(err_counts_str)}) · {loki.get('total_unique_clusters', 0)} unique cluster(s)
      </div>
      {''.join(triage_rows) if triage_rows else '<div style="font-size:13px;color:#166534;">No notable error clusters detected across all 3 hosts.</div>'}
    </div>"""

    # --- Full HTML ---
    html_body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{html.escape(subject)}</title>
</head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <div style="max-width:640px;margin:0 auto;padding:20px 12px;">
    <div style="background:#0f172a;color:#f8fafc;border-radius:12px;padding:20px 22px;margin-bottom:14px;">
      <div style="font-size:12px;text-transform:uppercase;letter-spacing:1px;color:#94a3b8;margin-bottom:6px;">
        {now_local.strftime('%A, %d %B %Y · %H:%M %Z')} · {len(hosts)}-Server Fleet
      </div>
      <div style="margin:0 0 8px 0;">
        <span style="display:inline-block;background:{st['pill_bg']};color:{st['pill_fg']};
                     font-size:11px;font-weight:800;letter-spacing:0.6px;padding:3px 9px;
                     border-radius:999px;vertical-align:middle;margin-right:8px;">{st['emoji']} {st['label']}</span>
        <span style="font-size:20px;font-weight:700;color:#ffffff;vertical-align:middle;">Homelab Fleet Briefing</span>
      </div>
      <div style="font-size:14px;line-height:1.45;color:#cbd5e1;">
        {html.escape(brief['headline'])}
      </div>
    </div>

    {attention_html}
    {vitals_html}
    {infra_html}
    {loki_html}

    <div style="text-align:center;font-size:12px;color:#64748b;padding:8px 0 4px 0;">
      <a href="{html.escape(cfg.grafana_url)}" style="color:#2563eb;text-decoration:none;margin:0 8px;">Grafana</a> ·
      <a href="{html.escape(cfg.kuma_public_url)}" style="color:#2563eb;text-decoration:none;margin:0 8px;">Uptime Kuma</a> ·
      <a href="{html.escape(cfg.scrutiny_public_url)}" style="color:#2563eb;text-decoration:none;margin:0 8px;">Scrutiny</a> ·
      <a href="{html.escape(cfg.portal_url)}" style="color:#2563eb;text-decoration:none;margin:0 8px;">Homelab AI Portal</a>
    </div>
    <div style="text-align:center;font-size:11px;color:#94a3b8;padding:4px 0 12px 0;">
      fleet-ai ({html.escape(cfg.instance_name)}) · Summarized locally by {html.escape(model_used)} ({llm_seconds:.1f}s)
    </div>
  </div>
</body>
</html>"""

    # --- Plain-text fallback ---
    plain_lines = [
        f"HOMELAB FLEET BRIEFING — {now_local.strftime('%A, %d %B %Y %H:%M %Z')}",
        f"STATUS: {status}",
        brief["headline"],
        "",
    ]
    if needs:
        plain_lines.append("NEEDS ATTENTION:")
        for item in needs:
            plain_lines.append(
                f"  [{item.get('severity')}] {item.get('host')}/{item.get('component')}: {item.get('title')}"
            )
            plain_lines.append(f"      {item.get('summary')}")
            if item.get("suggested_action"):
                plain_lines.append(f"      Next: {item.get('suggested_action')}")
        plain_lines.append("")
    plain_lines.append("HOST VITALS:")
    for h in hosts:
        top_disk = max((d["used_pct"] for d in h.get("disks") or []), default=None)
        plain_lines.append(
            f"  {h['host']}: {'UP' if h.get('up') else 'DOWN'} | CPU {_fmt_pct(h.get('cpu_1h_pct'))} | "
            f"RAM {_fmt_pct(h.get('mem_used_pct'))} | Disk {_fmt_pct(top_disk)} | "
            f"Temp {_fmt_temp(h.get('peak_temp_c'))} | Containers {h.get('containers_running', 0)} | "
            f"Backup {_fmt_days(h.get('backup_age_days'))}"
        )
    plain_lines.append("")
    plain_lines.append(f"LOKI 24H TRIAGE ({err_counts_str}):")
    if triage_items:
        for t in triage_items:
            plain_lines.append(
                f"  [{str(t.get('verdict','noise')).upper()}] {t.get('host')}/{t.get('container')} (x{t.get('count')}): {t.get('explanation')}"
            )
    else:
        plain_lines.append("  No notable error clusters.")
    plain_lines.append("")
    plain_lines.append(f"WUD: {wud_line}")
    plain_lines.append(f"Uptime Kuma: {kuma_line}")
    plain_lines.append(f"Generated locally by {model_used} ({llm_seconds:.1f}s) · Portal: {cfg.portal_url}")

    return subject, "\n".join(plain_lines), html_body


def send_email(cfg: Config, subject: str, plain_body: str, html_body: str) -> None:
    if not cfg.gmail_username or not cfg.gmail_app_password or not cfg.email_to:
        raise RuntimeError("Missing GMAIL_USERNAME, GMAIL_APP_PASSWORD, or EMAIL_TO in environment")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((cfg.email_from_name, cfg.gmail_username))
    msg["To"] = cfg.email_to
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")

    ctx = ssl.create_default_context()
    with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=30) as smtp:
        smtp.ehlo()
        smtp.starttls(context=ctx)
        smtp.ehlo()
        smtp.login(cfg.gmail_username, cfg.gmail_app_password)
        smtp.send_message(msg)
    log.info("Sent email '%s' to %s", subject, cfg.email_to)


def run_daily_briefing(cfg: Config, dry_run: bool = False) -> dict[str, Any]:
    """Execute full Phase 1 daily briefing pipeline."""
    log.info("Collecting fleet telemetry...")
    snap = collect_all(cfg)
    floor, flags = evaluate_snapshot(cfg, snap)
    log.info("Deterministic floor=%s flags=%d loki_clusters=%d", floor, len(flags), (snap.get("loki") or {}).get("total_unique_clusters", 0))

    brief, model_used, elapsed = synthesize_briefing(cfg, snap, floor, flags)
    subject, plain_body, html_body = render_daily_email(cfg, snap, brief, model_used, elapsed)

    # Persist latest artifacts for inspection
    try:
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        (cfg.data_dir / "last_daily_snapshot.json").write_text(json.dumps(snap, indent=2), encoding="utf-8")
        (cfg.data_dir / "last_daily_briefing.json").write_text(json.dumps(brief, indent=2), encoding="utf-8")
        (cfg.data_dir / "last_daily_briefing.html").write_text(html_body, encoding="utf-8")
    except Exception as exc:
        log.warning("Could not save debug artifacts to %s: %s", cfg.data_dir, exc)

    if dry_run:
        log.info("DRY RUN — skipping SMTP send. Subject: %s", subject)
    else:
        send_email(cfg, subject, plain_body, html_body)

    return {
        "subject": subject,
        "status": brief["overall_status"],
        "model_used": model_used,
        "llm_seconds": round(elapsed, 1),
        "flags_count": len(flags),
        "plain_preview": plain_body,
    }

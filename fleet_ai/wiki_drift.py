"""Phase 3 (Module D): Weekly Wiki Drift Detector (Deterministic Diff + Local LLM Polish) -> Gmail + BookStack."""

from __future__ import annotations

import datetime
import html
import json
import logging
import re
from typing import Any
from zoneinfo import ZoneInfo

from .bookstack_client import BookStackClient
from .collectors import _prom_query
from .config import Config
from .daily_briefing import send_email
from .ollama_client import chat_json

log = logging.getLogger("fleet_ai.wiki_drift")

SKIP_PAGE_KEYWORDS = (
    "fixes, outstanding",
    "hardware, network",
    "fleet hardware",
    "ansible",
    "guide for others",
    "rag integration",
)

DRIFT_SYSTEM_PROMPT = """You are a meticulous homelab documentation auditor checking ONE server's BookStack reference pages against deterministic live state.

You receive:
- `live_running_count` and exact `live_containers` (running on THIS host right now)
- `deterministic_missing_containers`: running containers whose exact name does NOT appear anywhere across THIS host's wiki pages
- `live_crontabs_human`: human-readable schedules already parsed from crontab
- `wiki_pages`: the full Markdown of THIS host's active reference pages

STRICT RULES:
1. NEVER report a container as missing if its name appears on ANY of this host's wiki pages (e.g., Applications OR Services). Start from `deterministic_missing_containers` for missing containers.
2. NEVER report a cron job as outdated if the time matches (e.g., 01:17 matches 01:17). Ignore missing log-file paths or internal container schedules like adguardhome-sync's built-in 10-minute timer.
3. DO report:
   - Containers in `deterministic_missing_containers` (missing_from_wiki)
   - Services/containers explicitly documented as currently running ON THIS HOST that are NOT in `live_containers` (stale_in_wiki) — ignoring items explicitly marked "(retired)", "(formerly)", or "(moved to ...)"
   - Clear factual mismatches in stated container counts vs `live_running_count`, or clearly wrong ports/hosts/schedules (outdated_detail)
4. Keep every item crisp and factual. If no real drift exists, return an empty `drift_items` list.

Return ONLY valid JSON matching this schema:
{
  "host_summary": "1 concise sentence summarizing documentation freshness for this host.",
  "drift_items": [
    {
      "category": "missing_from_wiki" | "stale_in_wiki" | "outdated_detail",
      "page_title": "Exact BookStack page title",
      "item": "Container, service, or detail name",
      "finding": "1-2 short sentences describing the exact factual mismatch.",
      "suggested_edit": "1 concise sentence describing what to update on that page."
    }
  ]
}"""


def _cron_to_human(line: str) -> str:
    """Convert standard 5-field cron line into an unambiguous human-readable string."""
    parts = line.split(None, 5)
    if len(parts) < 6:
        return line
    minute, hour, dom, mon, dow, cmd = parts
    dow_names = {"0": "Sun", "1": "Mon", "2": "Tue", "3": "Wed", "4": "Thu", "5": "Fri", "6": "Sat", "7": "Sun"}
    if minute == "*" and hour == "*":
        sched = "Every minute"
    elif minute.startswith("*/") and hour == "*":
        sched = f"Every {minute[2:]} min"
    elif minute.isdigit() and hour.isdigit():
        t = f"{int(hour):02d}:{int(minute):02d}"
        if dom == "*" and mon == "*" and dow == "*":
            sched = f"Daily at {t}"
        elif dom == "*" and mon == "*" and dow in dow_names:
            sched = f"Weekly {dow_names[dow]} at {t}"
        elif dom.isdigit() and mon == "*" and dow == "*":
            sched = f"Monthly day {dom} at {t}"
        else:
            sched = f"At {t} (dom={dom} mon={mon} dow={dow})"
    else:
        sched = f"cron({minute} {hour} {dom} {mon} {dow})"
    # Strip trailing redirect noise for clarity
    cmd_clean = re.sub(r"\s*>>.*$", "", cmd).strip()
    return f"{sched}: {cmd_clean}"


def _collect_live_host_inventory(cfg: Config) -> dict[str, dict[str, Any]]:
    inv: dict[str, dict[str, Any]] = {
        h: {"host": h, "containers": [], "crontab_human": []} for h in cfg.expected_hosts
    }
    seen: dict[str, set[str]] = {h: set() for h in cfg.expected_hosts}

    for item in _prom_query(cfg, "docker_container_info"):
        m = item.get("metric") or {}
        inst = m.get("instance", "")
        cname = m.get("name", "")
        state = (m.get("state") or "").lower()
        if inst not in inv or not cname or state != "running":
            continue
        if cname in seen[inst]:
            continue
        seen[inst].add(cname)
        inv[inst]["containers"].append({"name": cname, "image": m.get("image", "")})

    snap_root = cfg.data_dir / "host-snapshots"
    for h in cfg.expected_hosts:
        inv[h]["containers"].sort(key=lambda c: c["name"])
        cron_path = snap_root / h / "crontab.txt"
        if cron_path.exists():
            lines = [
                _cron_to_human(l.strip())
                for l in cron_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if l.strip() and not l.strip().startswith("#")
            ]
            inv[h]["crontab_human"] = lines

    return inv


def _fetch_host_wiki_pages(cfg: Config, bs: BookStackClient) -> dict[str, list[dict[str, str]]]:
    books = bs.list_books()
    book_slug_to_id = {str(b.get("slug") or "").lower(): int(b["id"]) for b in books}
    pages_by_host: dict[str, list[dict[str, str]]] = {h: [] for h in cfg.expected_hosts}

    for host in cfg.expected_hosts:
        bid = book_slug_to_id.get(host.lower())
        if not bid:
            continue
        for p_meta in bs.list_pages(book_id=bid):
            title = str(p_meta.get("name") or "")
            if any(k in title.lower() for k in SKIP_PAGE_KEYWORDS):
                continue
            full = bs.get_page(int(p_meta["id"]))
            md = str(full.get("markdown") or full.get("html") or "")
            pages_by_host[host].append(
                {
                    "title": title,
                    "updated_at": str(p_meta.get("updated_at") or "")[:10],
                    "markdown": md[:14000],
                }
            )
    return pages_by_host


def _build_drift_markdown(
    now_local: datetime.datetime,
    results: list[dict[str, Any]],
    total_items: int,
    model_used: str,
    total_elapsed: float,
) -> str:
    lines = [
        f"# Weekly Wiki Drift Audit — {now_local.strftime('%Y-%m-%d')}",
        "",
        f"**Findings:** {total_items} drift item(s) across {len(results)} hosts  ",
        f"**Generated:** {now_local.strftime('%A, %d %B %Y %H:%M %Z')} · Model: `{model_used}` ({total_elapsed:.1f}s)",
        "",
    ]
    for r in results:
        lines.append(f"## `{r['host']}`")
        lines.append(f"*{r.get('host_summary', '')}*")
        lines.append("")
        items = r.get("drift_items") or []
        if not items:
            lines.append("- No factual drift detected.")
        else:
            for it in items:
                lines.append(
                    f"- **[{it.get('category','drift')}] `{it.get('page_title','?')}` — `{it.get('item','?')}`**: "
                    f"{it.get('finding','')}  \n  *Suggested edit:* {it.get('suggested_edit','')}"
                )
        lines.append("")
    return "\n".join(lines)


def render_drift_email(
    cfg: Config,
    now_local: datetime.datetime,
    results: list[dict[str, Any]],
    total_items: int,
    model_used: str,
    total_elapsed: float,
    bookstack_url: str | None = None,
) -> tuple[str, str, str]:
    if total_items == 0:
        emoji, pill_bg, pill_fg, label = "🟢", "#dcfce7", "#166534", "UP TO DATE"
        subject = f"[Homelab Wiki] 🟢 Docs Up to Date — 0 drift items ({now_local.strftime('%d %b %Y')})"
        headline = "All reference wiki pages match live deployed containers and crontabs across the fleet."
    else:
        emoji, pill_bg, pill_fg, label = "📝", "#fef3c7", "#92400e", f"{total_items} DRIFT ITEM(S)"
        subject = f"[Homelab Wiki] 📝 {total_items} Doc Update(s) Suggested ({now_local.strftime('%d %b %Y')})"
        headline = f"Found {total_items} factual difference(s) between live fleet state and your BookStack reference pages."

    cat_styles = {
        "missing_from_wiki": ("#dbeafe", "#1e40af", "MISSING FROM WIKI", "#3b82f6"),
        "stale_in_wiki": ("#fee2e2", "#991b1b", "STALE IN WIKI", "#ef4444"),
        "outdated_detail": ("#fef3c7", "#92400e", "OUTDATED DETAIL", "#f59e0b"),
    }

    host_blocks = []
    for r in results:
        items = r.get("drift_items") or []
        item_rows = []
        for it in items:
            cat = str(it.get("category") or "outdated_detail").lower()
            bg, fg, lbl, border = cat_styles.get(cat, cat_styles["outdated_detail"])
            item_rows.append(
                f"""
                <div style="border-left:4px solid {border};padding:8px 12px;margin:0 0 10px 0;background:#f8fafc;border-radius:0 6px 6px 0;">
                  <div style="margin:0 0 4px 0;">
                    <span style="display:inline-block;background:{bg};color:{fg};font-size:10px;font-weight:700;padding:2px 6px;border-radius:4px;margin-right:6px;">{lbl}</span>
                    <strong style="font-size:13px;color:#0f172a;">{html.escape(str(it.get('page_title','?')))}</strong>
                    <span style="font-size:12px;color:#64748b;"> · {html.escape(str(it.get('item','?')))}</span>
                  </div>
                  <div style="font-size:13px;line-height:1.45;color:#334155;margin:0 0 4px 0;">{html.escape(str(it.get('finding','')))}</div>
                  <div style="font-size:12px;color:#0f172a;"><strong>Edit:</strong> {html.escape(str(it.get('suggested_edit','')))}</div>
                </div>"""
            )
        host_blocks.append(
            f"""
            <div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 16px;margin:0 0 14px 0;">
              <div style="font-size:15px;font-weight:700;color:#0f172a;margin:0 0 4px 0;">{html.escape(r['host'])}</div>
              <div style="font-size:12px;color:#64748b;margin:0 0 10px 0;">{html.escape(r.get('host_summary',''))}</div>
              {''.join(item_rows) if item_rows else '<div style="font-size:13px;color:#166534;">✓ Wiki matches live state cleanly.</div>'}
            </div>"""
        )

    bs_btn = (
        f'<div style="text-align:center;margin:10px 0;"><a href="{html.escape(bookstack_url)}" '
        f'style="display:inline-block;background:#0f172a;color:#ffffff;font-size:13px;font-weight:600;'
        f'padding:8px 16px;border-radius:8px;text-decoration:none;">View Archived Audit in BookStack →</a></div>'
        if bookstack_url
        else ""
    )

    html_body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:0;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <div style="max-width:640px;margin:0 auto;padding:20px 12px;">
    <div style="background:#0f172a;color:#f8fafc;border-radius:12px;padding:20px 22px;margin-bottom:14px;">
      <div style="font-size:12px;text-transform:uppercase;letter-spacing:1px;color:#94a3b8;margin-bottom:6px;">
        {now_local.strftime('%A, %d %B %Y · %H:%M %Z')} · Weekly Docs Audit
      </div>
      <div style="margin:0 0 8px 0;">
        <span style="display:inline-block;background:{pill_bg};color:{pill_fg};font-size:11px;font-weight:800;padding:3px 9px;border-radius:999px;margin-right:8px;">{emoji} {label}</span>
        <span style="font-size:20px;font-weight:700;color:#ffffff;">Homelab Wiki Drift Check</span>
      </div>
      <div style="font-size:14px;line-height:1.45;color:#cbd5e1;">{html.escape(headline)}</div>
    </div>
    {''.join(host_blocks)}
    {bs_btn}
    <div style="text-align:center;font-size:11px;color:#94a3b8;padding:4px 0 12px 0;">
      fleet-ai ({html.escape(cfg.instance_name)}) · Audited locally by {html.escape(model_used)} ({total_elapsed:.1f}s) ·
      <a href="{html.escape(cfg.bookstack_url)}" style="color:#2563eb;text-decoration:none;">Open BookStack</a>
    </div>
  </div>
</body></html>"""

    plain = _build_drift_markdown(now_local, results, total_items, model_used, total_elapsed)
    return subject, plain, html_body


def run_wiki_drift(cfg: Config, dry_run: bool = False) -> dict[str, Any]:
    now_local = datetime.datetime.now(ZoneInfo(cfg.tz))
    bs = BookStackClient(cfg)
    if not bs.configured:
        raise RuntimeError("BookStack API credentials not configured for wiki drift check")

    live_inv = _collect_live_host_inventory(cfg)
    wiki_pages = _fetch_host_wiki_pages(cfg, bs)

    results: list[dict[str, Any]] = []
    model_used = cfg.ollama_model
    total_elapsed = 0.0

    for host in cfg.expected_hosts:
        pages = wiki_pages.get(host) or []
        if not pages:
            results.append({"host": host, "host_summary": "No reference pages found in BookStack.", "drift_items": []})
            continue

        all_wiki_text = "\n".join(p["markdown"] for p in pages).lower()
        containers = live_inv[host]["containers"]
        missing_det = [
            c["name"]
            for c in containers
            if c["name"].lower() not in all_wiki_text
            and c["name"].replace("_", "-").lower() not in all_wiki_text
            and c["name"].replace("-", " ").lower() not in all_wiki_text
        ]

        payload = {
            "host": host,
            "live_running_count": len(containers),
            "live_containers": containers,
            "deterministic_missing_containers": missing_det,
            "live_crontabs_human": live_inv[host]["crontab_human"],
            "wiki_pages": pages,
        }
        prompt = f"Audit BookStack documentation drift for host `{host}`:\n" + json.dumps(
            payload, separators=(",", ":")
        )
        try:
            raw, model_used, elapsed = chat_json(cfg, DRIFT_SYSTEM_PROMPT, prompt, num_predict=2048, temperature=0.1)
            total_elapsed += elapsed
            items = [i for i in (raw.get("drift_items") or []) if isinstance(i, dict) and "no change needed" not in str(i.get("suggested_edit", "")).lower() and "no mismatch" not in str(i.get("finding", "")).lower()]
            results.append(
                {
                    "host": host,
                    "host_summary": str(raw.get("host_summary") or f"Audited {len(pages)} page(s).").strip(),
                    "drift_items": items,
                }
            )
        except Exception as exc:
            log.warning("Wiki drift LLM call failed for %s: %s", host, exc)
            results.append(
                {
                    "host": host,
                    "host_summary": f"Audit skipped due to Ollama error: {str(exc)[:100]}",
                    "drift_items": [],
                }
            )

    total_items = sum(len(r.get("drift_items") or []) for r in results)
    md = _build_drift_markdown(now_local, results, total_items, model_used, total_elapsed)

    bs_url: str | None = None
    if not dry_run and cfg.bookstack_archive_enabled:
        try:
            book = bs.ensure_book(
                cfg.bookstack_reports_book,
                "Automated weekly security rollups and wiki drift audits generated by fleet-ai.",
            )
            page_name = f"{now_local.strftime('%Y-%m-%d')} — Weekly Wiki Drift Audit"
            page = bs.upsert_page(int(book["id"]), page_name, md)
            bs_url = page.get("web_url")
        except Exception as exc:
            log.warning("BookStack archive failed for wiki drift: %s", exc)

    subject, plain_body, html_body = render_drift_email(
        cfg, now_local, results, total_items, model_used, total_elapsed, bs_url
    )

    try:
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        (cfg.data_dir / "last_wiki_drift.html").write_text(html_body, encoding="utf-8")
        (cfg.data_dir / "last_wiki_drift.md").write_text(md, encoding="utf-8")
    except Exception as exc:
        log.warning("Could not write wiki drift artifacts: %s", exc)

    if dry_run:
        log.info("DRY RUN — skipping email/BookStack publish. Subject: %s", subject)
    else:
        send_email(cfg, subject, plain_body, html_body)

    return {
        "subject": subject,
        "total_items": total_items,
        "model_used": model_used,
        "elapsed": round(total_elapsed, 1),
        "bookstack_url": bs_url,
        "markdown": md,
    }

"""Phase 2: Live ntfy Alert Explainer (passive stream listener -> local LLM triage)."""

from __future__ import annotations

import base64
import collections
import datetime
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .collectors import ANSI_RE, _http_get_json, _prom_query, _to_float
from .config import Config
from .ollama_client import chat_json

log = logging.getLogger("fleet_ai.ntfy_triage")

IP_RE = re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|100\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")

# Skip Uptime Kuma parent group roll-up monitors (avoid double-triaging child + parent)
GROUP_MONITOR_SUFFIXES = (" containers", " web interfaces")

SELF_TAGS = {"robot", "ai-triage"}
RECOVERY_TAGS = {"green_circle", "white_check_mark"}
ALERT_KEYWORDS_RE = re.compile(
    r"(?i)(\bdown\b|\bfailed\b|\bfailing\b|\berror\b|\bcritical\b|\btimeout\b|\balert\b|\boffline\b|\bunreachable\b|\bpanic\b|\bcrash\b|\[test-triage\])"
)

TRIAGE_SYSTEM_PROMPT_TEMPLATE = """You are a concise homelab incident responder triaging a live alert.
Fleet context: {fleet_context}

You receive the raw alert plus verified live context (recent Loki container logs, Prometheus host vitals, and/or AdGuard Home DNS query logs for a LAN IP).

STRICT RULES:
1. Base your explanation ONLY on the alert and context provided. Never invent log lines or DNS queries.
2. Keep it ultra-scannable for a mobile phone push notification (max 2 short sentences for likely_cause, 1 sentence for next_step).
3. For NetAlertX "New Device" alerts: check whether the MAC is locally administered (randomized, typical of phones/tablets) and use the AdGuard DNS domains (if present) to identify the likely device type (e.g., Apple iPhone/iPad, Windows PC, smart TV, IoT).
4. For OpenCanary alerts: note the decoy port touched, the source IP, and what AdGuard DNS queries suggest about the device, plus whether it looks like normal LAN scanning or suspicious probing.
5. For container/service Down alerts: pinpoint the specific error from Loki logs (if found) or host resource pressure (RAM/disk/temp) from Prometheus.

Return ONLY valid JSON matching this schema:
{
  "severity": "HIGH" | "MEDIUM" | "LOW",
  "short_title": "4-7 word summary of the issue",
  "likely_cause": "1-2 short plain-English sentences explaining what happened.",
  "next_step": "1 concrete command or action to take next.",
  "is_benign": true | false
}"""


def should_triage(msg: dict[str, Any]) -> tuple[bool, str]:
    """Decide whether an incoming ntfy event should be triaged. Returns (bool, reason)."""
    if msg.get("event") != "message":
        return False, "non-message event"

    topic = str(msg.get("topic") or "").lower().strip()
    title = str(msg.get("title") or "").strip()
    body = str(msg.get("message") or "").strip()
    tags = {str(t).lower() for t in (msg.get("tags") or [])}

    # Anti-loop guard: never triage our own messages
    if tags & SELF_TAGS or title.lower().startswith("ai triage:"):
        return False, "self-triage message"

    # Never triage explicit recovery / OK notifications
    title_l = title.lower()
    if (tags & RECOVERY_TAGS) and "[test-triage]" not in title_l:
        return False, "recovery/ok tag"
    if re.search(r"\bup\s*\[uptime-kuma\]", title_l):
        return False, "uptime-kuma recovery"

    # Skip Uptime Kuma parent group rollups to avoid duplicate alerts
    if any(title_l.endswith(gs) or f"{gs} " in title_l for gs in GROUP_MONITOR_SUFFIXES):
        return False, "uptime-kuma group rollup"

    # Topic-specific triggers
    if topic == "opencanary":
        return True, "opencanary alert"
    if topic == "netalertx":
        if any(k in (title_l + " " + body.lower()) for k in ("new device", "down", "alert", "unknown", "[test-triage]")):
            return True, "netalertx device event"
        return False, "netalertx non-alert"

    # Default (homelab): trigger on failure/down indicators
    if "red_circle" in tags or "rotating_light" in tags or "skull" in tags:
        return True, "alert tag"
    if ALERT_KEYWORDS_RE.search(title) or ALERT_KEYWORDS_RE.search(body[:300]):
        return True, "alert keyword"
    return False, "informational message"


def _lookup_container_in_prometheus(cfg: Config, text_lower: str) -> tuple[str | None, str | None]:
    """Dynamically map a service name mentioned in an alert to (host, container) via Prometheus."""
    try:
        for item in _prom_query(cfg, "docker_container_info"):
            m = item.get("metric") or {}
            inst = (m.get("instance") or "").strip()
            cname = (m.get("name") or "").strip()
            if not inst or not cname:
                continue
            cname_l = cname.lower()
            if cname_l in text_lower or cname_l.replace("_", " ") in text_lower or cname_l.replace("-", " ") in text_lower:
                return inst, cname
    except Exception:
        pass
    return None, None


def _extract_host_container(
    title: str, body: str, expected_hosts: list[str], cfg: Config | None = None
) -> tuple[str | None, str | None]:
    """Parse (host, container) from Uptime Kuma titles like 'server1 / jellyfin Down [Uptime-Kuma]'."""
    if expected_hosts:
        hosts_re = "|".join(re.escape(h) for h in expected_hosts)
        m = re.match(rf"^\s*(?:\[[^\]]+\]\s*)?({hosts_re})\s*/\s*([a-zA-Z0-9_.-]+)", title, re.IGNORECASE)
        if m:
            return m.group(1).lower(), m.group(2)

    combined = f"{title} {body[:200]}".lower()
    if cfg is not None:
        h_dyn, c_dyn = _lookup_container_in_prometheus(cfg, combined)
        if h_dyn:
            return h_dyn, c_dyn

    for h in expected_hosts:
        if h.lower() in combined:
            return h, None
    return None, None


def _entity_key(msg: dict[str, Any], expected_hosts: list[str]) -> str:
    topic = str(msg.get("topic") or "unknown").lower()
    title = str(msg.get("title") or "")
    body = str(msg.get("message") or "")

    if topic in ("netalertx", "opencanary"):
        ip_m = IP_RE.search(body) or IP_RE.search(title)
        mac_m = MAC_RE.search(body)
        ident = (ip_m.group(0) if ip_m else "") or (mac_m.group(0) if mac_m else title[:40])
        return f"{topic}:{ident.lower()}"

    host, container = _extract_host_container(title, body, expected_hosts)
    if host and container:
        return f"{topic}:{host}/{container.lower()}"
    if host:
        return f"{topic}:{host}"
    return f"{topic}:{re.sub(r'[^a-z0-9]+', '_', title.lower())[:40]}"


def _fetch_loki_tail(cfg: Config, host: str, container: str | None, minutes: int = 30, limit: int = 50) -> list[str]:
    end_ns = int(time.time() * 1e9)
    start_ns = int((time.time() - minutes * 60) * 1e9)
    if container:
        selector = f'{{host="{host}", container="{container}"}}'
    else:
        selector = f'{{host="{host}", container!="loki", container!="fleet-ai"}} |~ "(?i)(error|fatal|panic|oom|failed)"'

    qs = urllib.parse.urlencode(
        {
            "query": selector,
            "start": str(start_ns),
            "end": str(end_ns),
            "limit": str(limit),
            "direction": "backward",
        }
    )
    try:
        data = _http_get_json(f"{cfg.loki_url}/loki/api/v1/query_range?{qs}", timeout=10)
    except Exception as exc:
        return [f"(Loki lookup failed: {exc})"]

    lines: list[tuple[int, str]] = []
    for stream in (data.get("data") or {}).get("result") or []:
        cname = (stream.get("stream") or {}).get("container") or ""
        for ts_str, raw in stream.get("values") or []:
            clean = ANSI_RE.sub("", raw).strip()
            if not clean:
                continue
            prefix = f"[{cname}] " if (not container and cname) else ""
            lines.append((int(ts_str), f"{prefix}{clean[:220]}"))
    lines.sort(key=lambda x: x[0])
    return [line for _, line in lines[-35:]]


def _fetch_host_vitals(cfg: Config, host: str) -> dict[str, Any]:
    out: dict[str, Any] = {"host": host}
    try:
        res = _prom_query(cfg, f'up{{job="node", instance="{host}"}}')
        out["up"] = bool(res and _to_float((res[0].get("value") or [None, None])[1]) == 1.0)

        tot = _prom_query(cfg, f'node_memory_MemTotal_bytes{{instance="{host}"}}')
        avail = _prom_query(cfg, f'node_memory_MemAvailable_bytes{{instance="{host}"}}')
        if tot and avail:
            t_v = _to_float(tot[0]["value"][1])
            a_v = _to_float(avail[0]["value"][1])
            if t_v and a_v is not None:
                out["mem_used_pct"] = round(((t_v - a_v) / t_v) * 100.0, 1)

        temp = _prom_query(cfg, f'max(node_hwmon_temp_celsius{{instance="{host}"}})')
        if temp:
            tv = _to_float(temp[0]["value"][1])
            if tv is not None:
                out["peak_temp_c"] = round(tv, 1)

        load = _prom_query(cfg, f'node_load5{{instance="{host}"}}')
        if load:
            lv = _to_float(load[0]["value"][1])
            if lv is not None:
                out["load_5m"] = round(lv, 2)
    except Exception as exc:
        out["prometheus_error"] = str(exc)
    return out


def _fetch_adguard_dns_for_ip(cfg: Config, ip: str, limit: int = 30) -> dict[str, Any]:
    if not cfg.adguard_password:
        return {"note": "AdGuard credentials not configured"}
    token = base64.b64encode(f"{cfg.adguard_user}:{cfg.adguard_password}".encode("utf-8")).decode("ascii")
    qs = urllib.parse.urlencode({"search": ip, "limit": str(limit)})
    try:
        data = _http_get_json(
            f"{cfg.adguard_url}/control/querylog?{qs}",
            headers={"Authorization": f"Basic {token}"},
            timeout=8,
        )
    except Exception as exc:
        return {"error": str(exc)}

    domains: collections.Counter[str] = collections.Counter()
    blocked_count = 0
    for entry in data.get("data") or []:
        if entry.get("client") != ip:
            continue
        q = (entry.get("question") or {}).get("name") or ""
        if q:
            domains[q] += 1
        if str(entry.get("reason") or "").startswith("Filtered"):
            blocked_count += 1

    return {
        "ip": ip,
        "recent_queries_matched": sum(domains.values()),
        "blocked_queries": blocked_count,
        "top_domains": [{"domain": d, "count": c} for d, c in domains.most_common(12)],
    }


def gather_alert_context(cfg: Config, msg: dict[str, Any]) -> dict[str, Any]:
    topic = str(msg.get("topic") or "").lower()
    title = str(msg.get("title") or "")
    body = str(msg.get("message") or "")

    ctx: dict[str, Any] = {
        "topic": topic,
        "title": title,
        "message": body[:1000],
        "tags": msg.get("tags") or [],
        "priority": msg.get("priority"),
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }

    if topic in ("opencanary", "netalertx"):
        ips = list(dict.fromkeys(IP_RE.findall(body) + IP_RE.findall(title)))
        macs = list(dict.fromkeys(MAC_RE.findall(body)))
        ctx["extracted_ips"] = ips[:3]
        ctx["extracted_macs"] = macs[:3]
        if ips:
            ctx["adguard_dns_lookup"] = _fetch_adguard_dns_for_ip(cfg, ips[0])
        if topic == "opencanary":
            oc_host, _ = _lookup_container_in_prometheus(cfg, "opencanary")
            if oc_host:
                ctx["recent_opencanary_logs"] = _fetch_loki_tail(cfg, oc_host, "opencanary", minutes=15, limit=20)
        return ctx

    host, container = _extract_host_container(title, body, cfg.expected_hosts, cfg)
    ctx["parsed_host"] = host
    ctx["parsed_container"] = container
    if host:
        ctx["host_vitals"] = _fetch_host_vitals(cfg, host)
        ctx["recent_loki_logs"] = _fetch_loki_tail(cfg, host, container, minutes=30, limit=50)
    return ctx


def _publish_triage(cfg: Config, topic: str, triage: dict[str, Any], model_used: str, elapsed: float) -> None:
    sev = str(triage.get("severity") or "MEDIUM").upper()
    short_title = str(triage.get("short_title") or "Incident Triage").strip()
    likely_cause = str(triage.get("likely_cause") or "").strip()
    next_step = str(triage.get("next_step") or "").strip()
    is_benign = bool(triage.get("is_benign", False))

    if is_benign:
        tag_str = "robot,information_source"
        priority = "2"
    elif sev == "HIGH":
        tag_str = "robot,rotating_light"
        priority = "4" if topic == "opencanary" else "3"
    elif sev == "MEDIUM":
        tag_str = "robot,mag"
        priority = "3"
    else:
        tag_str = "robot,information_source"
        priority = "2"

    lines = [f"Cause: {likely_cause}"]
    if next_step:
        lines.append(f"Next: {next_step}")
    lines.append(f"— {model_used} ({elapsed:.1f}s)")
    payload_body = "\n".join(lines).encode("utf-8")

    second_btn = (
        f"view, Open NetAlertX, {cfg.netalertx_public_url}"
        if topic == "netalertx"
        else f"view, Open Grafana, {cfg.grafana_url}"
    )
    btns = []
    if cfg.portal_url:
        btns.append(f"view, Open AI Portal, {cfg.portal_url}")
    if topic == "netalertx" and cfg.netalertx_public_url:
        btns.append(f"view, Open NetAlertX, {cfg.netalertx_public_url}")
    elif cfg.grafana_url:
        btns.append(f"view, Open Grafana, {cfg.grafana_url}")
    actions = "; ".join(btns)

    req = urllib.request.Request(
        f"{cfg.ntfy_url}/{urllib.parse.quote(topic)}",
        data=payload_body,
        method="POST",
        headers={
            "Title": f"AI Triage: {short_title}"[:120],
            "Priority": priority,
            "Tags": tag_str,
                        "X-Fleet-AI": "1",
            **({"Actions": actions} if actions else {}),
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()
    log.info("Published AI triage to ntfy/%s: %s (sev=%s)", topic, short_title, sev)


def triage_message(cfg: Config, msg: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    """Gather context, run local LLM triage, and publish follow-up to ntfy."""
    topic = str(msg.get("topic") or "homelab").lower()
    ctx = gather_alert_context(cfg, msg)
    user_prompt = "Triage this live homelab alert using the attached context:\n" + json.dumps(
        ctx, separators=(",", ":")
    )

    try:
        triage, model_used, elapsed = chat_json(
            cfg, TRIAGE_SYSTEM_PROMPT_TEMPLATE.replace("{fleet_context}", cfg.fleet_description()), user_prompt, num_predict=600, temperature=0.15
        )
    except Exception as exc:
        log.warning("Ollama triage failed: %s", exc)
        triage = {
            "severity": "MEDIUM",
            "short_title": "Local LLM unavailable for triage",
            "likely_cause": f"Alert received on {topic}, but Ollama could not be reached ({str(exc)[:100]}).",
            "next_step": "Inspect the alert directly in Uptime Kuma, Grafana, or Homelab AI Portal.",
            "is_benign": False,
        }
        model_used = "fallback"
        elapsed = 0.0

    if not dry_run:
        _publish_triage(cfg, topic, triage, model_used, elapsed)

    return {
        "topic": topic,
        "context": ctx,
        "triage": triage,
        "model_used": model_used,
        "elapsed": round(elapsed, 1),
    }


class NtfyTriageListener:
    """Background daemon thread subscribing to the ntfy JSON stream."""

    def __init__(self, cfg: Config, stop_event: threading.Event) -> None:
        self.cfg = cfg
        self.stop_event = stop_event
        self._last_seen: dict[str, float] = {}
        self._hour_timestamps: collections.deque[float] = collections.deque()

    def _allow_rate_limit(self, key: str) -> tuple[bool, str]:
        now = time.monotonic()
        last = self._last_seen.get(key)
        if last is not None and (now - last) < self.cfg.ntfy_cooldown_seconds:
            return False, f"cooldown ({int(self.cfg.ntfy_cooldown_seconds - (now - last))}s left)"

        cutoff = now - 3600.0
        while self._hour_timestamps and self._hour_timestamps[0] < cutoff:
            self._hour_timestamps.popleft()
        if len(self._hour_timestamps) >= self.cfg.ntfy_max_per_hour:
            return False, f"hourly cap ({self.cfg.ntfy_max_per_hour}/hr)"

        self._last_seen[key] = now
        self._hour_timestamps.append(now)
        return True, "ok"

    def _handle_event(self, raw_line: str) -> None:
        raw_line = raw_line.strip()
        if not raw_line:
            return
        try:
            msg = json.loads(raw_line)
        except json.JSONDecodeError:
            return

        ok, reason = should_triage(msg)
        if not ok:
            if msg.get("event") == "message":
                log.debug("Ignoring ntfy/%s '%s': %s", msg.get("topic"), msg.get("title"), reason)
            return

        key = _entity_key(msg, self.cfg.expected_hosts)
        allowed, rl_reason = self._allow_rate_limit(key)
        if not allowed:
            log.info("Skipping ntfy triage for %s: %s", key, rl_reason)
            return

        log.info("Triaging live alert [%s] (%s): %s", key, reason, msg.get("title"))
        try:
            triage_message(self.cfg, msg, dry_run=False)
        except Exception:
            log.exception("Failed to triage ntfy alert %s", key)

    def run_forever(self) -> None:
        topics = ",".join(self.cfg.ntfy_topics)
        url = f"{self.cfg.ntfy_url}/{topics}/json"
        backoff = 2
        log.info(
            "Starting live ntfy triage listener on %s (cooldown=%ds, max=%d/hr)",
            url,
            self.cfg.ntfy_cooldown_seconds,
            self.cfg.ntfy_max_per_hour,
        )

        while not self.stop_event.is_set():
            try:
                req = urllib.request.Request(url, headers={"Accept": "application/x-ndjson"})
                with urllib.request.urlopen(req, timeout=90) as resp:
                    log.info("Connected to ntfy stream (%s)", topics)
                    backoff = 2
                    for raw_bytes in resp:
                        if self.stop_event.is_set():
                            break
                        self._handle_event(raw_bytes.decode("utf-8", errors="replace"))
            except urllib.error.URLError as exc:
                if self.stop_event.is_set():
                    break
                log.warning("ntfy stream disconnected (%s); reconnecting in %ds", exc, backoff)
            except TimeoutError:
                # Normal idle socket timeout between keepalives; reconnect cleanly
                log.debug("ntfy stream idle timeout; reconnecting")
                continue
            except Exception as exc:
                if self.stop_event.is_set():
                    break
                log.warning("ntfy listener error (%s); reconnecting in %ds", exc, backoff)

            for _ in range(backoff):
                if self.stop_event.is_set():
                    break
                time.sleep(1)
            backoff = min(backoff * 2, 30)

        log.info("ntfy triage listener stopped")

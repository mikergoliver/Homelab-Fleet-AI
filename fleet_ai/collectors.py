"""Deterministic fleet telemetry & Loki error collectors (read-only)."""

from __future__ import annotations

import base64
import datetime
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import Config

log = logging.getLogger("fleet_ai.collectors")

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")
UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
SYSLOG_TS_RE = re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{12,}\b")
NUM_RE = re.compile(r"\b\d{3,}\b")

# Benign lines that contain the word "error"/"failed" as a field name, SQL column, or zero-count status
BENIGN_ERROR_LINE_RE = re.compile(
    r'(?i)(?:'
    r'"errors?"\s*:\s*(?:0|null|false|""|\[\])'
    r'|\berrors?=0\b|\bfailed=0\b|\b0 errors?\b|\bno errors?\b'
    r'|\bErrorCode:\s*(?:""|\'\'|[,}\s])'
    r'|\bSELECT\s+[^\n]{0,200}\bFROM\b'
    r'|\bflag evaluation succeeded\b'
    r'|\bexecuting query\b'
    r'|\bcomponent=querier\b'
    r'|\b(level|lvl)=(info|debug|trace)\b'
    r'|"level"\s*:\s*"(info|debug|trace)"'
    r')'
)
SEVERE_KEYWORD_RE = re.compile(r"(?i)\b(fatal|panic|oom|oom-killer|traceback|critical|crash|corrupt|segfault)\b")


def _http_get_json(url: str, headers: dict[str, str] | None = None, timeout: int = 12) -> Any:
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw else {}


def _prom_query(cfg: Config, promql: str) -> list[dict[str, Any]]:
    qs = urllib.parse.urlencode({"query": promql})
    data = _http_get_json(f"{cfg.prometheus_url}/api/v1/query?{qs}", timeout=12)
    if data.get("status") != "success":
        raise RuntimeError(f"Prometheus query failed: {promql}")
    return (data.get("data") or {}).get("result") or []


def _to_float(val: Any) -> float | None:
    try:
        f = float(val)
        return None if (f != f) else f
    except (TypeError, ValueError):
        return None


def collect_prometheus(cfg: Config) -> dict[str, Any]:
    """Collect 3-host vitals, disks, temps, container states, and backup freshness."""
    now_ts = time.time()
    hosts: dict[str, dict[str, Any]] = {
        h: {
            "host": h,
            "up": False,
            "cpu_1h_pct": None,
            "load_15m": None,
            "cpu_cores": None,
            "mem_used_pct": None,
            "mem_avail_gb": None,
            "mem_total_gb": None,
            "uptime_days": None,
            "peak_temp_c": None,
            "disks": [],
            "containers_running": 0,
            "containers_non_running": [],
            "backup_age_days": None,
            "backup_last_iso": None,
        }
        for h in cfg.expected_hosts
    }
    known_containers: dict[str, set[str]] = {h: set() for h in cfg.expected_hosts}

    def ensure_host(inst: str) -> dict[str, Any] | None:
        if not inst or inst.startswith("localhost"):
            return None
        if inst not in hosts:
            hosts[inst] = {
                "host": inst,
                "up": False,
                "cpu_1h_pct": None,
                "load_15m": None,
                "cpu_cores": None,
                "mem_used_pct": None,
                "mem_avail_gb": None,
                "mem_total_gb": None,
                "uptime_days": None,
                "peak_temp_c": None,
                "disks": [],
                "containers_running": 0,
                "containers_non_running": [],
                "backup_age_days": None,
                "backup_last_iso": None,
            }
            known_containers.setdefault(inst, set())
        return hosts[inst]

    # 1. Host up status
    for item in _prom_query(cfg, 'up{job="node"}'):
        h = ensure_host((item.get("metric") or {}).get("instance", ""))
        if h is not None:
            v = _to_float((item.get("value") or [None, None])[1])
            h["up"] = bool(v == 1.0)

    # 2. CPU 1h avg utilization
    for item in _prom_query(cfg, '100 - (avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[1h])) * 100)'):
        h = ensure_host((item.get("metric") or {}).get("instance", ""))
        if h is not None:
            v = _to_float((item.get("value") or [None, None])[1])
            if v is not None:
                h["cpu_1h_pct"] = round(v, 1)

    # 3. CPU cores & 15m load
    for item in _prom_query(cfg, 'count by (instance) (node_cpu_seconds_total{mode="idle"})'):
        h = ensure_host((item.get("metric") or {}).get("instance", ""))
        if h is not None:
            v = _to_float((item.get("value") or [None, None])[1])
            if v is not None:
                h["cpu_cores"] = int(v)

    for item in _prom_query(cfg, "node_load15"):
        h = ensure_host((item.get("metric") or {}).get("instance", ""))
        if h is not None:
            v = _to_float((item.get("value") or [None, None])[1])
            if v is not None:
                h["load_15m"] = round(v, 2)

    # 4. Memory
    mem_total: dict[str, float] = {}
    mem_avail: dict[str, float] = {}
    for item in _prom_query(cfg, "node_memory_MemTotal_bytes"):
        inst = (item.get("metric") or {}).get("instance", "")
        v = _to_float((item.get("value") or [None, None])[1])
        if inst and v:
            mem_total[inst] = v
    for item in _prom_query(cfg, "node_memory_MemAvailable_bytes"):
        inst = (item.get("metric") or {}).get("instance", "")
        v = _to_float((item.get("value") or [None, None])[1])
        if inst and v is not None:
            mem_avail[inst] = v
    for inst, tot in mem_total.items():
        h = ensure_host(inst)
        if h is not None and inst in mem_avail and tot > 0:
            avail = mem_avail[inst]
            h["mem_total_gb"] = round(tot / (1024**3), 1)
            h["mem_avail_gb"] = round(avail / (1024**3), 1)
            h["mem_used_pct"] = round(((tot - avail) / tot) * 100.0, 1)

    # 5. Uptime
    for item in _prom_query(cfg, "node_time_seconds - node_boot_time_seconds"):
        h = ensure_host((item.get("metric") or {}).get("instance", ""))
        if h is not None:
            v = _to_float((item.get("value") or [None, None])[1])
            if v is not None:
                h["uptime_days"] = round(v / 86400.0, 1)

    # 6. Peak temperature
    for item in _prom_query(cfg, "max by (instance) (node_hwmon_temp_celsius)"):
        h = ensure_host((item.get("metric") or {}).get("instance", ""))
        if h is not None:
            v = _to_float((item.get("value") or [None, None])[1])
            if v is not None and -20 < v < 130:
                h["peak_temp_c"] = round(v, 1)

    # 7. Real filesystem mounts
    fs_filter = 'fstype!~"tmpfs|overlay|squashfs|nsfs|ramfs|devtmpfs|fuse.*"'
    fs_sizes: dict[tuple[str, str], float] = {}
    fs_avails: dict[tuple[str, str], float] = {}
    for item in _prom_query(cfg, f"node_filesystem_size_bytes{{{fs_filter}}}"):
        m = item.get("metric") or {}
        inst, mp = m.get("instance", ""), m.get("mountpoint", "")
        v = _to_float((item.get("value") or [None, None])[1])
        if inst and mp and v and v > 0:
            fs_sizes[(inst, mp)] = v
    for item in _prom_query(cfg, f"node_filesystem_avail_bytes{{{fs_filter}}}"):
        m = item.get("metric") or {}
        inst, mp = m.get("instance", ""), m.get("mountpoint", "")
        v = _to_float((item.get("value") or [None, None])[1])
        if inst and mp and v is not None:
            fs_avails[(inst, mp)] = v

    for (inst, mp), size in sorted(fs_sizes.items()):
        if (inst, mp) not in fs_avails:
            continue
        avail = fs_avails[(inst, mp)]
        used_pct = round(((size - avail) / size) * 100.0, 1)
        if mp.startswith("/boot") and used_pct < 80.0:
            continue
        h = ensure_host(inst)
        if h is not None:
            h["disks"].append(
                {
                    "mount": mp,
                    "used_pct": used_pct,
                    "free_gb": round(avail / (1024**3), 1),
                    "total_gb": round(size / (1024**3), 1),
                }
            )

    # 8. Containers (from docker_state_textfile.sh)
    adguard_hosts: list[str] = []
    adguard_sync_hosts: list[str] = []
    for item in _prom_query(cfg, "docker_container_info"):
        m = item.get("metric") or {}
        inst = m.get("instance", "")
        cname = m.get("name", "")
        state = (m.get("state") or "").lower()
        h = ensure_host(inst)
        if h is None:
            continue
        if cname:
            known_containers.setdefault(inst, set()).add(cname)
        if state == "running":
            h["containers_running"] += 1
            if cname == "adguardhome" and inst not in adguard_hosts:
                adguard_hosts.append(inst)
            elif cname == "adguardhome-sync" and inst not in adguard_sync_hosts:
                adguard_sync_hosts.append(inst)
        else:
            h["containers_non_running"].append({"name": cname, "state": state or "unknown"})
    dns_status = {"adguard_hosts": sorted(adguard_hosts), "sync_hosts": sorted(adguard_sync_hosts)}

    # 9. Backup timestamps
    for item in _prom_query(cfg, "backup_last_success_timestamp"):
        inst = (item.get("metric") or {}).get("instance", "")
        v = _to_float((item.get("value") or [None, None])[1])
        h = ensure_host(inst)
        if h is not None and v and v > 0:
            age_days = max(0.0, (now_ts - v) / 86400.0)
            h["backup_age_days"] = round(age_days, 1)
            h["backup_last_iso"] = datetime.datetime.fromtimestamp(
                v, tz=datetime.timezone.utc
            ).strftime("%Y-%m-%d %H:%M UTC")

    ordered = [hosts[h] for h in cfg.expected_hosts if h in hosts] + [
        v for k, v in hosts.items() if k not in cfg.expected_hosts
    ]
    return {
        "hosts": ordered,
        "dns_failover": dns_status,
        "_known_containers": {k: sorted(v) for k, v in known_containers.items()},
    }


def _infer_drive_host(cfg: Config, host_id: str, model: str) -> str:
    if host_id:
        return host_id
    m = (model or "").upper()
    for substr, host_label in cfg.drive_host_hints:
        if substr.upper() in m:
            return host_label
    return "unlabeled"


def collect_scrutiny(cfg: Config) -> dict[str, Any]:
    """Collect S.M.A.R.T. health across all drives from Scrutiny hub."""
    if not cfg.scrutiny_url:
        return {"total": 0, "failed": 0, "drives": [], "disabled": True}
    data = _http_get_json(f"{cfg.scrutiny_url}/api/summary", timeout=10)
    summary = (data.get("data") or {}).get("summary") or {}
    drives: list[dict[str, Any]] = []
    for entry in summary.values():
        dev = entry.get("device") or {}
        if dev.get("archived"):
            continue
        smart = entry.get("smart") or {}
        status_code = dev.get("device_status", 0)
        cap_bytes = dev.get("capacity") or 0
        drives.append(
            {
                "host": _infer_drive_host(cfg, dev.get("host_id") or "", dev.get("model_name") or ""),
                "device": dev.get("device_name") or "?",
                "model": dev.get("model_name") or "Unknown",
                "status": "passed" if status_code == 0 else f"alert({status_code})",
                "status_code": status_code,
                "temp_c": smart.get("temp"),
                "capacity_gb": round(cap_bytes / 1e9) if cap_bytes else None,
            }
        )
    drives.sort(key=lambda d: (d["host"], d["device"]))
    return {"total": len(drives), "failed": sum(1 for d in drives if d["status_code"] != 0), "drives": drives}


def collect_uptime_kuma(cfg: Config) -> dict[str, Any]:
    """Collect live status & 24h uptime from Uptime Kuma status page API."""
    if not cfg.uptime_kuma_url:
        return {"total_status_page": 0, "up_count": 0, "down_now": [], "flapped_24h": [], "disabled": True}
    meta = _http_get_json(f"{cfg.uptime_kuma_url}/api/status-page/{cfg.uptime_kuma_slug}", timeout=10)
    hb = _http_get_json(f"{cfg.uptime_kuma_url}/api/status-page/heartbeat/{cfg.uptime_kuma_slug}", timeout=10)

    monitors: dict[str, dict[str, str]] = {}
    for grp in meta.get("publicGroupList") or []:
        gname = grp.get("name") or "General"
        for m in grp.get("monitorList") or []:
            mid = str(m.get("id"))
            monitors[mid] = {"name": m.get("name") or f"#{mid}", "group": gname}

    hb_list = hb.get("heartbeatList") or {}
    uptime_map = hb.get("uptimeList") or {}

    down_now: list[dict[str, Any]] = []
    flapped: list[dict[str, Any]] = []
    up_count = 0

    for mid, info in monitors.items():
        beats = hb_list.get(mid) or []
        u24 = uptime_map.get(f"{mid}_24")
        u24_pct = round(float(u24) * 100.0, 2) if u24 is not None else None
        latest_status = beats[-1].get("status") if beats else None
        down_beats = sum(1 for b in beats if b.get("status") == 0)

        if latest_status == 0:
            down_now.append(
                {
                    "name": info["name"],
                    "group": info["group"],
                    "uptime_24h_pct": u24_pct,
                    "msg": (beats[-1].get("msg") or "")[:120] if beats else "",
                }
            )
        else:
            up_count += 1
            if down_beats > 0 or (u24_pct is not None and u24_pct < 99.0):
                flapped.append(
                    {
                        "name": info["name"],
                        "group": info["group"],
                        "uptime_24h_pct": u24_pct,
                        "recent_down_beats": down_beats,
                    }
                )

    return {
        "total_status_page": len(monitors),
        "up_count": up_count,
        "down_now": down_now,
        "flapped_24h": flapped,
    }


def _is_snoozed(container: dict[str, Any]) -> bool:
    until = container.get("snoozedUntil")
    if not until:
        return False
    try:
        dt = datetime.datetime.fromisoformat(until.replace("Z", "+00:00"))
        return dt > datetime.datetime.now(datetime.timezone.utc)
    except ValueError:
        return False


def collect_wud(cfg: Config) -> dict[str, Any]:
    """Collect container update status across all 3 WUD instances."""
    per_host: list[dict[str, Any]] = []
    errors: list[str] = []

    for target in cfg.wud_targets:
        host = target["host"]
        url = target["url"]
        user = target["user"]
        password = target["password"]
        headers: dict[str, str] = {}
        if user and password:
            token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {token}"
        try:
            containers = _http_get_json(f"{url}/api/containers", headers=headers, timeout=10)
            if not isinstance(containers, list):
                containers = []
            updates: list[dict[str, Any]] = []
            for c in containers:
                if not c.get("updateAvailable"):
                    continue
                kind = c.get("updateKind") or {}
                diff = (kind.get("semverDiff") or kind.get("kind") or "unknown").lower()
                cur_tag = ((c.get("image") or {}).get("tag") or {}).get("value") or ""
                new_tag = (c.get("result") or {}).get("tag") or ""
                updates.append(
                    {
                        "name": c.get("name") or "?",
                        "current": cur_tag,
                        "available": new_tag,
                        "diff": diff,
                        "snoozed": _is_snoozed(c),
                    }
                )
            per_host.append(
                {
                    "host": host,
                    "watched": len(containers),
                    "updates_available": len(updates),
                    "major_held": [u for u in updates if u["diff"] == "major"],
                    "other_pending": [u for u in updates if u["diff"] != "major"],
                }
            )
        except Exception as exc:
            errors.append(f"WUD {host}: {exc}")
            per_host.append({"host": host, "error": str(exc)})

    return {"hosts": per_host, "errors": errors}


def _normalize_log_line(line: str) -> str:
    clean = ANSI_RE.sub("", line).strip()
    clean = ISO_TS_RE.sub("<TS>", clean)
    clean = SYSLOG_TS_RE.sub("<TIME>", clean)
    clean = UUID_RE.sub("<UUID>", clean)
    clean = IP_RE.sub("<IP>", clean)
    clean = HEX_RE.sub("<HEX>", clean)
    clean = NUM_RE.sub("<N>", clean)
    clean = re.sub(r"\s+", " ", clean)
    return clean[:180]


def collect_loki_errors(
    cfg: Config, known_containers_by_host: dict[str, list[str]] | None = None
) -> dict[str, Any]:
    """Query Loki per host for real fleet containers, filtering out INFO/debug/SQL/querier noise."""
    end_ns = int(time.time() * 1e9)
    start_ns = int((time.time() - cfg.loki_lookback_hours * 3600) * 1e9)

    include_re = r"(?i)(\berror\b|\bfatal\b|\bpanic\b|\boom\b|\bexception\b|\btraceback\b|\bcritical\b|\bfailed\b|\brestarting\b|\bsegfault\b)"
    exclude_re = r'(?i)(level=(info|debug|trace)|lvl=(info|debug|trace)|"level"\s*:\s*"(info|debug|trace)"|executing query|component=querier|flag evaluation succeeded|SELECT .*FROM)'

    clusters: dict[tuple[str, str, str], dict[str, Any]] = {}
    per_host_counts: dict[str, int] = {h: 0 for h in cfg.expected_hosts}
    errors: list[str] = []

    for host in cfg.expected_hosts:
        known = (known_containers_by_host or {}).get(host) or []
        if known:
            # Scope to actual deployed containers (excludes ephemeral Trivy --rm scan containers!)
            escaped = "|".join(re.sub(r"([.+*?()|\[\]{}^$\\])", r"\\\1", c) for c in known if c != "fleet-ai")
            selector = f'{{host="{host}", container=~"{escaped}"}}'
        else:
            selector = f'{{host="{host}", container!="fleet-ai"}}'

        logql = f'{selector} |~ `{include_re}` !~ `{exclude_re}`'
        qs = urllib.parse.urlencode(
            {
                "query": logql,
                "start": str(start_ns),
                "end": str(end_ns),
                "limit": "600",
                "direction": "backward",
            }
        )
        try:
            data = _http_get_json(f"{cfg.loki_url}/loki/api/v1/query_range?{qs}", timeout=18)
        except Exception as exc:
            errors.append(f"Loki {host}: {exc}")
            continue

        for stream in (data.get("data") or {}).get("result") or []:
            labels = stream.get("stream") or {}
            container = labels.get("container") or labels.get("service_name") or "unknown"
            for ts_str, raw_line in stream.get("values") or []:
                clean_raw = ANSI_RE.sub("", raw_line).strip()
                if not clean_raw or BENIGN_ERROR_LINE_RE.search(clean_raw):
                    continue
                per_host_counts[host] = per_host_counts.get(host, 0) + 1
                sig = _normalize_log_line(clean_raw)
                key = (host, container, sig)
                ts_sec = int(ts_str) / 1e9
                iso_t = datetime.datetime.fromtimestamp(ts_sec, tz=datetime.timezone.utc).strftime("%H:%M UTC")
                if key not in clusters:
                    clusters[key] = {
                        "host": host,
                        "container": container,
                        "count": 1,
                        "severe": bool(SEVERE_KEYWORD_RE.search(clean_raw)),
                        "last_seen": iso_t,
                        "sample": clean_raw[:240],
                    }
                else:
                    clusters[key]["count"] += 1
                    if SEVERE_KEYWORD_RE.search(clean_raw):
                        clusters[key]["severe"] = True

    ranked = sorted(
        clusters.values(),
        key=lambda c: (1 if c["severe"] else 0, c["count"]),
        reverse=True,
    )
    return {
        "lookback_hours": cfg.loki_lookback_hours,
        "per_host_error_lines": per_host_counts,
        "total_unique_clusters": len(ranked),
        "top_clusters": ranked[:30],
        "errors": errors,
    }


def collect_all(cfg: Config) -> dict[str, Any]:
    """Run all Phase 1 collectors with isolated fault handling."""
    collector_errors: list[str] = []
    snapshot: dict[str, Any] = {
        "collected_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }

    known_containers: dict[str, list[str]] | None = None
    try:
        prom_res = collect_prometheus(cfg)
        known_containers = prom_res.pop("_known_containers", None)
        snapshot["prometheus"] = prom_res
    except Exception as exc:
        log.error("Collector prometheus failed: %s", exc)
        snapshot["prometheus"] = {"error": str(exc)}
        collector_errors.append(f"prometheus: {exc}")

    for name, fn in (
        ("scrutiny", lambda c: collect_scrutiny(c)),
        ("uptime_kuma", lambda c: collect_uptime_kuma(c)),
        ("wud", lambda c: collect_wud(c)),
        ("loki", lambda c: collect_loki_errors(c, known_containers)),
    ):
        try:
            res = fn(cfg)
            snapshot[name] = res
            if isinstance(res, dict) and res.get("errors"):
                collector_errors.extend(res["errors"])
        except Exception as exc:
            log.error("Collector %s failed: %s", name, exc)
            snapshot[name] = {"error": str(exc)}
            collector_errors.append(f"{name}: {exc}")

    snapshot["collector_errors"] = collector_errors
    return snapshot

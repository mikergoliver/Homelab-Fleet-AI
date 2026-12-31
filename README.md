# Homelab Fleet AI (`fleet-ai`)

Zero-dependency, self-hosted monitoring intelligence, Loki error triage, live `ntfy` alert explainer, weekly security rollups, and BookStack wiki drift audits — powered 100% locally via **Ollama** (tested on a 6 GB GPU with `gemma4:e4b-it-qat`).

> **Design principle:** Collect all facts deterministically via Python & read-only APIs, then use your local LLM strictly for triage, clustering, prioritization, and plain-English summarization. Deterministic thresholds enforce a hard status floor so the LLM can never downgrade a real `RED` or `AMBER` issue to `GREEN`.

## Modules

1. **Daily Fleet Briefing (`07:30`):** Queries Prometheus vitals (CPU, RAM, disks, temps, containers, backups), Scrutiny S.M.A.R.T., Uptime Kuma, WUD, AdGuard DNS failover, and deduplicated 24-hour Loki error clusters → sends an ADHD-friendly Green/Amber/Red HTML email digest.
2. **Live `ntfy` Alert Explainer (always-on):** Passively subscribes to your `ntfy` `/json` stream (`homelab`, `opencanary`, `netalertx`, etc.). Never sits in the critical alerting path; enriches real failures with recent Loki logs, Prometheus host vitals, and AdGuard Home DNS queries, then posts a concise `AI Triage:` follow-up card (~10s) with action buttons. Includes 3-layer anti-loop guards, per-entity cooldown, and an hourly burst cap.
3. **Weekly Security, Updates & Backup Rollup (`Mon 08:30`):** Rolls up Trivy CVE baselines, ClamAV scans, Restic/tar backup ages, WUD major updates, and Scrutiny drive health → HTML email + optional BookStack archive.
4. **Weekly Wiki Drift Audit (`Sun 20:00`):** Compares live deployed containers & human-parsed crontabs against your BookStack reference pages per host → HTML email + optional BookStack archive.

## Quick Start

```bash
git clone https://github.com/mikergoliver/Homelab-Fleet-AI.git fleet-ai
cd fleet-ai

cp .env.example .env
chmod 600 .env
$EDITOR .env

docker compose up -d --build

# Preview without sending email
docker exec fleet-ai python3 -m fleet_ai.main --dry-run

# Send an immediate briefing email
docker exec fleet-ai python3 -m fleet_ai.main --run-now
```

## Optional: Least-Privilege Host Snapshot Sync (Weekly Modules)

For weekly Trivy, ClamAV, Restic, and crontab audits, keep SSH keys and Docker sockets **out of the container** by running `sync-host-inputs.sh` on the host's `crontab` five minutes before each weekly job:

```bash
25 8 * * 1 /path/to/fleet-ai/sync-host-inputs.sh >> /path/to/fleet-ai/data/host-sync.log 2>&1
55 19 * * 0 /path/to/fleet-ai/sync-host-inputs.sh >> /path/to/fleet-ai/data/host-sync.log 2>&1
```

## CLI Commands

```bash
docker exec fleet-ai python3 -m fleet_ai.main --dry-run
docker exec fleet-ai python3 -m fleet_ai.main --run-now
docker exec fleet-ai python3 -m fleet_ai.main --dry-run-security
docker exec fleet-ai python3 -m fleet_ai.main --run-security
docker exec fleet-ai python3 -m fleet_ai.main --dry-run-wiki-drift
docker exec fleet-ai python3 -m fleet_ai.main --run-wiki-drift
docker exec fleet-ai python3 -m fleet_ai.main --test-triage homelab "server1 / jellyfin Down [Uptime-Kuma]" "HTTP 502"
```

## License

MIT

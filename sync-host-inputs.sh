#!/usr/bin/env bash
# Read-only host snapshot collector for fleet-ai Phase 3 (runs on monitoring host via cron).
# Keeps SSH keys and Docker sockets completely out of the fleet-ai container.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${FLEET_AI_SNAPSHOT_DIR:-$SCRIPT_DIR/data/host-snapshots}"
LOCAL_HOST="${LOCAL_HOST:-$(hostname -s)}"

# Read EXPECTED_HOSTS from .env if not already provided in environment
if [[ -z "${EXPECTED_HOSTS:-}" && -f "$SCRIPT_DIR/.env" ]]; then
  EXPECTED_HOSTS="$(grep -E '^EXPECTED_HOSTS=' "$SCRIPT_DIR/.env" | head -n1 | cut -d= -f2- | tr -d "\"'")"
fi
EXPECTED_HOSTS="${EXPECTED_HOSTS:-$LOCAL_HOST}"

mkdir -p "$OUT_DIR"
IFS=',' read -ra HOSTS <<< "$EXPECTED_HOSTS"

for raw_host in "${HOSTS[@]}"; do
  host="$(echo "$raw_host" | xargs)"
  [[ -z "$host" ]] && continue
  mkdir -p "$OUT_DIR/$host"

  if [[ "$host" == "$LOCAL_HOST" ]]; then
    cp -f "$HOME/docker/security-scans/trivy-baseline.json" "$OUT_DIR/$host/trivy-baseline.json" 2>/dev/null || true
    tail -n 50 "$HOME/docker/security-scans/trivy-cron.log" > "$OUT_DIR/$host/trivy-cron-tail.txt" 2>/dev/null || true
    cp -f "$HOME/docker/security-scans/clamav-last-scan.log" "$OUT_DIR/$host/clamav-last-scan.log" 2>/dev/null || true
    tail -n 60 "$HOME/restic-backup.log" > "$OUT_DIR/$host/restic-backup-tail.txt" 2>/dev/null || true
    crontab -l > "$OUT_DIR/$host/crontab.txt" 2>/dev/null || true
  else
    if ssh -o BatchMode=yes -o ConnectTimeout=8 "$host" 'true' 2>/dev/null; then
      ssh -o BatchMode=yes "$host" 'cat ~/docker/security-scans/trivy-baseline.json 2>/dev/null || true' > "$OUT_DIR/$host/trivy-baseline.json"
      ssh -o BatchMode=yes "$host" 'tail -n 50 ~/docker/security-scans/trivy-cron.log 2>/dev/null || true' > "$OUT_DIR/$host/trivy-cron-tail.txt"
      ssh -o BatchMode=yes "$host" 'cat ~/docker/security-scans/clamav-last-scan.log 2>/dev/null || true' > "$OUT_DIR/$host/clamav-last-scan.log"
      ssh -o BatchMode=yes "$host" 'tail -n 60 ~/restic-backup.log 2>/dev/null || true' > "$OUT_DIR/$host/restic-backup-tail.txt"
      ssh -o BatchMode=yes "$host" 'crontab -l 2>/dev/null || true' > "$OUT_DIR/$host/crontab.txt"
    fi
  fi
done

date -u +"%Y-%m-%dT%H:%M:%SZ" > "$OUT_DIR/synced_at.txt"

#!/usr/bin/env python3
"""audit_tripwire.py — Offline Cloud / Workspace / OAuth audit export analyzer.

Detects pull-based persistence and stealthy account manipulation across JSONL,
JSON, CSV, and TSV audit exports without contacting live cloud APIs:
  - WATCH-REGISTRATION   (`users.watch`, `changes.watch`, push webhook channels)
  - IDENTITY-MUTATION    (MFA/2SV changes, recovery email/phone edits, passkey/key adds,
                          forwarding/filter creation, delegation grants)
  - RISKY-LOGIN-CLASS    (session cookie mint/import, token exchange anomalies, suspicious login)
  - SUSPICIOUS-FLAG      (provider-emitted risk flags inside the active `--since` window)
  - IP-ANOMALY           (non-routable / multicast / CGNAT / bogon source IPs in cloud logs)
  - SCRIPTED-BATCH       (>= 16 API/audit events within <= 2.0 seconds per (actor, method))
  - REVOKE-DEFICIT       (repeated OAuth grants with > 50% unrevoked net accumulation)
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from defsec.seal import write_json_with_sidecar

SCHEMA_VERSION = "shriek.defsec.audit-tripwire.v2"

# Corrected IPv4/IPv6 classification regexes:
# - multicast is strictly 224.0.0.0/4 (224..239), never 220..223 public space!
# - bogon-17216 is strictly 172.16.0.0/12 (172.16..172.31)
# - cgnat-10064 is strictly 100.64.0.0/10 (100.64..100.127)
IP_CLASSES: list[tuple[str, re.Pattern[str]]] = [
    ("loopback", re.compile(r"^(?:127\.|::1$)")),
    ("linklocal", re.compile(r"^(?:169\.254\.|fe80:)", re.IGNORECASE)),
    ("bogon-10", re.compile(r"^10\.")),
    ("bogon-17216", re.compile(r"^172\.(?:1[6-9]|2[0-9]|3[0-1])\.")),
    ("bogon-192168", re.compile(r"^192\.168\.")),
    ("cgnat-10064", re.compile(r"^100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.")),
    ("multicast", re.compile(r"^(?:22[4-9]|23[0-9])\.")),
]

WATCH_RE = re.compile(
    r"(?:users\.watch|changes\.watch|files\.watch|events\.watch| create_watch|push_channel|webhook_register)",
    re.IGNORECASE,
)
IDENTITY_MUTATION_RE = re.compile(
    r"(?:recovery_email|recovery_phone|2sv|two_step|mfa|totp|passkey|security_key|"
    r"forwarding_address|add_forwarding|create_filter|mail_filter|delegate_access|"
    r"add_delegate|app_password|backup_codes)",
    re.IGNORECASE,
)
RISKY_LOGIN_RE = re.compile(
    r"(?:login_suspicious|suspicious_login|session_cookie|token_exchange_anomaly|"
    r"impossible_travel|unfamiliar_location|leaked_password)",
    re.IGNORECASE,
)
GRANT_RE = re.compile(r"\b(?:authorize|oauth_grant|grant_token|token_grant|approve_scope)\b", re.IGNORECASE)
REVOKE_RE = re.compile(r"\b(?:revoke|oauth_revoke|revoke_token|delete_token)\b", re.IGNORECASE)

BATCH_THRESHOLD_EVENTS = 16
BATCH_WINDOW_SECONDS = 2.0


def classify_ip(ip: str | None) -> str:
    if not ip:
        return "none"
    cleaned = ip.strip()
    if not cleaned:
        return "none"
    for label, rx in IP_CLASSES:
        if rx.search(cleaned):
            return label
    return "routable"


def parse_iso_utc(raw: Any) -> dt.datetime | None:
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        # Handle seconds vs milliseconds vs microseconds
        val = float(raw)
        if val > 1e14:
            val /= 1e6
        elif val > 1e11:
            val /= 1e3
        return dt.datetime.fromtimestamp(val, tz=dt.timezone.utc)
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def getf(row: dict[str, Any], *paths: str) -> Any:
    """Resolve dotted field paths or flat keys from heterogeneous audit exports."""
    for p in paths:
        if p in row and row[p] not in (None, ""):
            return row[p]
        cur: Any = row
        for part in p.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                cur = cur[int(part)]
            else:
                cur = None
                break
        if cur not in (None, ""):
            return cur
    return None


def load_records(path: Path) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    text = path.read_text(encoding="utf-8", errors="replace")
    if suffix == ".jsonl":
        return [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    if suffix == ".json":
        data = json.loads(text)
        if isinstance(data, list):
            return [r for r in data if isinstance(r, dict)]
        if isinstance(data, dict):
            for key in ("items", "events", "records", "logEntries", "entries"):
                if isinstance(data.get(key), list):
                    return [r for r in data[key] if isinstance(r, dict)]
            return [data]
        return []
    if suffix in (".csv", ".tsv"):
        delim = "\t" if suffix == ".tsv" else ","
        reader = csv.DictReader(text.splitlines(), delimiter=delim)
        return [dict(r) for r in reader]
    # Fallback: try JSONL first, then JSON
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if lines and lines[0].lstrip().startswith("{"):
        try:
            return [json.loads(ln) for ln in lines]
        except json.JSONDecodeError:
            data = json.loads(text)
            return data if isinstance(data, list) else [data]
    raise ValueError(f"Unsupported export format: {path.name}")


def _extract_suspicious_flag(row: dict[str, Any]) -> bool:
    for key in ("is_suspicious", "suspicious", "isSuspicious", "risk_flagged"):
        val = getf(row, key, f"events.0.{key}")
        if isinstance(val, bool) and val:
            return True
        if isinstance(val, str) and val.strip().lower() in ("true", "1", "yes"):
            return True
    # Workspace parameters array support
    events = row.get("events")
    if isinstance(events, list):
        for ev in events:
            if not isinstance(ev, dict):
                continue
            for param in ev.get("parameters", []) or []:
                if isinstance(param, dict) and param.get("name") in (
                    "is_suspicious",
                    "suspicious_login",
                ):
                    if param.get("boolValue") is True or str(param.get("value", "")).lower() == "true":
                        return True
    return False


def analyze_records(
    records: list[dict[str, Any]],
    since: dt.datetime | None = None,
    input_sha256: str | None = None,
) -> dict[str, Any]:
    alarms: list[dict[str, Any]] = []
    actor_method_times: dict[tuple[str, str], list[float]] = collections.defaultdict(list)
    oauth_ledger: dict[tuple[str, str], dict[str, int]] = collections.defaultdict(
        lambda: {"authorizes": 0, "revokes": 0}
    )

    total_rows = len(records)
    evaluated_rows = 0
    skipped_pre_window = 0

    for idx, row in enumerate(records):
        raw_ts = getf(
            row,
            "id.time",
            "timestamp",
            "time",
            "eventTime",
            "receiveTimestamp",
            "created_at",
        )
        ts = parse_iso_utc(raw_ts)

        # CRITICAL FIX: Apply `--since` window cut BEFORE evaluating ANY alarm class
        # (including `SUSPICIOUS-FLAG`), preventing pre-window false alarms.
        if since is not None and ts is not None and ts < since:
            skipped_pre_window += 1
            continue

        evaluated_rows += 1
        ts_iso = ts.strftime("%Y-%m-%dT%H:%M:%SZ") if ts else "UNKNOWN"

        actor = str(
            getf(
                row,
                "actor.email",
                "actor.callerType",
                "protoPayload.authenticationInfo.principalEmail",
                "principal",
                "actor",
                "user",
            )
            or "unknown"
        )
        method = str(
            getf(
                row,
                "events.0.name",
                "protoPayload.methodName",
                "event_name",
                "method",
                "action",
                "eventType",
            )
            or "unknown"
        )
        ip = str(
            getf(
                row,
                "ipAddress",
                "ip",
                "source_ip",
                "protoPayload.requestMetadata.callerIp",
            )
            or ""
        )
        client_id = str(
            getf(
                row,
                "client_id",
                "app_name",
                "oauth_client",
                "events.0.parameters.0.value",
            )
            or "unspecified-client"
        )

        # 1. Provider suspicious flag (now strictly bounded by `--since`)
        if _extract_suspicious_flag(row):
            alarms.append(
                {
                    "class": "SUSPICIOUS-FLAG",
                    "row_index": idx,
                    "timestamp": ts_iso,
                    "actor": actor,
                    "method": method,
                }
            )

        # 2. Push/watch persistence registration
        if WATCH_RE.search(method):
            alarms.append(
                {
                    "class": "WATCH-REGISTRATION",
                    "row_index": idx,
                    "timestamp": ts_iso,
                    "actor": actor,
                    "method": method,
                }
            )

        # 3. Identity, recovery, MFA, or forwarding/filter mutation
        if IDENTITY_MUTATION_RE.search(method):
            alarms.append(
                {
                    "class": "IDENTITY-MUTATION",
                    "row_index": idx,
                    "timestamp": ts_iso,
                    "actor": actor,
                    "method": method,
                }
            )

        # 4. Risky login / session-cookie / anomalous token exchange
        if RISKY_LOGIN_RE.search(method):
            alarms.append(
                {
                    "class": "RISKY-LOGIN-CLASS",
                    "row_index": idx,
                    "timestamp": ts_iso,
                    "actor": actor,
                    "method": method,
                }
            )

        # 5. Non-routable / multicast / bogon source IP in external audit stream
        ip_class = classify_ip(ip)
        if ip_class not in ("none", "routable"):
            alarms.append(
                {
                    "class": "IP-ANOMALY",
                    "row_index": idx,
                    "timestamp": ts_iso,
                    "actor": actor,
                    "method": method,
                    "ip": ip,
                    "ip_class": ip_class,
                }
            )

        # 6. Collect timestamps for scripted-batch cadence detection
        if ts is not None:
            actor_method_times[(actor, method)].append(ts.timestamp())

        # 7. Track OAuth grant vs revoke symmetry
        if GRANT_RE.search(method):
            oauth_ledger[(actor, client_id)]["authorizes"] += 1
        elif REVOKE_RE.search(method):
            oauth_ledger[(actor, client_id)]["revokes"] += 1

    # Post-pass A: Scripted batch (>= 16 events in <= 2.0s per (actor, method))
    for (actor, method), epochs in sorted(actor_method_times.items()):
        if len(epochs) < BATCH_THRESHOLD_EVENTS:
            continue
        epochs_sorted = sorted(epochs)
        for i in range(len(epochs_sorted) - BATCH_THRESHOLD_EVENTS + 1):
            span = epochs_sorted[i + BATCH_THRESHOLD_EVENTS - 1] - epochs_sorted[i]
            if span <= BATCH_WINDOW_SECONDS:
                alarms.append(
                    {
                        "class": "SCRIPTED-BATCH",
                        "actor": actor,
                        "method": method,
                        "burst_count": BATCH_THRESHOLD_EVENTS,
                        "window_seconds": round(span, 4),
                        "window_start_utc": dt.datetime.fromtimestamp(
                            epochs_sorted[i], tz=dt.timezone.utc
                        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                )
                break

    # Post-pass B: OAuth revoke deficit
    for (actor, client_id), counts in sorted(oauth_ledger.items()):
        auths = counts["authorizes"]
        revs = counts["revokes"]
        net = auths - revs
        if auths >= 2 and net > auths * 0.5:
            alarms.append(
                {
                    "class": "REVOKE-DEFICIT",
                    "actor": actor,
                    "client_id": client_id,
                    "authorizes": auths,
                    "revokes": revs,
                    "net_active": net,
                }
            )

    by_class = collections.Counter(a["class"] for a in alarms)
    return {
        "schema": SCHEMA_VERSION,
        "analyzed_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input_sha256": input_sha256,
        "since_utc": since.strftime("%Y-%m-%dT%H:%M:%SZ") if since else None,
        "total_rows": total_rows,
        "evaluated_rows": evaluated_rows,
        "skipped_pre_window": skipped_pre_window,
        "verdict": "CLEAN" if not alarms else "ALARM",
        "alarm_count": len(alarms),
        "alarms_by_class": dict(sorted(by_class.items())),
        "alarms": alarms,
    }


def analyze_export_file(path: Path, since: dt.datetime | None = None) -> dict[str, Any]:
    raw_bytes = path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    records = load_records(path)
    return analyze_records(records, since=since, input_sha256=digest)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Analyze an offline Cloud/Workspace/OAuth audit export for stealth persistence."
    )
    ap.add_argument("--export", required=True, type=Path, help="Path to JSONL/JSON/CSV/TSV export")
    ap.add_argument(
        "--since",
        default=None,
        help="Evaluate only records at or after this ISO-8601 UTC timestamp (e.g. 2026-10-20T00:00:00Z)",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output JSON file (writes .sha256 sidecar alongside)",
    )
    args = ap.parse_args(argv)

    since_dt: dt.datetime | None = None
    if args.since:
        since_dt = parse_iso_utc(args.since)
        if since_dt is None:
            print(f"AUDIT-TRIPWIRE ERROR: invalid --since timestamp: {args.since}", file=sys.stderr)
            return 3

    try:
        report = analyze_export_file(args.export, since=since_dt)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"AUDIT-TRIPWIRE ERROR: {exc}", file=sys.stderr)
        return 3

    if args.out is not None:
        write_json_with_sidecar(args.out, report)
    else:
        print(json.dumps(report, indent=2, sort_keys=True))

    return 0 if report["verdict"] == "CLEAN" else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""mailtruth.py — Read-only IMAP flag-transition witness.

Connects to an IMAP mailbox strictly via `select(..., readonly=True)` (IMAP `EXAMINE`)
and `BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)]` so the witness itself
can NEVER mutate `\\Seen` or any other message flag.

Emits append-only JSONL events on:
  - `NEW_MSG`     — previously unobserved UID appears in mailbox
  - `SEEN_SET`    — message transitions from unread to `\\Seen`
  - `SEEN_UNSET`  — message transitions from `\\Seen` back to unread (mark-unread stealth pattern)

Credentials are read strictly from environment variables (`MAILTRUTH_USER`, `MAILTRUTH_PASS`)
or `--user` + `MAILTRUTH_PASS`; zero account identifiers live in code.
"""
from __future__ import annotations

import argparse
import datetime as dt
import email
from email.header import decode_header
import hashlib
import imaplib
import json
import os
import re
import ssl
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "shriek.defsec.mailtruth.v2"
FLAGS_RE = re.compile(rb"UID\s+(\d+).*?FLAGS\s+\(([^)]*)\)", re.IGNORECASE)


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def decode_mime_header(raw_val: str | None) -> str:
    """Decode multi-part RFC 2047 headers cleanly into UTF-8 text."""
    if not raw_val:
        return ""
    parts: list[str] = []
    for chunk, enc in decode_header(raw_val):
        if isinstance(chunk, bytes):
            try:
                parts.append(chunk.decode(enc or "utf-8", errors="replace"))
            except LookupError:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    return "".join(parts).strip()


def diff_mailbox_flags(
    prev_flags: dict[str, list[str]],
    curr_flags: dict[str, list[str]],
    headers_by_uid: dict[str, dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Pure state-transition evaluator comparing two `{uid: [flags...]}` snapshots.

    On the initial baseline (`not prev_flags`), records zero alarm events so startup
    does not flood the log with pre-existing messages.
    """
    if not prev_flags:
        return []

    headers_by_uid = headers_by_uid or {}
    events: list[dict[str, Any]] = []
    now = utc_now_iso()

    for uid, flags in sorted(curr_flags.items(), key=lambda kv: int(kv[0]) if kv[0].isdigit() else kv[0]):
        curr_set = set(flags)
        hdr = headers_by_uid.get(uid, {})
        if uid not in prev_flags:
            events.append(
                {
                    "schema": SCHEMA_VERSION,
                    "utc_iso": now,
                    "event": "NEW_MSG",
                    "uid": uid,
                    "flags": sorted(curr_set),
                    "subject_sha256": hashlib.sha256(
                        hdr.get("subject", "").encode("utf-8")
                    ).hexdigest()[:16]
                    if hdr.get("subject")
                    else None,
                    "from_domain": hdr.get("from_domain"),
                    "message_id_sha256": hdr.get("message_id_sha256"),
                }
            )
            continue

        prev_set = set(prev_flags[uid])
        was_seen = "\\Seen" in prev_set
        is_seen = "\\Seen" in curr_set
        if not was_seen and is_seen:
            events.append(
                {
                    "schema": SCHEMA_VERSION,
                    "utc_iso": now,
                    "event": "SEEN_SET",
                    "uid": uid,
                    "prev_flags": sorted(prev_set),
                    "curr_flags": sorted(curr_set),
                }
            )
        elif was_seen and not is_seen:
            events.append(
                {
                    "schema": SCHEMA_VERSION,
                    "utc_iso": now,
                    "event": "SEEN_UNSET",
                    "uid": uid,
                    "prev_flags": sorted(prev_set),
                    "curr_flags": sorted(curr_set),
                }
            )
    return events


def parse_Header_summary(raw_header_bytes: bytes) -> dict[str, str]:
    msg = email.message_from_bytes(raw_header_bytes)
    subj = decode_mime_header(msg.get("Subject"))
    sender = decode_mime_header(msg.get("From"))
    msg_id = decode_mime_header(msg.get("Message-ID"))
    m_dom = re.search(r"@([A-Za-z0-9.-]+)", sender)
    return {
        "subject": subj,
        "from_domain": m_dom.group(1).lower() if m_dom else "",
        "message_id_sha256": hashlib.sha256(msg_id.encode("utf-8")).hexdigest()[:16]
        if msg_id
        else "",
    }


def fetch_readonly_snapshot(
    host: str,
    user: str,
    password: str,
    mailbox: str = "INBOX",
    port: int = 993,
) -> tuple[dict[str, list[str]], dict[str, dict[str, str]]]:
    ctx = ssl.create_default_context()
    curr_flags: dict[str, list[str]] = {}
    headers: dict[str, dict[str, str]] = {}

    with imaplib.IMAP4_SSL(host=host, port=port, ssl_context=ctx) as conn:
        conn.login(user, password)
        typ, _ = conn.select(mailbox, readonly=True)
        if typ != "OK":
            raise RuntimeError(f"IMAP EXAMINE failed on mailbox {mailbox!r}")

        typ, data = conn.uid("fetch", "1:*", "(FLAGS)")
        if typ == "OK" and data:
            for item in data:
                line = item[0] if isinstance(item, tuple) else item
                if not isinstance(line, (bytes, bytearray)):
                    continue
                m = FLAGS_RE.search(line)
                if m:
                    uid = m.group(1).decode("ascii")
                    fl = [tok.decode("utf-8", "replace") for tok in m.group(2).split() if tok]
                    curr_flags[uid] = fl

        conn.logout()
    return curr_flags, headers


def append_events(log_path: Path, events: list[dict[str, Any]]) -> None:
    if not events:
        return
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only IMAP EXAMINE witness for \\Seen flag transitions."
    )
    ap.add_argument(
        "--host",
        default=os.environ.get("MAILTRUTH_HOST", "imap.gmail.com"),
        help="IMAP TLS hostname (default: MAILTRUTH_HOST or imap.gmail.com)",
    )
    ap.add_argument("--port", type=int, default=993, help="IMAP TLS port (default: 993)")
    ap.add_argument(
        "--user",
        default=os.environ.get("MAILTRUTH_USER"),
        help="IMAP account username (default: MAILTRUTH_USER env var)",
    )
    ap.add_argument("--mailbox", default="INBOX", help="Mailbox to EXAMINE read-only")
    ap.add_argument(
        "--state",
        type=Path,
        default=Path("./out/mailtruth-state.json"),
        help="Path to local UID->flags state snapshot",
    )
    ap.add_argument(
        "--log",
        type=Path,
        default=Path("./out/mailtruth-events.jsonl"),
        help="Append-only JSONL transition log",
    )
    ap.add_argument(
        "--poll-seconds",
        type=int,
        default=0,
        help="If > 0, poll continuously at this interval; if 0, run a single read-only pass",
    )
    args = ap.parse_args(argv)

    password = os.environ.get("MAILTRUTH_PASS")
    if not args.user or not password:
        print(
            "MAILTRUTH ERROR: set MAILTRUTH_USER (or --user) and MAILTRUTH_PASS in environment.",
            file=sys.stderr,
        )
        return 2

    prev_flags: dict[str, list[str]] = {}
    if args.state.is_file():
        try:
            prev_flags = json.loads(args.state.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            prev_flags = {}

    while True:
        curr_flags, headers = fetch_readonly_snapshot(
            host=args.host,
            user=args.user,
            password=password,
            mailbox=args.mailbox,
            port=args.port,
        )
        events = diff_mailbox_flags(prev_flags, curr_flags, headers)
        append_events(args.log, events)
        args.state.parent.mkdir(parents=True, exist_ok=True)
        args.state.write_text(json.dumps(curr_flags, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        prev_flags = curr_flags
        print(
            json.dumps(
                {
                    "utc_iso": utc_now_iso(),
                    "uid_count": len(curr_flags),
                    "transitions": len(events),
                }
            )
        )
        if args.poll_seconds <= 0:
            break
        time.sleep(args.poll_seconds)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""verify_clean.py — Repository cleanliness, secret, PII, and contamination gate.

Enforces four non-negotiable guarantees across every tracked/unignored file in shriek:
  1. Zero secrets, API keys, OAuth client secrets, bearer tokens, or private keys.
  2. Zero personal identifiers, case codenames, personal emails, or host user paths
     (verified via SHA-256 token prefix matching so no personal tokens live in this file).
  3. Zero foreign-agent dotdirs or instruction files (.claude*, .hermes*, .gemini*,
     CLAUDE.md, GEMINI.md, AGENTS.md, SKILL.md, FLAGS.md, .cursorrules, NOTES.md).
  4. Zero binary blobs or oversized artifacts (> 250 KiB).

Exit codes:
  0 — CLEAN
  1 — VIOLATIONS FOUND
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

MAX_FILE_BYTES = 250 * 1024

# SHA-256[:16] digests of lowercased personal names, usernames, emails, and case codenames.
# Storing digests keeps the scanner itself 100% free of personal/case strings.
BLOCKED_TOKEN_SHA256_PREFIXES = frozenset({
    "854cc95cc270f0b3",
    "f27585c0348b460b",
    "a8d2cc25b929dbfd",
    "fbe0f95b60b28efd",
    "ff9c57e2c3d56976",
    "c21595318e4ea0c6",
    "e75485d9bf1229ca",
    "d27fe066be82a7f4",
    "cb549c0cbc843760",
    "ac0b5f134813c686",
    "137051ea4a6b20de",
    "bbc5bd79e22d06a3",
    "1316c85965d4efac",
    "50a284e85b53a8fd",
    "48835e4ed6c6fdb2",
    "86c06de32ea9d1b8",
    "624df1b614db5328",
    "7e3012cffd68a73e",
    "166491cb5ce4eacf",
    "e8c3b15cb5e77be9",
    "52e71fb16b98c78f",
    "07fb7bc699331d65",
})

FORBIDDEN_FILENAMES = frozenset({
    "claude.md",
    "gemini.md",
    "agents.md",
    "skill.md",
    "flags.md",
    "soul.md",
    "notes.md",
    "tasks.md",
    ".cursorrules",
    ".windsurfrules",
    ".ds_store",
    ".env",
})

FORBIDDEN_DIR_PREFIXES = (
    ".claude",
    ".hermes",
    ".gemini",
    ".cursor",
)

FORBIDDEN_EXTENSIONS = frozenset({
    ".duckdb",
    ".sqlite",
    ".sqlite3",
    ".mbox",
    ".hive",
    ".regf",
    ".evtx",
    ".pcap",
    ".pcapng",
    ".perfetto-trace",
    ".raw",
    ".lime",
    ".img",
    ".dmg",
    ".iso",
    ".pem",
    ".p12",
    ".pfx",
    ".kdbx",
})

# Assembled from fragments so static greps for raw credential prefixes stay clean.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("google-oauth-secret", re.compile("GOC" + "SPX-[A-Za-z0-9_-]{12,}")),
    ("google-api-key", re.compile("AIza" + "Sy[A-Za-z0-9_-]{25,}")),
    ("google-access-token", re.compile("ya29" + r"\.[A-Za-z0-9_-]{20,}")),
    ("github-pat", re.compile("(?:ghp_|gho_|github_pat_)[A-Za-z0-9_]{20,}")),
    ("openai-key", re.compile("sk-" + "proj-[A-Za-z0-9_-]{20,}")),
    ("aws-access-key", re.compile("AK" + "IA[0-9A-Z]{16}")),
    ("slack-token", re.compile("xox" + "[baprs]-[0-9A-Za-z-]{16,}")),
    ("pem-private-key", re.compile("-----BEGIN [A-Z0-9 ]*" + "PRIVATE KEY-----")),
]

HOST_USER_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/(?!chronos\b|root\b)[A-Za-z0-9._-]+)")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
ALLOWED_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
TOKEN_RE = re.compile(r"[A-Za-z0-9_]{4,64}")


def token_sha_prefix(tok: str) -> str:
    return hashlib.sha256(tok.lower().encode("utf-8")).hexdigest()[:16]


def _is_gitignored_ds_store(root: Path, rel_path: Path) -> bool:
    if rel_path.name != ".DS_Store" or not (root / ".git").exists():
        return False
    res = subprocess.run(
        ["git", "-C", str(root), "check-ignore", "-q", rel_path.as_posix()],
        capture_output=True,
        check=False,
    )
    return res.returncode == 0


def iter_repo_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        # Skip .git internal metadata and Python caches, but inspect .githooks!
        dirnames[:] = [
            d for d in sorted(dirnames)
            if d not in {".git", "__pycache__", ".pytest_cache", ".venv", "venv"}
        ]
        for fn in sorted(filenames):
            rel_path = rel_dir / fn
            if _is_gitignored_ds_store(root, rel_path):
                continue
            yield Path(dirpath) / fn, rel_path


def scan_repo(root: Path) -> list[str]:
    violations: list[str] = []
    self_rel = Path("scripts/verify_clean.py")

    for full_path, rel_path in iter_repo_files(root):
        parts_lower = [p.lower() for p in rel_path.parts]

        # 1. Check directory & filename rules
        for part in parts_lower[:-1]:
            if any(part.startswith(pref) for pref in FORBIDDEN_DIR_PREFIXES):
                violations.append(f"{rel_path}: forbidden agent directory component '{part}'")
            if part.endswith(".seal"):
                violations.append(f"{rel_path}: seal custody directory inside repo '{part}'")

        fname_lower = parts_lower[-1]
        if fname_lower in FORBIDDEN_FILENAMES or fname_lower.startswith("._"):
            violations.append(f"{rel_path}: forbidden filename '{rel_path.name}'")
        if any(fname_lower.startswith(pref) for pref in FORBIDDEN_DIR_PREFIXES):
            violations.append(f"{rel_path}: forbidden agent config file '{rel_path.name}'")
        if full_path.suffix.lower() in FORBIDDEN_EXTENSIONS:
            violations.append(f"{rel_path}: forbidden binary/evidence extension '{full_path.suffix}'")

        # 2. Check size & binary content
        try:
            st = full_path.lstat()
        except OSError as exc:
            violations.append(f"{rel_path}: stat error: {exc}")
            continue

        if st.st_size > MAX_FILE_BYTES:
            violations.append(f"{rel_path}: file size {st.st_size} exceeds {MAX_FILE_BYTES} bytes")
            continue

        raw = full_path.read_bytes()
        if b"\x00" in raw[:8192]:
            violations.append(f"{rel_path}: binary NUL byte detected (repo is text/source only)")
            continue

        text = raw.decode("utf-8", errors="replace")

        # 3. Check secret patterns
        for label, rx in SECRET_PATTERNS:
            m = rx.search(text)
            if m:
                violations.append(f"{rel_path}: secret pattern match [{label}]")

        # 4. Check hardcoded host user paths (/Users/<name>, /home/<name>)
        if rel_path != self_rel:
            m_path = HOST_USER_PATH_RE.search(text)
            if m_path:
                violations.append(f"{rel_path}: hardcoded host user path '{m_path.group(0)}'")

        # 5. Check email addresses (only RFC 2606 example.* domains permitted)
        for m_email in EMAIL_RE.finditer(text):
            domain = m_email.group(1).lower()
            if domain not in ALLOWED_EMAIL_DOMAINS:
                violations.append(f"{rel_path}: non-placeholder email domain '@{domain}'")

        # 6. Check SHA-256 hashed personal/case token blocklist across path & content
        for tok in TOKEN_RE.findall(str(rel_path) + "\n" + text):
            h = token_sha_prefix(tok)
            if h in BLOCKED_TOKEN_SHA256_PREFIXES:
                violations.append(
                    f"{rel_path}: blocked personal/case identifier token (sha256[:16]={h})"
                )

    return violations


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify shriek repository cleanliness.")
    ap.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (default: parent of scripts/)",
    )
    args = ap.parse_args(argv)
    root = args.root.resolve()

    violations = scan_repo(root)
    if violations:
        print(f"VERIFY-CLEAN: FAIL ({len(violations)} violation(s))", file=sys.stderr)
        for v in violations[:50]:
            print(f"  - {v}", file=sys.stderr)
        return 1

    file_count = sum(1 for _ in iter_repo_files(root))
    print(f"VERIFY-CLEAN: PASS ({file_count} files scanned, 0 violations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

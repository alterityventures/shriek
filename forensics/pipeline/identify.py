#!/usr/bin/env python3
"""identify.py — Stage S4 boxed file-type, polyglot, archive-TOC, and credential identifier.

Designed to run inside `Dockerfile.forensics` (`--network none --read-only`):
  1. Re-verifies full-file streaming SHA-256 against the Stage S3 manifest (`SHA256-VERIFY-FAIL` on drift).
  2. Identifies true file format from magic signatures, container sub-headers (`RIFF`, `ftyp`,
     `ustar`, DMG `koly` trailer, ZIP member TOC), and UTF-16/UTF-8 text heuristics.
  3. Flags extension-vs-magic spoofing (`EXT-MAGIC-CONFLICT`) and embedded secondary headers
     (`POLYGLOT-EMBED`).
  4. Inspects archive TOCs (`ZIP`/`APK`/`DOCX`/`JAR`/`TAR`) via directory headers ONLY — never
     extracts member payloads.
  5. Enforces credential withholding (`CREDENTIAL-CLASS`): any file matching credential filename
     or token-prefix patterns has `"cred_withheld": True` and zero content preview emitted.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import re
import tarfile
import zipfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "shriek.forensics.identify.v2"
HEAD_WINDOW = 65536
TAIL_WINDOW = 4096
STREAM_CHUNK = 4 * 1024 * 1024

MAGICS: list[tuple[int, bytes, str]] = [
    (0, b"\x7fELF", "ELF"),
    (0, b"MZ", "PE-MZ"),
    (0, b"\xcf\xfa\xed\xfe", "MACH-O-64"),
    (0, b"\xfe\xed\xfa\xcf", "MACH-O-64-BE"),
    (0, b"\xca\xfe\xba\xbe", "MACH-O-FAT-OR-CLASS"),
    (0, b"\x89PNG\r\n\x1a\n", "PNG"),
    (0, b"\xff\xd8\xff", "JPEG"),
    (0, b"GIF87a", "GIF"),
    (0, b"GIF89a", "GIF"),
    (0, b"%PDF-", "PDF"),
    (0, b"SQLite format 3\x00", "SQLITE3"),
    (8, b"DUCK", "DUCKDB"),
    (0, b"regf", "REGF-HIVE"),
    (0, b"HvLE", "REGF-HVLE-LOG"),
    (0, b"ElfFile\x00", "EVTX"),
    (0, b"\xd4\xc3\xb2\xa1", "PCAP-LE"),
    (0, b"\xa1\xb2\xc3\xd4", "PCAP-BE"),
    (0, b"\x0a\x0d\x0d\x0a", "PCAPNG"),
    (0, b"PK\x03\x04", "ZIP"),
    (0, b"PK\x05\x06", "ZIP-EMPTY"),
    (0, b"\x1f\x8b\x08", "GZIP"),
    (0, b"BZh", "BZIP2"),
    (0, b"\xfd7zXZ\x00", "XZ"),
    (0, b"\x28\xb5\x2f\xfd", "ZSTD"),
    (0, b"7z\xbc\xaf\x27\x1c", "7Z"),
    (0, b"Rar!\x1a\x07", "RAR"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2-CFB"),
    (0, b"\x00asm", "WASM"),
    (0, b"dex\n", "DEX-ANDROID"),
    (0, b"LUKS\xba\xbe", "LUKS"),
    (0, b"QFI\xfb", "QCOW2"),
    (0, b"KDMV", "VMDK"),
    (0, b"EMiL", "LIME-RAM"),
    (0, b"\x03\xf3\r\n", "PYC"),
    (0, b"age-encryption.org/v1", "AGE-ENCRYPTED"),
    (0, b"openssh-key-v1\x00", "OPENSSH-KEY-BIN"),
]

CRED_NAME_RE = re.compile(
    r"(?:^|/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|authorized_keys|known_hosts|"
    r"\.netrc|\.npmrc|\.pypirc|credentials\.json|client_secret[^/]*\.json|"
    r"service[-_]account[^/]*\.json|cookies\.sqlite|Login Data|key4\.db|"
    r"[^/]*\.kdbx|[^/]*\.pfx|[^/]*\.p12|[^/]*\.pem)$",
    re.IGNORECASE,
)

# Short byte prefixes checked in-memory only; never echoed to output.
CRED_CONTENT_MARKERS: list[tuple[bytes, str]] = [
    (b"-----BEGIN " + b"PRIVATE KEY-----", "pem-pkcs8-private-key"),
    (b"-----BEGIN RSA " + b"PRIVATE KEY-----", "pem-rsa-private-key"),
    (b"-----BEGIN EC " + b"PRIVATE KEY-----", "pem-ec-private-key"),
    (b"-----BEGIN OPENSSH " + b"PRIVATE KEY-----", "openssh-private-key"),
    (b"GOC" + b"SPX-", "google-oauth-secret-prefix"),
    (b"AIza" + b"Sy", "google-api-key-prefix"),
    (b"ghp_", "github-pat-prefix"),
    (b"github_pat_", "github-fine-pat-prefix"),
    (b"AK" + b"IA", "aws-access-key-prefix"),
    (b"xoxb-", "slack-bot-token-prefix"),
]

TEXT_OR_BENIGN_EXTS = {
    ".txt": {"TEXT-UTF8", "UTF16-LE", "UTF16-BE", "EMPTY"},
    ".md": {"TEXT-UTF8", "UTF16-LE", "UTF16-BE", "EMPTY"},
    ".csv": {"TEXT-UTF8", "UTF16-LE", "UTF16-BE", "EMPTY"},
    ".json": {"TEXT-UTF8", "UTF16-LE", "UTF16-BE", "EMPTY"},
    ".jsonl": {"TEXT-UTF8", "UTF16-LE", "UTF16-BE", "EMPTY"},
    ".png": {"PNG"},
    ".jpg": {"JPEG"},
    ".jpeg": {"JPEG"},
    ".gif": {"GIF"},
    ".pdf": {"PDF"},
    ".sqlite": {"SQLITE3"},
}

COMPRESSED_OR_ENCRYPTED_KINDS = {
    "PNG",
    "JPEG",
    "GIF",
    "WEBP",
    "MP4",
    "ZIP",
    "APK",
    "DOCX",
    "XLSX",
    "PPTX",
    "JAR",
    "GZIP",
    "BZIP2",
    "XZ",
    "ZSTD",
    "7Z",
    "RAR",
    "LUKS",
    "AGE-ENCRYPTED",
}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 4)


def sniff_zip_kind(path: Path) -> tuple[str, int, list[str]]:
    """Classify ZIP-based container by member directory entries without extracting bytes."""
    try:
        with zipfile.ZipFile(path, mode="r") as zf:
            names = zf.namelist()
    except (OSError, zipfile.BadZipFile):
        return "ZIP-CORRUPT", 0, []

    name_set = set(names)
    if "AndroidManifest.xml" in name_set or "classes.dex" in name_set:
        kind = "APK"
    elif any(n.startswith("word/") for n in names):
        kind = "DOCX"
    elif any(n.startswith("xl/") for n in names):
        kind = "XLSX"
    elif any(n.startswith("ppt/") for n in names):
        kind = "PPTX"
    elif "META-INF/MANIFEST.MF" in name_set:
        kind = "JAR"
    elif any(n.startswith("Payload/") and ".app/" in n for n in names):
        kind = "IPA"
    else:
        kind = "ZIP"
    return kind, len(names), names[:20]


def sniff_tar_toc(path: Path) -> tuple[int, list[str]]:
    """Read tar header names without extracting member data."""
    try:
        with tarfile.open(path, mode="r:*") as tf:
            names: list[str] = []
            count = 0
            for member in tf:
                count += 1
                if len(names) < 20:
                    names.append(member.name)
            return count, names
    except (OSError, tarfile.TarError):
        return 0, []


def detect_magic(head: bytes, tail: bytes, size: int) -> str:
    if size == 0:
        return "EMPTY"

    for offset, sig, label in MAGICS:
        end = offset + len(sig)
        if len(head) >= end and head[offset:end] == sig:
            return label

    if len(head) >= 12 and head[:4] == b"RIFF":
        sub = head[8:12]
        if sub == b"WEBP":
            return "WEBP"
        if sub == b"WAVE":
            return "WAV"
        if sub == b"AVI ":
            return "AVI"
        return "RIFF"

    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"mif1"):
            return "HEIC"
        if brand in (b"qt  ",):
            return "MOV"
        return "MP4"

    if len(head) >= 262 and head[257:262] == b"ustar":
        return "TAR"

    if len(tail) >= 512 and tail[-512:-508] == b"koly":
        return "DMG"

    # UTF-16 BOM or alternating-NUL ASCII text
    if head.startswith(b"\xff\xfe"):
        return "UTF16-LE"
    if head.startswith(b"\xfe\xff"):
        return "UTF16-BE"
    if len(head) >= 16 and b"\x00" in head[:64]:
        even_nuls = sum(1 for b in head[0:64:2] if b == 0)
        odd_nuls = sum(1 for b in head[1:64:2] if b == 0)
        if odd_nuls >= 20 and even_nuls == 0:
            return "UTF16-LE"
        if even_nuls >= 20 and odd_nuls == 0:
            return "UTF16-BE"

    # UTF-8 text heuristic (no raw NULs in head and valid UTF-8 prefix)
    if b"\x00" not in head[:4096]:
        sample = head[:4096]
        try:
            sample.decode("utf-8")
            return "TEXT-UTF8"
        except UnicodeDecodeError:
            # Trim up to 3 trailing multi-byte continuation bytes at boundary
            for trim in (1, 2, 3):
                try:
                    sample[:-trim].decode("utf-8")
                    return "TEXT-UTF8"
                except UnicodeDecodeError:
                    continue

    return "BINARY-UNKNOWN"


def detect_polyglot(head: bytes, tail: bytes, primary_kind: str) -> list[str]:
    """Detect embedded archive/executable/PDF headers after offset 64."""
    hits: list[str] = []
    window = head[64:]
    if primary_kind not in ("ZIP", "APK", "DOCX", "XLSX", "PPTX", "JAR", "IPA"):
        if b"PK\x03\x04" in window or b"PK\x05\x06" in tail:
            hits.append("EMBEDDED-ZIP")
    if primary_kind != "ELF" and b"\x7fELF" in window:
        hits.append("EMBEDDED-ELF")
    if primary_kind != "PDF" and b"%PDF-" in window:
        hits.append("EMBEDDED-PDF")
    return hits


def check_credentials(rel_path: str, head: bytes) -> tuple[bool, str | None]:
    if CRED_NAME_RE.search(rel_path):
        return True, "credential-filename-match"
    for marker, label in CRED_CONTENT_MARKERS:
        if marker in head:
            return True, label
    return False, None


def identify_file(
    path: Path,
    rel_path: str | None = None,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Inspect a single file and return a Stage S4 identification record."""
    logical_rel = rel_path or path.name
    flags: list[str] = []

    h = hashlib.sha256()
    size = 0
    head = b""
    tail_ring = bytearray()

    with path.open("rb") as fh:
        while True:
            chunk = fh.read(STREAM_CHUNK)
            if not chunk:
                break
            if len(head) < HEAD_WINDOW:
                need = HEAD_WINDOW - len(head)
                head += chunk[:need]
            if len(chunk) >= TAIL_WINDOW:
                tail_ring[:] = chunk[-TAIL_WINDOW:]
            else:
                combined = bytes(tail_ring) + chunk
                tail_ring[:] = combined[-TAIL_WINDOW:]
            h.update(chunk)
            size += len(chunk)

    actual_sha = h.hexdigest()
    if expected_sha256 is None:
        sha_verify = "UNCHECKED"
    elif actual_sha == expected_sha256:
        sha_verify = "OK"
    else:
        sha_verify = "MISMATCH"
        flags.append("SHA256-VERIFY-FAIL")

    tail = bytes(tail_ring)
    magic_kind = detect_magic(head, tail, size)

    archive_toc_count: int | None = None
    archive_toc_sample: list[str] = []
    if magic_kind == "ZIP":
        magic_kind, archive_toc_count, archive_toc_sample = sniff_zip_kind(path)
    elif magic_kind == "TAR":
        archive_toc_count, archive_toc_sample = sniff_tar_toc(path)

    ext = Path(logical_rel).suffix.lower()
    if ext in TEXT_OR_BENIGN_EXTS and magic_kind not in TEXT_OR_BENIGN_EXTS[ext]:
        flags.append("EXT-MAGIC-CONFLICT")

    poly_hits = detect_polyglot(head, tail, magic_kind)
    if poly_hits:
        flags.append("POLYGLOT-EMBED")

    ent = shannon_entropy(head)
    if size >= 1024 and ent >= 7.85 and magic_kind not in COMPRESSED_OR_ENCRYPTED_KINDS:
        flags.append("HIGH-ENTROPY")

    cred_withheld, cred_reason = check_credentials(logical_rel, head)
    if cred_withheld:
        flags.append("CREDENTIAL-CLASS")

    rec: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "rel_path": logical_rel,
        "bytes": size,
        "sha256": actual_sha,
        "sha256_verify": sha_verify,
        "ext": ext,
        "magic_kind": magic_kind,
        "entropy_head64k": ent,
        "flags": flags,
        "polyglot_details": poly_hits,
        "cred_withheld": cred_withheld,
        "cred_reason": cred_reason,
    }
    if archive_toc_count is not None:
        rec["archive_toc_count"] = archive_toc_count
        # Withhold member names if credential container, otherwise emit safe TOC sample
        rec["archive_toc_sample"] = [] if cred_withheld else archive_toc_sample
    return rec


def identify_manifest(
    evidence_root: Path,
    manifest_path: Path,
    out_path: Path,
    logical_prefix: str = "",
) -> dict[str, int]:
    evidence_root = evidence_root.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    stats = {"processed": 0, "mismatches": 0, "conflicts": 0, "cred_withheld": 0, "errors": 0}

    with (
        manifest_path.open("r", encoding="utf-8") as mfh,
        out_path.open("w", encoding="utf-8") as ofh,
    ):
        for raw_line in mfh:
            line = raw_line.strip()
            if not line:
                continue
            item = json.loads(line)
            rel = item.get("rel_path")
            if not isinstance(rel, str):
                continue
            expected_sha = item.get("sha256")
            local_rel = rel[len(logical_prefix) :].lstrip("/") if (logical_prefix and rel.startswith(logical_prefix)) else rel
            fpath = evidence_root / local_rel

            try:
                rec = identify_file(fpath, rel_path=rel, expected_sha256=expected_sha)
                stats["processed"] += 1
                if rec["sha256_verify"] == "MISMATCH":
                    stats["mismatches"] += 1
                if "EXT-MAGIC-CONFLICT" in rec["flags"] or "POLYGLOT-EMBED" in rec["flags"]:
                    stats["conflicts"] += 1
                if rec["cred_withheld"]:
                    stats["cred_withheld"] += 1
            except OSError as exc:
                stats["errors"] += 1
                rec = {
                    "schema": SCHEMA_VERSION,
                    "rel_path": rel,
                    "sha256": expected_sha,
                    "sha256_verify": "ERROR",
                    "error": f"{type(exc).__name__}: {exc}",
                    "flags": ["READ-ERROR"],
                }
            ofh.write(json.dumps(rec, sort_keys=True) + "\n")
        ofh.flush()
        os.fsync(ofh.fileno())
    return stats


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Stage S4 boxed magic, polyglot, archive-TOC, and credential-class identifier."
    )
    ap.add_argument("--evidence-root", required=True, type=Path, help="Read-only evidence root (/e)")
    ap.add_argument("--manifest", required=True, type=Path, help="Input S3 objects.jsonl manifest")
    ap.add_argument("--out", required=True, type=Path, help="Output identified.jsonl path")
    ap.add_argument(
        "--logical-prefix",
        default="",
        help="Optional prefix to strip from manifest rel_path when resolving under --evidence-root",
    )
    args = ap.parse_args(argv)

    stats = identify_manifest(
        evidence_root=args.evidence_root,
        manifest_path=args.manifest,
        out_path=args.out,
        logical_prefix=args.logical_prefix,
    )
    print(json.dumps(stats, sort_keys=True))
    return 1 if stats["mismatches"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())

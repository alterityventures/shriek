#!/usr/bin/env python3
"""encchain.py — Recursive multi-encoding chain detector and unwinder.

Unwinds nested obfuscation/encoding pipelines commonly encountered in forensic
artifacts without executing untrusted payloads:
  - Hexadecimal (contiguous or whitespace/colon separated)
  - Base64 (standard & URL-safe, with missing-padding recovery)
  - Base32 (RFC 4648)
  - URL percent-encoding (`%XX`)
  - Binary 8-bit ASCII bitstrings (`01000001 ...`)
  - Decimal ASCII/UTF-8 byte arrays (`72 101 108 108 111`)
  - Unicode Braille patterns (`U+2800`..`U+283F` Grade-1 ASCII mapping)
  - Greek-to-Latin phonetic/homoglyph transliteration
  - Caesar / ROT-1..25 shifts (scored against printable English trigram/word heuristics)
  - String reversal (when combined with or yielding structured encoding/text)
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
import urllib.parse
from typing import Any

HEX_CLEAN_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{8,}$")
HEX_SEP_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[\s:,-])+[0-9a-fA-F]{2}$")
B64_RE = re.compile(r"^[A-Za-z0-9+/_-]{8,}={0,2}$")
B32_RE = re.compile(r"^[A-Z2-7]{8,}={0,6}$")
PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
BITS_RE = re.compile(r"^(?:[01]{8}\s*){4,}$")
DEC_BYTES_RE = re.compile(r"^(?:\d{1,3}[\s,]+){3,}\d{1,3}$")

# Standard 6-dot Unicode Braille (U+2800..U+283F) Grade-1 ASCII table
BRAILLE_TO_ASCII: dict[str, str] = {
    "\u2800": " ",
    "\u2801": "a",
    "\u2803": "b",
    "\u2809": "c",
    "\u2819": "d",
    "\u2811": "e",
    "\u280b": "f",
    "\u281b": "g",
    "\u2813": "h",
    "\u280a": "i",
    "\u281a": "j",
    "\u2805": "k",
    "\u2807": "l",
    "\u280d": "m",
    "\u281d": "n",
    "\u2815": "o",
    "\u280f": "p",
    "\u281f": "q",
    "\u2817": "r",
    "\u280e": "s",
    "\u281e": "t",
    "\u2825": "u",
    "\u2827": "v",
    "\u283a": "w",
    "\u282d": "x",
    "\u283d": "y",
    "\u2835": "z",
    "\u2832": ".",
    "\u2802": ",",
    "\u2824": "-",
    "\u280c": "/",
    "\u2812": ":",
}
ASCII_TO_BRAILLE: dict[str, str] = {v: k for k, v in BRAILLE_TO_ASCII.items()}

BRAILLE_DIGITS: dict[str, str] = {
    "a": "1",
    "b": "2",
    "c": "3",
    "d": "4",
    "e": "5",
    "f": "6",
    "g": "7",
    "h": "8",
    "i": "9",
    "j": "0",
}

GREEK_MAP = str.maketrans(
    {
        "α": "a", "β": "b", "γ": "g", "δ": "d", "ε": "e", "ζ": "z", "η": "e",
        "θ": "th", "ι": "i", "κ": "k", "λ": "l", "μ": "m", "ν": "n", "ξ": "x",
        "ο": "o", "π": "p", "ρ": "r", "σ": "s", "ς": "s", "τ": "t", "υ": "u",
        "φ": "ph", "χ": "ch", "ψ": "ps", "ω": "o",
        "Α": "A", "Β": "B", "Γ": "G", "Δ": "D", "Ε": "E", "Ζ": "Z", "Η": "E",
        "Θ": "Th", "Ι": "I", "Κ": "K", "Λ": "L", "Μ": "M", "Ν": "N", "Ξ": "X",
        "Ο": "O", "Π": "P", "Ρ": "R", "Σ": "S", "Τ": "T", "Υ": "U", "Φ": "Ph",
        "Χ": "Ch", "Ψ": "Ps", "Ω": "O",
    }
)

COMMON_ENGLISH_MARKERS = (
    " the ", " and ", " for ", " with ", " from ", " this ", " that ",
    "http", "://", "layer", "token", "key", "secret", "path", "host",
    "alpha", "beta", "observation", "system", "admin", "user",
)


def encode_braille_grade1(text: str) -> str:
    """Helper used by tests and `--demo` to encode ASCII strings into Unicode Braille."""
    out: list[str] = []
    for ch in text:
        low = ch.lower()
        if ch.isupper():
            out.append("\u2820")  # Braille capital indicator
        if ch.isdigit():
            rev_digit = {v: k for k, v in BRAILLE_DIGITS.items()}[ch]
            out.append("\u283c" + ASCII_TO_BRAILLE[rev_digit])
        elif low in ASCII_TO_BRAILLE:
            out.append(ASCII_TO_BRAILLE[low])
        else:
            out.append(ch)
    return "".join(out)


def _decode_bytes_to_text(raw: bytes) -> str | None:
    if not raw:
        return None
    # Check UTF-16LE with BOM or alternating NULs
    if len(raw) >= 4 and len(raw) % 2 == 0:
        if raw.startswith(b"\xff\xfe"):
            try:
                return raw[2:].decode("utf-16-le")
            except UnicodeDecodeError:
                pass
        odd_zeros = sum(1 for b in raw[1::2] if b == 0)
        even_zeros = sum(1 for b in raw[0::2] if b == 0)
        if odd_zeros >= len(raw) // 2 * 0.8 and even_zeros == 0:
            try:
                return raw.decode("utf-16-le")
            except UnicodeDecodeError:
                pass
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None

    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable / max(len(decoded), 1) < 0.85:
        return None
    return decoded


def readability_score(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t") / n
    if printable < 0.85:
        return 0.0

    ascii_letters = sum(1 for c in text if ("a" <= c.lower() <= "z") or c in " -_/:.") / n
    braille_chars = sum(1 for c in text if 0x2800 <= ord(c) <= 0x28FF) / n
    bonus = 0.0
    low = f" {text.lower()} "
    for m in COMMON_ENGLISH_MARKERS:
        if m in low:
            bonus += 0.12

    # Reward intermediate structured encodings (hex, base64, braille) so multi-hop chains keep unwinding
    enc_bonus = 0.0
    stripped = text.strip()
    if braille_chars >= 0.6:
        enc_bonus = 0.35
    elif HEX_CLEAN_RE.match(stripped) or HEX_SEP_RE.match(stripped):
        enc_bonus = 0.25
    elif B64_RE.match(stripped) and len(stripped) >= 12:
        enc_bonus = 0.20

    return round(min(2.0, printable * 0.4 + ascii_letters * 0.45 + bonus + enc_bonus), 4)


def try_single_step_decoders(text: str) -> list[tuple[str, str]]:
    """Return `(decoder_name, decoded_text)` candidates for one hop."""
    s = text.strip()
    if not s:
        return []
    candidates: list[tuple[str, str]] = []

    # 1. Hex
    if HEX_CLEAN_RE.match(s) and len(s) % 2 == 0:
        hex_body = s[2:] if s.lower().startswith("0x") else s
        try:
            dec = _decode_bytes_to_text(bytes.fromhex(hex_body))
            if dec and dec != text:
                candidates.append(("hex", dec))
        except ValueError:
            pass
    elif HEX_SEP_RE.match(s):
        hex_body = re.sub(r"[\s:,-]+", "", s)
        try:
            dec = _decode_bytes_to_text(bytes.fromhex(hex_body))
            if dec and dec != text:
                candidates.append(("hex", dec))
        except ValueError:
            pass

    # 2. Binary 8-bit strings
    if BITS_RE.match(s):
        bits = re.sub(r"\s+", "", s)
        if len(bits) % 8 == 0:
            raw = bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))
            dec = _decode_bytes_to_text(raw)
            if dec and dec != text:
                candidates.append(("binary-bits", dec))

    # 3. Decimal byte sequence
    if DEC_BYTES_RE.match(s):
        nums = [int(tok) for tok in re.split(r"[\s,]+", s) if tok]
        if all(0 <= v <= 255 for v in nums):
            dec = _decode_bytes_to_text(bytes(nums))
            if dec and dec != text:
                candidates.append(("decimal-bytes", dec))

    # 4. URL percent-encoding
    if PCT_RE.search(s):
        unq = urllib.parse.unquote(s)
        if unq != s:
            candidates.append(("url", unq))

    # 5. Base64 (standard & urlsafe) — skip pure hex strings to avoid false-positive b64
    if B64_RE.match(s) and not (HEX_CLEAN_RE.match(s) and len(s) % 2 == 0):
        padded = s + ("=" * ((4 - len(s) % 4) % 4))
        for label, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
            try:
                raw = fn(padded.encode("ascii"))
                dec = _decode_bytes_to_text(raw)
                if dec and dec != text:
                    candidates.append((label, dec))
                    break
            except (binascii.Error, ValueError):
                continue

    # 6. Base32
    if B32_RE.match(s):
        padded32 = s + ("=" * ((8 - len(s) % 8) % 8))
        try:
            raw = base64.b32decode(padded32.encode("ascii"))
            dec = _decode_bytes_to_text(raw)
            if dec and dec != text:
                candidates.append(("base32", dec))
        except (binascii.Error, ValueError):
            pass

    # 7. Unicode Braille Grade-1
    braille_count = sum(1 for ch in s if 0x2800 <= ord(ch) <= 0x283F)
    if braille_count >= max(3, int(len(s) * 0.6)):
        out_chars: list[str] = []
        cap_next = False
        num_mode = False
        for ch in s:
            if ch == "\u2820":
                cap_next = True
                continue
            if ch == "\u283c":
                num_mode = True
                continue
            mapped = BRAILLE_TO_ASCII.get(ch)
            if mapped is None:
                num_mode = False
                out_chars.append(ch)
                continue
            if mapped == " ":
                num_mode = False
                out_chars.append(" ")
                continue
            if num_mode and mapped in BRAILLE_DIGITS:
                out_chars.append(BRAILLE_DIGITS[mapped])
            else:
                num_mode = False
                out_chars.append(mapped.upper() if cap_next else mapped)
            cap_next = False
        dec_b = "".join(out_chars)
        if dec_b != text:
            candidates.append(("braille-grade1", dec_b))

    # 8. Greek transliteration
    greek_count = sum(1 for ch in s if 0x0370 <= ord(ch) <= 0x03FF)
    if greek_count >= max(3, int(len(s) * 0.4)):
        translit = s.translate(GREEK_MAP)
        if translit != s:
            candidates.append(("greek-translit", translit))

    # 9. ROT-N (emit only shifts that materially improve English marker readability)
    alpha_count = sum(1 for ch in s if "a" <= ch.lower() <= "z")
    if alpha_count >= 6 and braille_count == 0 and greek_count == 0:
        base_score = readability_score(s)
        best_rot: tuple[float, int, str] | None = None
        for shift in range(1, 26):
            shifted_chars: list[str] = []
            for ch in s:
                if "a" <= ch <= "z":
                    shifted_chars.append(chr((ord(ch) - 97 + shift) % 26 + 97))
                elif "A" <= ch <= "Z":
                    shifted_chars.append(chr((ord(ch) - 65 + shift) % 26 + 65))
                else:
                    shifted_chars.append(ch)
            cand_str = "".join(shifted_chars)
            sc = readability_score(cand_str)
            if sc > base_score + 0.10 and (best_rot is None or sc > best_rot[0]):
                best_rot = (sc, shift, cand_str)
        if best_rot is not None:
            candidates.append((f"rot{best_rot[1]}", best_rot[2]))

    # 10. Reverse (only if reversal unlocks a clean hex/base64/English string)
    rev = s[::-1]
    if rev != s and (
        (HEX_CLEAN_RE.match(rev) and len(rev) % 2 == 0)
        or readability_score(rev) > readability_score(s) + 0.15
    ):
        candidates.append(("reverse", rev))

    return candidates


def decode_chain(text: str, max_depth: int = 8) -> dict[str, Any]:
    """Unwind multi-layer encodings greedily with cycle prevention up to `max_depth`."""
    visited = {text.strip()}
    steps: list[dict[str, Any]] = []
    current = text

    for depth in range(1, max_depth + 1):
        options = try_single_step_decoders(current)
        # Filter out visited outputs and prevent redundant rot->rot or reverse->reverse loops
        last_dec = steps[-1]["decoder"] if steps else ""
        filtered = [
            (dec, out)
            for dec, out in options
            if out.strip() not in visited
            and not (dec == "reverse" and last_dec == "reverse")
            and not (dec.startswith("rot") and last_dec.startswith("rot"))
        ]
        if not filtered:
            break

        # Prefer structural decoders (hex, binary, base64, braille, url) over heuristic shifts
        priority = {
            "hex": 10,
            "binary-bits": 9,
            "decimal-bytes": 9,
            "braille-grade1": 8,
            "url": 7,
            "base64": 6,
            "base64url": 6,
            "base32": 5,
            "greek-translit": 4,
            "reverse": 2,
        }
        filtered.sort(
            key=lambda item: (priority.get(item[0], 3), readability_score(item[1])),
            reverse=True,
        )
        chosen_dec, chosen_out = filtered[0]
        visited.add(chosen_out.strip())
        steps.append(
            {
                "hop": depth,
                "decoder": chosen_dec,
                "output": chosen_out,
                "score": readability_score(chosen_out),
            }
        )
        current = chosen_out

    return {
        "schema": "shriek.forensics.encchain.v2",
        "input_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "hop_count": len(steps),
        "chain": [s["decoder"] for s in steps],
        "steps": steps,
        "final_text": current,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Detect and unwind nested multi-encoding chains."
    )
    ap.add_argument("payload", nargs="?", default=None, help="Encoded string (reads stdin if omitted)")
    ap.add_argument("--max-depth", type=int, default=8, help="Maximum decode hops (default: 8)")
    ap.add_argument(
        "--demo",
        action="store_true",
        help="Run a self-test unwinding Hex -> Base64 -> Braille Grade-1",
    )
    args = ap.parse_args(argv)

    if args.demo:
        plain = "observation-layer-alpha"
        braille = encode_braille_grade1(plain)
        b64 = base64.b64encode(braille.encode("utf-8")).decode("ascii")
        sample = b64.encode("ascii").hex()
    elif args.payload is not None:
        sample = args.payload
    else:
        sample = sys.stdin.read().strip()

    result = decode_chain(sample, max_depth=args.max_depth)
    print(json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Pure payload format sniffing, asset-type constants, and deterministic naming rules."""
from __future__ import annotations

import json

from .eras import gpart_of

ALL_ASSET_TYPES = ("texture", "sprite", "text", "audio", "video", "mesh")
DEFAULT_TYPES = ("texture", "sprite", "text")

CONTAINER_SUFFIX = {"unityfs": ".bundle", "riff": ".bundle", "fsb5": ".bundle", "ogg": ".bundle"}
ZESON_SUFFIXES = (".zeson", ".zson")
INDEX_GPARTS = frozenset(("assetbundle_index", "assetlinker_index"))

UNITYFS_MAGIC = b"UnityFS\x00"
RIFF_MAGIC = b"RIFF"


def sniff_container(pt: bytes) -> str | None:
    """Identify a plaintext payload container kind, or None if unrecognized/encrypted."""
    if pt[:8] == UNITYFS_MAGIC or pt[:7] == b"UnityFS":
        return "unityfs"
    if pt[:4] == b"PK\x03\x04":
        return "zip"
    if pt[:4] in (b"RIFF", b"FSB5", b"OggS"):
        return pt[:4].decode().lower()
    if pt.lstrip()[:1] in (b"{", b"["):
        try:
            json.loads(pt)
            return "json"
        except (ValueError, UnicodeDecodeError):
            return None
    return None


def looks_like_text(data: bytes) -> bool:
    """Plaintext text files (Unity .manifest, .atlas, CSV with CJK text, ...) are not containers."""
    sample = data[:8192]
    if not sample:
        return False
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError as e:
        if e.start < len(sample) - 4:
            return False
        sample = sample[: e.start]
        text = sample.decode("utf-8", errors="ignore")
        if not text:
            return False
    if any(ord(ch) < 32 or 127 <= ord(ch) < 160 for ch in text if ch not in "\t\n\r"):
        return False
    printable = sum(1 for ch in text if ch in "\t\n\r" or 32 <= ord(ch) < 127)
    return printable / len(text) >= 0.5


def is_protobuf_wire(data: bytes) -> bool:
    """True when the whole buffer parses strictly as protobuf wire format."""

    def varint(pos: int):
        v, shift = 0, 0
        while pos < len(data) and shift < 70:
            b = data[pos]
            v |= (b & 0x7F) << shift
            pos += 1
            if not b & 0x80:
                return v, pos
            shift += 7
        return None

    pos = fields = 0
    while pos < len(data):
        tag = varint(pos)
        if tag is None or tag[0] >> 3 == 0:
            return False
        pos, wt = tag[1], tag[0] & 7
        if wt == 0:
            v = varint(pos)
            if v is None:
                return False
            pos = v[1]
        elif wt == 1:
            pos += 8
        elif wt == 2:
            ln = varint(pos)
            if ln is None:
                return False
            pos = ln[1] + ln[0]
        elif wt == 5:
            pos += 4
        else:
            return False
        if pos > len(data):
            return False
        fields += 1
    return fields > 0


def unique_name(name: str, used: set[str]) -> str:
    """Deduplicate a filename within `used`, appending ~2/~3 before the extension."""
    if name not in used:
        used.add(name)
        return name
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    n = 2
    while True:
        cand = f"{stem}~{n}.{ext}" if ext else f"{stem}~{n}"
        if cand not in used:
            used.add(cand)
            return cand
        n += 1


def dec_filename(key: str, kind: str, used: set[str]) -> str:
    """Pick the output filename under dec/ for a decrypted entry."""
    base = key.replace("\\", "/").rsplit("/", 1)[-1]
    if kind == "zip":
        return unique_name(base if base.endswith((".zeson", ".zson", ".zip")) else f"{gpart_of(key)}.zeson", used)
    if kind in CONTAINER_SUFFIX:
        return unique_name(gpart_of(key) + CONTAINER_SUFFIX[kind], used)
    if kind == "json":
        return unique_name(base if base.endswith(".json") else f"{gpart_of(key)}.json", used)
    if kind == "protobuf":
        return unique_name(f"{base}.bin", used)
    if kind == "text":
        return unique_name(base, used)
    return unique_name(base, used)


def safe_name(name: str, maxlen: int = 110, extra_chars: str = "._- @+()[]") -> str:
    """Sanitize an asset or container path segment for cross-platform filesystem output."""
    s = "".join(c if (c.isalnum() or c in extra_chars) else "_" for c in str(name))
    return (s[:maxlen] or "unnamed").strip(" .") or "unnamed"

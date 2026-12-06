"""download use case — DevPlay CDN full asset download + decryption (Phase 3).

Mirrors scripts/cdn_pipeline.py as a package use case so `ck-downloader download`
runs the whole chain:

  resourceKey.json -> metadata.zip|metadata.json -> bundle_pass -> per-entry GET
  -> decrypt (plaintext | v2 | legacy) -> <out>/dec/

Both CDN eras are supported:
  7.9+   metadata.zip   ZipCrypto, BuildKey from the APK's BuildState blob
  <=7.8  metadata.json  plaintext, BuildKey is a literal UUID in global-metadata.dat
  2021   index/metadata.json + index/resourceKey.json, no BuildKey, no file token,
         nothing encrypted (UnityFS / RIFF / JSON / protobuf all plaintext)

The dec/ layout matches scripts/cdn_pipeline.py (UnityFS/RIFF/FSB5/OggS payloads
get a .bundle suffix, .zeson/.zson archives are unpacked), so extract_dec can
consume it as-is.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from ..infrastructure import cdn
from ..infrastructure.crypto import (
    EPOCH_SALT,
    MK_DEFAULT,
    decrypt_legacy,
    decrypt_v2,
    gpart_of,
    sniff_container,
)

CONTAINER_SUFFIX = {"unityfs": ".bundle", "riff": ".bundle", "fsb5": ".bundle", "ogg": ".bundle"}
ZESON_SUFFIXES = (".zeson", ".zson")


def sha1u(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest().upper()


def _looks_text(data: bytes) -> bool:
    """Plaintext text files (Unity .manifest, .atlas, CSV with CJK text, ...) are not containers.

    Decodes strictly as UTF-8, holds no control characters besides tab/CR/LF, and at
    least half of the *characters* are printable ASCII. Counting bytes would reject
    Korean/Chinese text (3 bytes per character); decoding strictly rejects ciphertext.
    """
    sample = data[:8192]
    if not sample:
        return False
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError as e:
        if e.start < len(sample) - 4:       # not just a character cut by the sample window
            return False
        sample = sample[:e.start]
        text = sample.decode("utf-8", errors="ignore")
        if not text:
            return False
    if any(ord(ch) < 32 or 127 <= ord(ch) < 160 for ch in text if ch not in "\t\n\r"):
        return False
    printable = sum(1 for ch in text if ch in "\t\n\r" or 32 <= ord(ch) < 127)
    return printable / len(text) >= 0.5


def _is_protobuf(data: bytes) -> bool:
    """True when the whole buffer parses as protobuf wire format.

    2021 roots store files/protobuf-binaries/* as plaintext protobuf. There is no
    magic number, so a strict walk (every byte consumed by well-formed fields) is
    the test; ciphertext does not parse to the exact end.
    """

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
        if tag is None or tag[0] >> 3 == 0:      # field number 0 is invalid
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
        else:                                    # groups (3/4) are not used by proto3
            return False
        if pos > len(data):
            return False
        fields += 1
    return fields > 0


def decrypt_entry(data: bytes, key: str, secrets: list[str], mk: bytes, salt: bytes,
                  encrypted: bool = True):
    """Content-sniffed decryption. Returns (plaintext, kind, scheme) or (None, None, None).

    Legacy keys the payload by its file name: 7.9-era by the full basename with
    extension (the .bank fix: e.g. Master.assets.bank), the 2022–2023 roots by the
    stem (vox_x.bank -> "vox_x"); both are tried.

    encrypted=False (2021 roots): nothing in the root is encrypted, so no decryption
    is attempted and plaintext protobuf is recognised at any size. Legacy XOR of a
    few-byte protobuf can itself parse as protobuf, so guessing must not run there.
    """
    if not data:
        return data, "text", "plaintext"         # zero-byte entries (empty server assets)
    kind = sniff_container(data)
    if kind:
        return data, kind, "plaintext"
    texty = _looks_text(data)
    # A few ciphertext bytes can happen to be printable: in encrypted eras give
    # decryption the first chance for tiny payloads, text is the fallback.
    if texty and (not encrypted or len(data) >= 32):
        return data, "text", "plaintext"
    if not encrypted:
        return (data, "protobuf", "plaintext") if _is_protobuf(data) else (None, None, None)
    stem = gpart_of(key)
    for sec in secrets:
        cand = decrypt_v2(data, sec, stem, mk, salt)
        kind = sniff_container(cand)
        if kind:
            return cand, kind, "v2"
    basename = key.replace("\\", "/").rsplit("/", 1)[-1]
    # 7.9-era Legacy keys by the full basename; the 2022–2023 roots key by the stem
    # (vox_x.bank -> "vox_x"). Content sniffing decides, so both are tried.
    for name in dict.fromkeys((basename, stem)):
        cand = decrypt_legacy(data, name)
        kind = sniff_container(cand)
        if kind:
            return cand, kind, "legacy"
    if texty:
        return data, "text", "plaintext"
    return None, None, None


def _unique_name(name: str, used: set[str]) -> str:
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


def _unique_path(dec_dir: Path, rel: str, used: set[str]) -> Path:
    rel = rel.replace("\\", "/")
    parent, _, base = rel.rpartition("/")
    name = _unique_name(base, used)
    dst = dec_dir / parent / name if parent else dec_dir / name
    dst.parent.mkdir(parents=True, exist_ok=True)
    return dst


def _save_raw(raw_dir: Path, key: str, data: bytes) -> None:
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / key.replace("\\", "/").replace("/", "_")).write_bytes(data)


def run_download(
    resource_hash: str,
    out_dir: Path,
    *,
    build_key: str | None = None,
    prefix: str | None = None,
    mk: bytes | None = None,
    salt: bytes | None = None,
    only: str | None = None,
    list_file: str | Path | None = None,
    limit: int | None = None,
    dry: bool = False,
    keep_raw: bool = False,
    cdn_host: str | None = None,
) -> dict:
    build_key = build_key or cdn.BUILDKEY_165
    mk = MK_DEFAULT if mk is None else mk
    salt = EPOCH_SALT if salt is None else salt
    out = Path(out_dir)
    t0 = time.time()

    man = cdn.fetch_manifest(resource_hash, build_key, prefix=prefix, host=cdn_host)
    srv, prefix, rk, files_all, era = (
        man["srv"],
        man["prefix"],
        man["resource_key"],
        man["files"],
        man["era"],
    )
    print(f"[download] {resource_hash} era={era} resource_key={rk} entries={len(files_all)}")

    allow = None
    if list_file:
        raw = json.loads(Path(list_file).read_text(encoding="utf-8"))
        entries = raw.get("files", raw) if isinstance(raw, dict) else raw
        allow = {e["key"] if isinstance(e, dict) else str(e) for e in entries}
    files = [
        e
        for e in files_all
        if (allow is None or e["key"] in allow) and (only is None or only in e["key"])
    ]
    if limit is not None:
        files = files[:limit]
    planned = sum(int(e.get("size") or 0) for e in files)
    print(f"[download] selected {len(files)}/{len(files_all)} entries, {planned / 2**20:.1f} MiB")

    has_bp = any(e["key"].endswith("/bundle_pass.zson") for e in files_all)
    if has_bp:
        cur, prev = cdn.bundle_pass(srv, prefix, files_all, build_key, mk, salt)
        secrets = [cur, prev, build_key, ""]
        print(f"[download] bundle_pass current={cur!r} previous={prev!r}")
    else:
        cur, prev = "", ""
        # Pre-7.9 manifests have no bundle_pass and no EncNew payloads: skip the
        # (expensive) v2 attempts entirely, Legacy is the only scheme there.
        # 2021 roots go further: nothing is encrypted, so run_download skips Legacy too.
        secrets = [] if era in ("legacy-json", "2021") else [build_key, ""]
        print("[download] no bundle_pass: legacy era, v2 skipped" if era in ("legacy-json", "2021")
              else "[download] no bundle_pass entry: v2 falls back to BuildKey/empty")

    report = {
        "resource_hash": resource_hash,
        "build_key": build_key,
        "prefix": prefix,
        "resource_key": rk,
        "era": era,
        "entries_total": len(files_all),
        "entries_selected": len(files),
        "planned_bytes": planned,
        "ok": 0,
        "failed": 0,
        "plaintext": 0,
        "text": 0,
        "protobuf": 0,
        "v2": 0,
        "legacy": 0,
        "hash_mismatch": 0,
        "bytes_in": 0,
        "bytes_out": 0,
        "elapsed_s": 0.0,
        "dry": dry,
        "failures": [],
    }
    if dry:
        report["elapsed_s"] = round(time.time() - t0, 1)
        return report

    dec_dir = out / "dec"
    raw_dir = out / "raw"
    dec_dir.mkdir(parents=True, exist_ok=True)
    (out / "manifest.json").write_text(
        json.dumps(
            {
                "resource_hash": resource_hash,
                "build_key": build_key,
                "prefix": prefix,
                "resource_key": rk,
                "era": era,
                "files": files,
            },
            ensure_ascii=False,
            indent=1,
        ),
        encoding="utf-8",
    )
    (out / "bundle_pass.json").write_text(
        json.dumps({"current": cur, "previous": prev}, ensure_ascii=False, indent=1),
        encoding="utf-8",
    )

    used: set[str] = set()
    for i, e in enumerate(files, 1):
        key = e["key"]
        data = cdn.download_entry(srv, prefix, e)
        report["bytes_in"] += len(data)
        if (e.get("hash") or "").upper() != sha1u(data):
            report["hash_mismatch"] += 1
            print(f"  HASH MISMATCH {key}")
        pt, kind, scheme = decrypt_entry(data, key, secrets, mk, salt, encrypted=era != "2021")
        if pt is None:
            report["failed"] += 1
            if len(report["failures"]) < 200:
                report["failures"].append(
                    {"key": key, "hash": e.get("hash"), "reason": "decrypt failed"}
                )
            _save_raw(raw_dir, key, data)
            print(f"  DEC FAIL {key}")
            continue
        report["ok"] += 1
        report[scheme] += 1
        if kind == "text":
            report["text"] += 1
        elif kind == "protobuf":
            report["protobuf"] += 1
        report["bytes_out"] += len(pt)
        if keep_raw:
            _save_raw(raw_dir, key, data)
        if kind == "zip" and key.lower().endswith(ZESON_SUFFIXES):
            for nm, blob in cdn.extract_zeson(pt).items():
                _unique_path(dec_dir, nm, used).write_bytes(blob)
        elif kind == "text":
            # Keep the original filename (extension included) for plaintext files.
            name = _unique_name(key.replace("\\", "/").rsplit("/", 1)[-1], used)
            (dec_dir / name).write_bytes(pt)
        elif kind == "protobuf":
            # files/protobuf-binaries/<Name> -> dec/protobuf/<Name>.bin (no magic, so
            # extract tools want the extension).
            (dec_dir / "protobuf").mkdir(exist_ok=True)
            name = _unique_name(key.replace("\\", "/").rsplit("/", 1)[-1] + ".bin", used)
            (dec_dir / "protobuf" / name).write_bytes(pt)
        else:
            name = _unique_name(gpart_of(key) + CONTAINER_SUFFIX.get(kind, ""), used)
            (dec_dir / name).write_bytes(pt)
        if i % 100 == 0:
            rate = report["bytes_in"] / max(1e-6, time.time() - t0) / 2**20
            print(f"  ...{i}/{len(files)} ok={report['ok']} fail={report['failed']} ({rate:.1f} MiB/s)")

    report["elapsed_s"] = round(time.time() - t0, 1)
    (out / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print(
        f"[download] done: ok={report['ok']} fail={report['failed']} "
        f"({report['plaintext']} plaintext / {report['v2']} v2 / {report['legacy']} legacy, "
        f"{report['text']} text, {report['protobuf']} protobuf)"
    )
    return report

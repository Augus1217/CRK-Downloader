"""download use case — DevPlay CDN full asset download + decryption (Phase 3).

Mirrors scripts/cdn_pipeline.py as a package use case so `ck-downloader download`
runs the whole chain:

  resourceKey.json -> metadata.zip|metadata.json -> bundle_pass -> per-entry GET
  -> decrypt (plaintext | v2 | legacy) -> <out>/dec/

Both CDN eras are supported:
  7.9+   metadata.zip   ZipCrypto, BuildKey from the APK's BuildState blob
  <=7.8  metadata.json  plaintext, BuildKey is a literal UUID in global-metadata.dat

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
    """Plaintext text files (Unity .manifest, .atlas, ...) are not containers."""
    sample = data[:8192]
    if not sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127)
    return printable / len(sample) >= 0.95


def decrypt_entry(data: bytes, key: str, secrets: list[str], mk: bytes, salt: bytes):
    """Content-sniffed decryption. Returns (plaintext, kind, scheme) or (None, None, None).

    v2 names the payload by Path.GetFileNameWithoutExtension, while Legacy uses the
    full basename *with* extension (the 7.9 .bank fix: e.g. Master.assets.bank).
    """
    kind = sniff_container(data)
    if kind:
        return data, kind, "plaintext"
    if _looks_text(data):
        return data, "text", "plaintext"
    stem = gpart_of(key)
    for sec in secrets:
        cand = decrypt_v2(data, sec, stem, mk, salt)
        kind = sniff_container(cand)
        if kind:
            return cand, kind, "v2"
    basename = key.replace("\\", "/").rsplit("/", 1)[-1]
    cand = decrypt_legacy(data, basename)
    kind = sniff_container(cand)
    if kind:
        return cand, kind, "legacy"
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
) -> dict:
    build_key = build_key or cdn.BUILDKEY_165
    mk = MK_DEFAULT if mk is None else mk
    salt = EPOCH_SALT if salt is None else salt
    out = Path(out_dir)
    t0 = time.time()

    man = cdn.fetch_manifest(resource_hash, build_key, prefix=prefix)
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
        secrets = [] if era == "legacy-json" else [build_key, ""]
        print("[download] no bundle_pass: legacy era, v2 skipped" if era == "legacy-json"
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
        pt, kind, scheme = decrypt_entry(data, key, secrets, mk, salt)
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
        f"{report['text']} text)"
    )
    return report

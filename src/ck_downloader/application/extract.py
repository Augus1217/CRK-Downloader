"""Extract use case: Android container (.xapk/.apkm/.apk/dir) -> decrypt -> extract_dec -> index."""
from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

from ..infrastructure import xapk
from ..infrastructure.containers import classify
from ..infrastructure.crypto import ZIP_PASSWORD, decrypt_legacy, gpart_of, parse_zip, sniff_container
from .download import CONTAINER_SUFFIX, _is_protobuf, _looks_text, _unique_name
from .extract_dec import extract_dec_dir

INDEX_KEYS = {"assetbundle_index", "assetlinker_index"}


def _decrypt_android_payload(enc: bytes, key: str) -> tuple[bytes, str, str]:
    """Decrypt a resource payload from an Android asset pack.

    Returns (plaintext_bytes, container_kind, scheme).
    """
    if not enc:
        return enc, "text", "plaintext"
    kind = sniff_container(enc)
    if kind:
        return enc, kind, "plaintext"
    if _looks_text(enc) and len(enc) >= 32:
        return enc, "text", "plaintext"

    stem = gpart_of(key)
    basename = key.replace("\\", "/").rsplit("/", 1)[-1]
    for name in dict.fromkeys((stem, basename)):
        cand = decrypt_legacy(enc, name)
        kind = sniff_container(cand)
        if kind:
            return cand, kind, "legacy"

    if _looks_text(enc):
        return enc, "text", "plaintext"
    if _is_protobuf(enc):
        return enc, "protobuf", "plaintext"
    # Fallback: legacy decrypt with stem so unknown/corrupt payloads are still inspectable
    return decrypt_legacy(enc, stem), "unknown", "legacy"


def _dec_filename(key: str, kind: str, used: set[str]) -> str:
    base = key.replace("\\", "/").rsplit("/", 1)[-1]
    if kind == "zip":
        return _unique_name(base if base.endswith((".zeson", ".zson", ".zip")) else f"{gpart_of(key)}.zeson", used)
    if kind in CONTAINER_SUFFIX:
        return _unique_name(gpart_of(key) + CONTAINER_SUFFIX[kind], used)
    if kind == "json":
        return _unique_name(base if base.endswith(".json") else f"{gpart_of(key)}.json", used)
    if kind == "protobuf":
        return _unique_name(f"{base}.bin", used)
    if kind == "text":
        return _unique_name(base, used)
    return _unique_name(base, used)


def run_extract(
    xapk_path: Path,
    out_dir: Path = Path("Extracted"),
    work_dir: Path | None = None,
    types: tuple[str, ...] = ("texture", "sprite", "text"),
    search: list[str] | None = None,
    limit: int | None = None,
    save_raw: bool = False,
    save_dec: bool = False,
    layout: str = "type",
    jobs: int = 6,
    no_mono: bool = True,
    export_spine: bool = False,
    log_stream=None,
) -> dict:
    stream = sys.stdout if log_stream is None else log_stream
    t0 = time.time()
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir = Path(work_dir) if work_dir else out_dir / "_work"
    contents = xapk.open_xapk(Path(xapk_path), work_dir)

    records = contents.records
    if search:
        low = [s.lower() for s in search]
        records = [
            r
            for r in records
            if any(t in r.get("key", "").lower() or t in r.get("hash", "").lower() for t in low)
        ]
    if limit:
        records = records[:limit]

    dec_dir = (out_dir / "dec") if save_dec else (work_dir / "dec")
    if dec_dir.exists() and not save_dec:
        shutil.rmtree(dec_dir, ignore_errors=True)
    dec_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = out_dir / "raw"
    if save_raw:
        raw_dir.mkdir(parents=True, exist_ok=True)

    counts = {"ZIP": 0, "UnityFS": 0, "FMOD": 0, "OTHER": 0, "zip_ok": 0, "unityfs_ok": 0, "missing": 0}
    index_records: list[dict] = []
    used: set[str] = set()

    for i, r in enumerate(records, 1):
        key = r["key"]
        gpart = gpart_of(key)
        try:
            enc = xapk.read_resource(contents.asset_pack, r["hash"])
        except KeyError:
            counts["missing"] += 1
            index_records.append({"key": key, "hash": r.get("hash"), "gpart": gpart, "missing": True})
            continue

        if save_raw:
            (raw_dir / key.replace("\\", "/").replace("/", "_")).write_bytes(enc)

        dec, kind, scheme = _decrypt_android_payload(enc, key)
        cls = classify(dec)
        cls_kind = cls.kind
        counts[cls_kind] = counts.get(cls_kind, 0) + 1
        if cls_kind == "ZIP" and cls.ok:
            counts["zip_ok"] += 1
        elif cls_kind == "UnityFS" and cls.ok:
            counts["unityfs_ok"] += 1

        # Save root copies of assetbundle_index / assetlinker_index for `ck-downloader index`
        if cls_kind == "ZIP" and gpart in INDEX_KEYS:
            for pw in (b"Kookie0551", ZIP_PASSWORD):
                entries = parse_zip(dec, pw)
                if entries and entries[0].crc_ok:
                    (out_dir / f"{gpart}.json").write_bytes(entries[0].data)
                    break

        fname = _dec_filename(key, kind, used)
        sub_dir = dec_dir / "protobuf" if kind == "protobuf" else dec_dir
        sub_dir.mkdir(parents=True, exist_ok=True)
        (sub_dir / fname).write_bytes(dec)

        index_records.append(
            {
                "key": key,
                "hash": r.get("hash"),
                "size": r.get("size"),
                "gpart": gpart,
                "container": cls_kind,
                "sniff": kind,
                "scheme": scheme,
                "valid": cls.ok,
                "dec_file": f"protobuf/{fname}" if kind == "protobuf" else fname,
            }
        )
        if i % 250 == 0:
            print(
                f"[extract] decrypted {i}/{len(records)} "
                f"(ufs={counts['UnityFS']} zip={counts['ZIP']} fmod={counts['FMOD']} other={counts['OTHER']})",
                file=stream,
                flush=True,
            )

    ext_stats = extract_dec_dir(
        dec_dir,
        out_dir,
        jobs=jobs,
        types=types,
        search=search,
        no_mono=no_mono,
        layout=layout,
        export_spine=export_spine,
        log_stream=stream,
    )

    if not save_dec:
        shutil.rmtree(dec_dir, ignore_errors=True)

    saved = sum(
        ext_stats.get(k, 0)
        for k in ("png", "sprite_png", "text", "mesh", "video", "ogg", "zeml", "zip_entry", "fev", "json", "mono", "protobuf")
    )
    errors = sum(
        ext_stats.get(k, 0)
        for k in ("obj_err", "hard_fail", "fsb_parse_fail", "ogg_fail", "zip_fail", "zip_entry_fail", "ufs_load_fail")
    ) + counts["missing"]

    summary = {
        "records": len(records),
        **counts,
        "saved": saved,
        "errors": errors,
        "layout": layout,
        "extract": ext_stats,
        "elapsed_sec": round(time.time() - t0, 1),
        "out_dir": str(out_dir),
    }
    (out_dir / "extract_index.json").write_text(
        json.dumps({"records": index_records, "stats": summary}, indent=1, ensure_ascii=False),
        encoding="utf-8",
    )
    return summary

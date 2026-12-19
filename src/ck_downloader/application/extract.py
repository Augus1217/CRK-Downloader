"""Extract use case: Android container (.xapk/.apkm/.apk/dir) -> decrypt -> extract_dec -> index."""
from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

from ..domain.eras import gpart_of
from ..infrastructure import xapk
from .extract_dec import extract_dec_dir
from .staging import stage_decrypted_resource, summarize_extract_stats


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

        cls_kind, kind, scheme, valid, dec_rel = stage_decrypted_resource(
            enc,
            key=key,
            dec_dir=dec_dir,
            out_dir=out_dir,
            used=used,
            counts=counts,
        )

        index_records.append(
            {
                "key": key,
                "hash": r.get("hash"),
                "size": r.get("size"),
                "gpart": gpart,
                "container": cls_kind,
                "sniff": kind,
                "scheme": scheme,
                "valid": valid,
                "dec_file": dec_rel,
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

    saved, errors = summarize_extract_stats(ext_stats, missing=counts["missing"], include_protobuf=True)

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

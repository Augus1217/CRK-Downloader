"""ingest use case — absorb device-cached assets into the mirror (unified on extract_dec)."""
from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

from ..infrastructure.containers import DEFAULT_TYPES, classify
from ..infrastructure.crypto import decrypt_legacy, sniff_container
from .download import CONTAINER_SUFFIX, _unique_name
from .extract_dec import extract_dec_dir


def _try_gpart_names(path: Path) -> list[str]:
    """Candidate gparts derivable from a cached file's name/path."""
    stem = path.name
    for suf in (".resource", ".bin", ".bytes", ".asset", ""):
        if stem.endswith(suf):
            stem = stem[: -len(suf)] if suf else stem
            break
    cands = [stem]
    if path.parent.name and path.parent.name not in ("files", "cache", "0"):
        cands.append(path.parent.name)
    return cands


def run_ingest(
    pulled_dir: Path,
    out_dir: Path,
    types: tuple[str, ...] = DEFAULT_TYPES,
    search: list[str] | None = None,
    limit: int | None = None,
    save_dec: bool = False,
    layout: str = "type",
    jobs: int = 6,
    no_mono: bool = True,
    log_stream=None,
) -> dict:
    stream = sys.stdout if log_stream is None else log_stream
    pulled_dir = Path(pulled_dir)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    files = [p for p in sorted(pulled_dir.rglob("*")) if p.is_file()]
    if search:
        terms = [s.lower() for s in search]
        files = [p for p in files if any(t in str(p.relative_to(pulled_dir)).lower() for t in terms)]
    if limit:
        files = files[:limit]

    dec_dir = (out_dir / "dec") if save_dec else (out_dir / "_work_dec")
    if dec_dir.exists() and not save_dec:
        shutil.rmtree(dec_dir, ignore_errors=True)
    dec_dir.mkdir(parents=True, exist_ok=True)

    counts = {"files": len(files), "UnityFS": 0, "ZIP": 0, "FMOD": 0, "OTHER": 0, "decrypted": 0, "encnew": 0}
    records = []
    used: set[str] = set()
    t0 = time.time()

    for i, p in enumerate(files, 1):
        rel = str(p.relative_to(pulled_dir))
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        if len(raw) < 16:
            continue

        cls = classify(raw)
        dec_note = "plain"
        if not cls.ok and cls.kind in ("OTHER", "UnityFS"):
            for gpart in _try_gpart_names(p):
                dec = decrypt_legacy(raw, gpart)
                cls2 = classify(dec)
                if cls2.ok:
                    raw, cls = dec, cls2
                    dec_note = f"decrypted(gpart={gpart})"
                    counts["decrypted"] += 1
                    break

        kind = cls.kind
        counts[kind] = counts.get(kind, 0) + 1
        if "EncNew" in rel or "encnew" in dec_note:
            counts["encnew"] += 1
        records.append({"path": rel, "size": len(raw), "container": kind, "valid": cls.ok, "detail": cls.detail, "decrypt": dec_note})

        sniff = sniff_container(raw) or ""
        if kind in ("UnityFS", "ZIP", "FMOD") or sniff:
            ext = CONTAINER_SUFFIX.get(sniff, ".zeson" if kind == "ZIP" else ".bundle" if kind == "UnityFS" else ".bank")
            fname = _unique_name(p.stem + ext, used)
            (dec_dir / fname).write_bytes(raw)
        if i % 250 == 0:
            print(f"[ingest] staged {i}/{len(files)}", file=stream, flush=True)

    ext_stats = extract_dec_dir(
        dec_dir,
        out_dir,
        jobs=jobs,
        types=types,
        search=search,
        no_mono=no_mono,
        layout=layout,
        log_stream=stream,
    )
    if not save_dec:
        shutil.rmtree(dec_dir, ignore_errors=True)

    saved = sum(
        ext_stats.get(k, 0)
        for k in ("png", "sprite_png", "text", "mesh", "video", "ogg", "zeml", "zip_entry", "fev", "json", "mono")
    )
    errors = sum(
        ext_stats.get(k, 0)
        for k in ("obj_err", "hard_fail", "fsb_parse_fail", "ogg_fail", "zip_fail", "zip_entry_fail", "ufs_load_fail")
    )
    summary = {**counts, "saved": saved, "errors": errors, "layout": layout, "extract": ext_stats, "elapsed_sec": round(time.time() - t0, 1)}
    (out_dir / "ingest_index.json").write_text(
        json.dumps({"records": records, "stats": summary}, indent=1, ensure_ascii=False),
        encoding="utf-8",
    )
    return summary

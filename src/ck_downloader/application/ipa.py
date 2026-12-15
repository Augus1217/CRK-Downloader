"""ipa use case — the iOS App Store route (unified onto extract_dec engine)."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

from ..infrastructure.containers import DEFAULT_TYPES, classify
from ..infrastructure.crypto import ZIP_PASSWORD, decrypt_legacy, gpart_of, parse_zip
from .extract import _dec_filename, _decrypt_android_payload
from .extract_dec import extract_dec_dir

BUNDLE_ID = "com.devsisters.ck"


def ipatool_available() -> bool:
    try:
        subprocess.run(["ipatool", "--version"], capture_output=True, timeout=10)
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def download_ipa(out_path: Path, keychain_pass: str | None = None) -> Path:
    """Fetch the latest CRK IPA via ipatool (requires prior `ipatool auth login`)."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "ipatool",
        "download",
        "--bundle-identifier",
        BUNDLE_ID,
        "--output",
        str(out_path),
        "--non-interactive",
    ]
    if keychain_pass:
        cmd += ["--keychain-passphrase", keychain_pass]
    print("[ipa] downloading via ipatool (App Store, ~3.9 GB) ...", flush=True)
    t0 = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    if r.returncode != 0 or not out_path.exists():
        raise RuntimeError(f"ipatool failed: {r.stdout[-500:]}\n{r.stderr[-500:]}")
    print(f"[ipa] downloaded {out_path.stat().st_size / 1e9:.2f} GB in {time.time() - t0:.0f}s")
    return out_path


def _index_ipa_files(zf: zipfile.ZipFile) -> dict[str, list[str]]:
    """name-suffix -> [zip members] index for fast lookup."""
    idx: dict[str, list[str]] = {}
    for info in zf.infolist():
        if info.is_dir():
            continue
        stem = info.filename.rsplit("/", 1)[-1]
        idx.setdefault(stem, []).append(info.filename)
        base = stem.rsplit(".", 1)[0] if "." in stem else stem
        idx.setdefault(base, []).append(info.filename)
    return idx


def _load_ipa_manifest(zf: zipfile.ZipFile, idx: dict[str, list[str]]) -> list[dict]:
    meta_members = idx.get("metadata.zeson") or idx.get("metadata.zson")
    if not meta_members:
        raise RuntimeError("metadata.zeson / metadata.zson not found in the IPA — layout may have changed")
    enc = zf.read(meta_members[0])
    dec = enc if enc[:2] == b"PK" else decrypt_legacy(enc, "metadata")
    for pw in (b"Kookie0551", ZIP_PASSWORD):
        entries = parse_zip(dec, pw)
        if entries and entries[0].crc_ok:
            data = json.loads(entries[0].data)
            return data if isinstance(data, list) else data.get("files", [])
    raise RuntimeError("Could not decrypt IPA metadata manifest")


def run_ipa(
    ipa_path: Path,
    out_dir: Path,
    types: tuple[str, ...] = DEFAULT_TYPES,
    search: list[str] | None = None,
    limit: int | None = None,
    save_dec: bool = False,
    only_hashes: set[str] | None = None,
    save_other: bool = True,
    layout: str = "type",
    jobs: int = 6,
    no_mono: bool = True,
    export_spine: bool = False,
    log_stream=None,
) -> dict:
    stream = sys.stdout if log_stream is None else log_stream
    t0 = time.time()
    ipa_path = Path(ipa_path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    zf = zipfile.ZipFile(ipa_path)
    idx = _index_ipa_files(zf)
    print(f"[ipa] members: {len(zf.infolist())}", file=stream, flush=True)

    records = _load_ipa_manifest(zf, idx)
    print(f"[ipa] manifest records: {len(records)}", file=stream, flush=True)

    if search:
        low = [s.lower() for s in search]
        records = [r for r in records if any(t in r.get("key", "").lower() for t in low)]
    if only_hashes is not None:
        records = [r for r in records if r.get("hash") in only_hashes]
        print(f"[ipa] hash filter: {len(records)} records to process", file=stream, flush=True)
    if limit:
        records = records[:limit]

    dec_dir = (out_dir / "dec") if save_dec else (out_dir / "_work_dec")
    if dec_dir.exists() and not save_dec:
        shutil.rmtree(dec_dir, ignore_errors=True)
    dec_dir.mkdir(parents=True, exist_ok=True)

    counts = {"ZIP": 0, "UnityFS": 0, "FMOD": 0, "OTHER": 0, "zip_ok": 0, "unityfs_ok": 0, "missing": 0}
    index_records: list[dict] = []
    used: set[str] = set()

    for i, r in enumerate(records, 1):
        key = r["key"]
        gpart = gpart_of(key)
        base = key.rsplit("/", 1)[-1]
        candidates = idx.get(base) or idx.get(r.get("hash", "")) or idx.get(base.rsplit(".", 1)[0])
        if not candidates:
            counts["missing"] += 1
            index_records.append({"key": key, "gpart": gpart, "missing": True})
            continue

        raw = zf.read(candidates[0])
        dec, kind, scheme = _decrypt_android_payload(raw, key)
        cls = classify(dec)
        cls_kind = cls.kind
        counts[cls_kind] = counts.get(cls_kind, 0) + 1
        if cls_kind == "ZIP" and cls.ok:
            counts["zip_ok"] += 1
        elif cls_kind == "UnityFS" and cls.ok:
            counts["unityfs_ok"] += 1

        if cls_kind == "ZIP" and gpart in ("assetbundle_index", "assetlinker_index"):
            for pw in (b"Kookie0551", ZIP_PASSWORD):
                entries = parse_zip(dec, pw)
                if entries and entries[0].crc_ok:
                    (out_dir / f"{gpart}.json").write_bytes(entries[0].data)
                    break

        if cls_kind == "OTHER" and kind == "unknown":
            if save_other:
                bad = out_dir / "_other"
                bad.mkdir(parents=True, exist_ok=True)
                (bad / f"{r.get('hash') or gpart}.raw").write_bytes(dec)
        else:
            fname = _dec_filename(key, kind, used)
            sub_dir = dec_dir / "protobuf" if kind == "protobuf" else dec_dir
            sub_dir.mkdir(parents=True, exist_ok=True)
            (sub_dir / fname).write_bytes(dec)

        index_records.append(
            {
                "key": key,
                "hash": r.get("hash"),
                "gpart": gpart,
                "container": cls_kind,
                "sniff": kind,
                "scheme": scheme,
                "valid": cls.ok,
                "member": candidates[0],
            }
        )
        if i % 250 == 0:
            print(f"[ipa] staged {i}/{len(records)}", file=stream, flush=True)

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
    }
    (out_dir / "ipa_extract_index.json").write_text(
        json.dumps({"records": index_records, "stats": summary}, indent=1, ensure_ascii=False),
        encoding="utf-8",
    )
    return summary

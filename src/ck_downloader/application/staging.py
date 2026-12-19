"""Shared dec/ staging and extraction summary helpers across extract, ipa, and ingest."""
from __future__ import annotations

from pathlib import Path

from ..domain.eras import gpart_of
from ..domain.formats import INDEX_GPARTS, dec_filename
from ..infrastructure.containers import classify
from ..infrastructure.crypto import decrypt_android_payload, read_zip_first

_SAVED_STAT_KEYS = (
    "png",
    "sprite_png",
    "text",
    "mesh",
    "video",
    "ogg",
    "zeml",
    "zip_entry",
    "fev",
    "json",
    "mono",
)

_ERROR_STAT_KEYS = (
    "obj_err",
    "hard_fail",
    "fsb_parse_fail",
    "ogg_fail",
    "zip_fail",
    "zip_entry_fail",
    "ufs_load_fail",
)


def stage_decrypted_resource(
    raw_enc: bytes,
    *,
    key: str,
    dec_dir: Path,
    out_dir: Path,
    used: set[str],
    counts: dict[str, int],
    save_other_raw_dir: Path | None = None,
    fallback_hash: str | None = None,
) -> tuple[str, str, str, bool, str | None]:
    """Decrypt, classify, extract root index JSON if applicable, and stage into dec_dir.

    Returns (cls_kind, sniff_kind, scheme, valid, staged_rel_path).
    `staged_rel_path` is None if skipped as unknown and written to `save_other_raw_dir`.
    """
    dec, kind, scheme = decrypt_android_payload(raw_enc, key)
    cls = classify(dec)
    cls_kind = cls.kind
    counts[cls_kind] = counts.get(cls_kind, 0) + 1
    if cls_kind == "ZIP" and cls.ok:
        counts["zip_ok"] += 1
    elif cls_kind == "UnityFS" and cls.ok:
        counts["unityfs_ok"] += 1

    gpart = gpart_of(key)
    if cls_kind == "ZIP" and gpart in INDEX_GPARTS:
        inner = read_zip_first(dec, classic_first=True, require_crc=True)
        if inner is not None:
            (out_dir / f"{gpart}.json").write_bytes(inner)

    if save_other_raw_dir is not None and cls_kind == "OTHER" and kind == "unknown":
        save_other_raw_dir.mkdir(parents=True, exist_ok=True)
        (save_other_raw_dir / f"{fallback_hash or gpart}.raw").write_bytes(dec)
        return cls_kind, kind, scheme, cls.ok, None

    fname = dec_filename(key, kind, used)
    sub_dir = dec_dir / "protobuf" if kind == "protobuf" else dec_dir
    sub_dir.mkdir(parents=True, exist_ok=True)
    (sub_dir / fname).write_bytes(dec)
    rel = f"protobuf/{fname}" if kind == "protobuf" else fname
    return cls_kind, kind, scheme, cls.ok, rel


def summarize_extract_stats(
    ext_stats: dict,
    *,
    missing: int = 0,
    include_protobuf: bool = True,
) -> tuple[int, int]:
    """Return (saved_count, error_count) from extract_dec_dir stats."""
    keys = (*_SAVED_STAT_KEYS, "protobuf") if include_protobuf else _SAVED_STAT_KEYS
    saved = sum(ext_stats.get(k, 0) for k in keys)
    errors = sum(ext_stats.get(k, 0) for k in _ERROR_STAT_KEYS) + missing
    return saved, errors

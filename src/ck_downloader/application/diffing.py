"""Manifest diffing for tracking updates and exporting incremental download lists."""
from __future__ import annotations

import json
from pathlib import Path


def _as_files(manifest_data) -> list[dict]:
    if isinstance(manifest_data, dict) and isinstance(manifest_data.get("files"), list):
        return manifest_data["files"]
    if isinstance(manifest_data, list):
        return manifest_data
    raise ValueError("Unrecognized manifest format (expected {'files': [...]} or list of entries)")


def diff_manifests(
    old_manifest: Path,
    new_manifest: Path,
    *,
    missing_only: bool = False,
    out_file: Path | None = None,
) -> dict:
    """Compare two manifests and optionally write a --list JSON file."""
    old = _as_files(json.loads(Path(old_manifest).read_text(encoding="utf-8")))
    new = _as_files(json.loads(Path(new_manifest).read_text(encoding="utf-8")))
    omap = {e["key"]: e for e in old}
    nmap = {e["key"]: e for e in new}
    okeys = set(omap)
    nkeys = set(nmap)

    only_old = sorted(okeys - nkeys)
    only_new = sorted(nkeys - okeys)
    both = okeys & nkeys
    changed = sorted(k for k in both if omap[k].get("hash") != nmap[k].get("hash"))

    bytes_removed = sum(int(omap[k].get("size") or 0) for k in only_old)
    bytes_added = sum(int(nmap[k].get("size") or 0) for k in only_new)
    bytes_changed = sum(int(nmap[k].get("size") or 0) for k in changed)

    if out_file is not None:
        if missing_only:
            payload = [omap[k] for k in only_old]
        else:
            payload = [nmap[k] for k in sorted(set(only_new) | set(changed))]
        Path(out_file).write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")

    return {
        "old_total": len(okeys),
        "new_total": len(nkeys),
        "common": len(both),
        "changed": changed,
        "only_old": only_old,
        "only_new": only_new,
        "bytes_removed": bytes_removed,
        "bytes_added": bytes_added,
        "bytes_changed": bytes_changed,
        "out_file": str(out_file) if out_file is not None else None,
    }

#!/usr/bin/env python3
"""Repair cross-bundle Sprite outputs that extract-dec could not emit.

Some Sprites hold a PPtr to a Texture2D living in a *different* bundle; the
single-container extractor logs `File cab-... not found` and skips them. The
mother Texture2D is still exported to images/<other-bundle>/<name>.png, so no
data is lost — only the sprite/ copy is missing.

This script:
  1. lists every Sprite name that failed (from _log/*.jsonl errs)
  2. builds an index of images/**/<name>.png by basename
  3. copies each matching PNG into sprites/<original-bundle>/<name>.png

Usage (paths are SMB paths as seen by smbclient, or local dirs):
  python3 repair_sprites.py <extracted_dir> [--dry]
"""
from __future__ import annotations
import argparse, json, re, shutil, sys
from pathlib import Path

SPRITE_RE = re.compile(r"Sprite: FileNotFoundError\('File cab-[0-9a-f]+ not found")


def find_failed_sprites(logdir: Path) -> dict[str, list[str]]:
    """bundle stem -> list of failed Sprite names (best effort from errs)."""
    # The log only stores errs[:5] and the error text omits the sprite name,
    # so we cannot recover names from the log alone. Return bundle stems that
    # had Sprite errors; caller re-parses those bundles with UnityPy to list
    # every Sprite whose .image fails.
    stems = set()
    for lf in logdir.glob("*.jsonl"):
        for line in lf.read_text(errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if any(SPRITE_RE.search(str(e)) for e in rec.get("errs", [])):
                stems.add(rec["name"].rsplit(".", 1)[0])
    return {s: [] for s in stems}


def sprites_from_bundle(dec_bundle: Path) -> list[str]:
    """Sprite names in a bundle whose .image raises FileNotFoundError."""
    import UnityPy
    env = UnityPy.load(dec_bundle.read_bytes())
    out = []
    for _p, bf in env.files.items():
        for sf in (f for f in getattr(bf, "files", {}).values()
                   if type(f).__name__ == "SerializedFile"):
            for obj in sf.objects.values():
                if obj.type.name != "Sprite":
                    continue
                try:
                    d = obj.read()
                    if d.image is None:
                        out.append(d.m_Name)
                except (FileNotFoundError, OSError):
                    try:
                        out.append(obj.read().m_Name)
                    except Exception:
                        pass
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("extracted_dir")
    ap.add_argument("--dec-dir", help="dec/ directory with original bundles")
    ap.add_argument("--dry", action="store_true")
    a = ap.parse_args()
    root = Path(a.extracted_dir)
    logdir = next((root / d for d in ("_log_bundle", "_log") if (root / d).exists()), None)
    if logdir is None:
        print("no log dir found", file=sys.stderr)
        return 1
    failed = find_failed_sprites(logdir)
    if a.dec_dir:
        dec = Path(a.dec_dir)
        for stem in list(failed):
            p = dec / (stem + ".bundle")
            if p.exists():
                failed[stem] = sprites_from_bundle(p)
    # index mother textures by basename
    index: dict[str, Path] = {}
    for p in (root / "images").rglob("*.png"):
        index.setdefault(p.stem.lower(), p)
    repaired = missing = 0
    for stem, names in failed.items():
        for name in names:
            src = index.get(name.lower())
            if src is None:
                missing += 1
                print(f"  MISSING mother texture: {name}")
                continue
            dst_dir = root / "sprites" / stem
            dst = dst_dir / (name + ".png")
            if not a.dry:
                dst_dir.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            repaired += 1
            print(f"  {'DRY ' if a.dry else ''}{stem}/{name}.png <- {src.relative_to(root)}")
    print(f"repaired={repaired} missing={missing}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Merge per-skin Spine .atlas files into a single <skeleton>.atlas for Spine Viewer.

Supports both extract-dec outputs (`*.skel` + `*.atlas`) and legacy extractor
outputs (`*.skel.bin` + `*.atlas.bin`).
"""
from __future__ import annotations

import re
from pathlib import Path

PAGE_RE = re.compile(r"^([\w./\\ ,:()\-'!]+\.png)$")


def pages_of(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s.endswith(".png") and PAGE_RE.match(s) and line == line.lstrip():
            out.append(s)
    return out


def merge_for_skel(dirp: Path, skel: Path):
    """Merge matching atlas files for one skeleton file. Returns (out_path, pages, is_legacy) or None."""
    if skel.name.endswith(".skel.bin"):
        base = skel.name[: -len(".skel.bin")]
        ext = ".atlas.bin"
    elif skel.name.endswith(".skel"):
        base = skel.name[: -len(".skel")]
        ext = ".atlas"
    else:
        return None

    bins = [b for b in sorted(dirp.glob(f"*{ext}")) if b.is_file()]
    own = [
        b
        for b in bins
        if b.name == f"{base}{ext}"
        or (
            b.name.startswith(base)
            and re.match(re.escape(base) + r"(s\d+|r\d+|_c\d+)(_\w+)?" + re.escape(ext) + r"$", b.name)
        )
    ]
    if not own:
        same = dirp / f"{base}{ext}"
        if same.is_file():
            own = [same]
    if not own:
        return None
    # If there's only one .atlas and it is already named <base>.atlas, still normalize newlines cleanly
    # (or skip rewriting if identical). Writing <base>.atlas works seamlessly for both .atlas and .atlas.bin.
    parts: list[str] = []
    pages: list[str] = []
    for b in own:
        t = b.read_text(errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        t = t.lstrip("\n").rstrip("\n")
        parts.append(t)
        pages.extend(pages_of(t))
    out = dirp / f"{base}.atlas"
    merged = "\n\n".join(parts) + "\n"
    if not (out.exists() and out.read_text(errors="replace") == merged):
        out.write_text(merged, encoding="utf-8")
    return out, pages


def process_dir(dirp: Path) -> list[dict]:
    results: list[dict] = []
    seen_bases: set[str] = set()
    skels = sorted(list(dirp.glob("*.skel")) + list(dirp.glob("*.skel.bin")))
    for skel in skels:
        base = skel.name[: -len(".skel.bin")] if skel.name.endswith(".skel.bin") else skel.name[: -len(".skel")]
        if base in seen_bases:
            continue
        seen_bases.add(base)
        r = merge_for_skel(dirp, skel)
        if r is None:
            results.append({"dir": str(dirp), "skel": skel.name, "status": "skip", "reason": "no matching atlas"})
            continue
        out, pages = r
        missing = [p for p in pages if not (dirp / Path(p).name).exists()]
        results.append(
            {
                "dir": str(dirp),
                "skel": skel.name,
                "out": str(out),
                "pages": pages,
                "missing_pages": missing,
                "status": "ok",
            }
        )
    return results


def export_spine_atlases(dirs: list[Path], *, recursive: bool = False) -> dict:
    """Export Spine Viewer-ready .atlas files in one or more directories."""
    targets: list[Path] = []
    for d in map(Path, dirs):
        if not d.is_dir():
            continue
        if recursive:
            found = {p.parent for p in d.rglob("*.skel")} | {p.parent for p in d.rglob("*.skel.bin")}
            targets.extend(sorted(found))
        else:
            targets.append(d)

    all_items: list[dict] = []
    for t in targets:
        all_items.extend(process_dir(t))
    ok = sum(1 for x in all_items if x["status"] == "ok")
    skipped = sum(1 for x in all_items if x["status"] == "skip")
    missing_total = sum(len(x.get("missing_pages", [])) for x in all_items)
    return {"dirs": len(targets), "ok": ok, "skipped": skipped, "missing_pages": missing_total, "items": all_items}

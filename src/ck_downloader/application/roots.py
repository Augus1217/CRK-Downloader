"""Wayback Machine CDX discovery for historical DevPlay CDN roots."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

from ..infrastructure import cdn
from ..infrastructure.catalog import CATALOG

CDX_URL = (
    "http://web.archive.org/cdx/search/cdx?url=static.devscdn.com/ck/resource*"
    "&output=json&fl=timestamp,original,statuscode&limit=20000"
)
ROOT_RE = re.compile(r"/ck/resource/([A-Za-z0-9_-]{8,24})/")
PREFIX_RE = re.compile(r"/(?:index|files)/([0-9A-Fa-f]{40})/")


def fetch_cdx(retries: int = 4, timeout: int = 120) -> list[list[str]]:
    last = None
    for i in range(retries):
        try:
            data = cdn.http_get(CDX_URL, timeout=timeout, retries=0)
            rows = json.loads(data)
            return rows[1:] if rows else []
        except Exception as e:
            last = e
            time.sleep(2 * (i + 1))
    raise RuntimeError(f"Wayback CDX failed after {retries} tries: {last!r}")


def parse_cdx(rows: list[list[str]]) -> dict[str, dict]:
    roots: dict[str, dict] = {}
    for row in rows:
        if len(row) < 2:
            continue
        ts, url = row[0], row[1]
        m = ROOT_RE.search(url)
        if not m:
            continue
        r = m.group(1)
        rec = roots.setdefault(
            r,
            {"root": r, "first": ts, "last": ts, "captures": 0, "prefixes": [], "status": set()},
        )
        rec["first"] = min(rec["first"], ts)
        rec["last"] = max(rec["last"], ts)
        rec["captures"] += 1
        if len(row) > 2:
            rec["status"].add(row[2])
        for p in PREFIX_RE.findall(url):
            if p.upper() not in rec["prefixes"]:
                rec["prefixes"].append(p.upper())
    for rec in roots.values():
        rec["status"] = sorted(rec["status"])
    return roots


def verify_cdx_root(rec: dict) -> dict:
    srv = cdn.srv_for(rec["root"])
    out: dict = {"live": False}
    try:
        cdn.http_get(f"{srv}/resourceKey.json", timeout=30)
        out["live"] = True
    except Exception as e:
        out["error"] = repr(e)[:120]
        return out
    for prefix in rec["prefixes"][:3]:
        try:
            data = cdn.http_get(f"{srv}/index/{prefix}/metadata.json", timeout=60)
            meta = json.loads(data)
            files = meta["files"] if isinstance(meta, dict) else meta
            out.update(
                {
                    "prefix": prefix,
                    "entries": len(files),
                    "bytes": sum(int(e.get("size") or 0) for e in files),
                }
            )
            return out
        except Exception:
            continue
    return out


def discover_roots(*, verify: bool = False, extra_known: set[str] | None = None, out_file: Path | None = None) -> dict:
    rows = fetch_cdx()
    roots = parse_cdx(rows)
    known = {e.resource_hash for e in CATALOG} | (extra_known or set())
    items = []
    new_live = 0
    for r in sorted(roots.values(), key=lambda x: x["first"]):
        rec = dict(r)
        rec["known"] = r["root"] in known
        if verify and not rec["known"]:
            rec.update(verify_cdx_root(r))
            if rec.get("live"):
                new_live += 1
        items.append(rec)
    if out_file is not None:
        p = Path(out_file)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(items, ensure_ascii=False, indent=1), encoding="utf-8")
    return {
        "captures": len(rows),
        "roots_total": len(items),
        "known": sum(1 for x in items if x["known"]),
        "new_live": new_live,
        "roots": items,
    }

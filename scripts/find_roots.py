#!/usr/bin/env python3
"""Discover historical CRK CDN roots from the Wayback Machine index.

DevPlay's metadata oracle only returns a resource_hash for 7.x and newer; older
roots survive on the CDN but can only be found from records of their URLs.
Wayback CDX is such a record: it lists every archived URL under
`static.devscdn.com/ck/resource/*`, and those URLs contain both the root and the
index/file prefix.

  1. query the Wayback CDX index (with retries; the API is flaky)
  2. group captures by root, extract 40-hex prefixes and the capture window
  3. diff against known roots (versions.json + _hist reports)
  4. optionally verify liveness (resourceKey.json) and read the manifest

Usage:
  python3 scripts/find_roots.py [--verify] [--out roots_scan.json] [--fail-on-new]

Exit codes: 0 normally; 1 with --fail-on-new when a new *live* root is found.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CDX = ("http://web.archive.org/cdx/search/cdx?url=static.devscdn.com/ck/resource*"
       "&output=json&fl=timestamp,original,statuscode&limit=20000")
SRV = "https://static.devscdn.com/ck/resource/{rh}"
UA = {"User-Agent": "UnityWebRequest/1.0"}
ROOT_RE = re.compile(r"/ck/resource/([A-Za-z0-9_-]{8,24})/")
PREFIX_RE = re.compile(r"/(?:index|files)/([0-9A-Fa-f]{40})/")


def http_get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_cdx(retries: int = 4, timeout: int = 120) -> list[list[str]]:
    last = None
    for i in range(retries):
        try:
            data = http_get(CDX, timeout=timeout)
            rows = json.loads(data)
            return rows[1:] if rows else []
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(5 * (i + 1))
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
        rec = roots.setdefault(r, {"root": r, "first": ts, "last": ts, "captures": 0,
                                   "prefixes": [], "status": set()})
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


def known_roots(known_dir: Path | None, extra_files: list[str]) -> set[str]:
    known: set[str] = set()
    sources: list[Path] = []
    if known_dir:
        sources.append(known_dir / "versions.json")
        sources.extend(sorted(known_dir.glob("hist_*.json")))
    sources.extend(Path(p) for p in extra_files)
    for p in sources:
        if not p.exists():
            continue
        try:
            d = json.load(open(p))
        except Exception:  # noqa: BLE001
            continue
        if isinstance(d, dict) and d.get("builds"):
            for b in d["builds"]:
                if b.get("resource_hash"):
                    known.add(b["resource_hash"])
        elif isinstance(d, dict) and d.get("root"):
            known.add(d["root"])
        elif isinstance(d, list):
            for x in d:
                if isinstance(x, str):
                    known.add(x)
                elif isinstance(x, dict):
                    for k in ("resource_hash", "root"):
                        if x.get(k):
                            known.add(x[k])
    return known


def verify(rec: dict) -> dict:
    srv = SRV.format(rh=rec["root"])
    out = {"live": False}
    try:
        http_get(f"{srv}/resourceKey.json", timeout=30)
        out["live"] = True
    except Exception as e:  # noqa: BLE001
        out["error"] = repr(e)[:120]
        return out
    for prefix in rec["prefixes"][:3]:
        try:
            data = http_get(f"{srv}/index/{prefix}/metadata.json", timeout=60)
            meta = json.loads(data)
            files = meta["files"] if isinstance(meta, dict) else meta
            out.update({"prefix": prefix, "entries": len(files),
                        "bytes": sum(int(e.get("size") or 0) for e in files)})
            return out
        except Exception:  # noqa: BLE001
            continue
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--verify", action="store_true", help="check liveness + read manifests")
    ap.add_argument("--known-dir", default=str(ROOT / "p3"),
                    help="dir with versions.json / hist_*.json (default: <repo>/p3)")
    ap.add_argument("--known-file", action="append", default=[],
                    help="extra JSON with known roots/hashes (repeatable)")
    ap.add_argument("--out", default=str(ROOT / "roots_scan.json"))
    ap.add_argument("--fail-on-new", action="store_true")
    a = ap.parse_args()

    rows = fetch_cdx()
    roots = parse_cdx(rows)
    known = known_roots(Path(a.known_dir) if a.known_dir else None, a.known_file)
    new_live = 0
    print(f"captures: {len(rows)} | roots: {len(roots)} | known: {len(known)}")
    for r in sorted(roots.values(), key=lambda x: x["first"]):
        rec = dict(r)
        rec["known"] = r["root"] in known
        if a.verify and not rec["known"]:
            rec.update(verify(r))
            if rec.get("live"):
                new_live += 1
        tag = "known" if rec["known"] else ("LIVE-NEW" if rec.get("live") else "new")
        extra = ""
        if rec.get("entries"):
            extra = f" entries={rec['entries']} bytes={rec['bytes'] / 2**30:.2f}GiB"
        print(f"  {tag:9s} {r['root']:18s} captures={r['captures']:5d} "
              f"{r['first'][:8]}..{r['last'][:8]} prefixes={len(r['prefixes'])}{extra}")
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sorted(roots.values(), key=lambda x: x["first"]),
                              ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"written: {out}")
    if a.fail_on_new and new_live:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

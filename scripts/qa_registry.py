#!/usr/bin/env python3
"""Look for old CDN roots in DevPlay's QA version registry.

The production registry (account.prod.devsisters.cloud) still knows every old
version -- it answers `update.type = "forced"` -- but blanks the resource_hash.
The QA registry (account.qa.devsisters.cloud) accepts the same public API key
and, for versions that predate version_compatibility_key (2021-2023), answers
without one:

  49101  not registered there
  20000  registered -> resource_hash + resource_endpoints (staging CDN, same storage)

Roots found this way on 2026-12-06 (a 3,200-version sweep, nothing else):
  1.1.31   ios      b8K2pap1iKrlRREb  launch-day build, 2021-01-22 (plaintext, token-less)
  7.0.302  android  DRHpzfpHeORrS2Bk  QA build of the 7.0 line (same content as public 7.0.x)

The production registry (--host account.prod.devsisters.cloud) still hands out
roots for every registered 7.0-7.8 build -- including patches that never shipped,
because those entries need no compatibility key (found with a full grid sweep):
  7.5.001  nHzAnDPMVINDX3hW    7.7.001  bKHP6laDxZqEFJCL
  7.7.401  PSYpt8zF7Jrc4gxt    7.4.002  FaQOwFuw5gdYRVET  (public Android build; iOS differs)
From 7.9 on each build has its own version_compatibility_key, so unreleased ones
(7.9.201, 7.11.001) are registered but stay locked.

Usage:
  python3 scripts/qa_registry.py                    # built-in grid (~2,400 queries, ~20 min)
  python3 scripts/qa_registry.py 1.1.31 3.1.102     # specific versions
  python3 scripts/qa_registry.py --verify           # also probe the CDN for a live manifest
  python3 scripts/qa_registry.py --host account.prod.devsisters.cloud 7.7.001 7.7.401
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import urllib.error
import urllib.request

API_KEY = "hUXVC2TopfDs8Olnq3Jd"          # public: plaintext in every 2021-2024 client
HOST = "account.qa.devsisters.cloud"
SRV = "https://static.devscdn.com/ck/resource/{rh}"
UA = {"User-Agent": "UnityWebRequest/1.0"}


def http_get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def platform_of(version: str) -> str:
    """CRK patch numbers end in 1 on iOS and 2 on Android (7.11.201 / 7.11.102)."""
    return "android" if version.rsplit(".", 1)[-1].endswith("2") else "ios"


def version_grid() -> list[tuple[str, str, str]]:
    """(version, platform, store) for every old-format version string worth asking."""
    out = []
    for major in range(1, 8):
        for minor in range(0, 16):
            for patch in range(0, 10):
                out.append((f"{major}.{minor}.{patch}01", "ios", "appstore"))
                out.append((f"{major}.{minor}.{patch}02", "android", "playstore"))
    for line in ("1.0", "1.1"):              # the 2021 lines used two-digit patches (1.1.31)
        out += [(f"{line}.{p:02d}", "ios", "appstore") for p in range(100)]
        out += [(f"{line}.{p:02d}", "android", "playstore") for p in range(100)]
    return out


def query(version: str, platform: str, store: str, host: str = HOST, timeout: int = 20) -> dict:
    body = {"app_version": version, "device_id": "aabbccddeeff0011",
            "device_type": "Android" if platform == "android" else "iOS",
            "fallback_country_code": "US", "language": "en", "mid": "", "store": store,
            "terms_postponed": False}
    headers = {"Content-Type": "application/json", "X-Bundle-Id": "com.devsisters.ck",
               "X-API-Key": API_KEY, "X-Platform": platform, "X-Store": store,
               "X-App-Version": version, "X-SDK-Version": "1.6.5",
               "X-Os-Name": "Android" if platform == "android" else "iPhone OS",
               "X-Os-Version": "17.0.0", "X-Env": host.split(".")[1]}
    req = urllib.request.Request(f"https://{host}/v4/metadata", data=json.dumps(body).encode(),
                                 headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            j = json.loads(r.read())
    except urllib.error.HTTPError as e:
        j = json.loads(e.read() or b"{}")
    return {"version": version, "platform": platform, "code": j.get("code"),
            "resource_hash": j.get("resource_hash") or "",
            "endpoints": j.get("resource_endpoints") or []}


def probe_root(rh: str) -> dict:
    """Is the root live, and which layout does it have?"""
    srv = SRV.format(rh=rh)
    try:
        meta = json.loads(http_get(f"{srv}/index/metadata.json").decode())
        files = meta["files"] if isinstance(meta, dict) else meta
        return {"live": True, "layout": "2021", "prefix": "", "entries": len(files)}
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    for rk_path in ("resourceKey.json", "index/resourceKey.json"):
        try:
            rk = json.loads(http_get(f"{srv}/{rk_path}").decode())
            return {"live": True, "layout": "buildkey", "prefix": "", "resource_key": rk}
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    return {"live": False}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("versions", nargs="*", help="specific versions; default: the built-in grid")
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--threads", type=int, default=3)
    ap.add_argument("--verify", action="store_true", help="probe the CDN for each root found")
    ap.add_argument("--out", default="qa_registry.json")
    a = ap.parse_args()
    cands = ([(v, platform_of(v), "playstore" if platform_of(v) == "android" else "appstore")
              for v in a.versions] if a.versions else version_grid())
    print(f"{a.host}: {len(cands)} versions, {a.threads} threads", flush=True)
    rows: list[dict] = []
    lock = threading.Lock()
    idx = [0]

    def worker():
        while True:
            with lock:
                i = idx[0]
                idx[0] += 1
            if i >= len(cands):
                return
            ver, platform, store = cands[i]
            r = query(ver, platform, store, a.host)
            with lock:
                rows.append(r)
                if r["resource_hash"]:
                    print(f"  *** {ver} {platform}: {r['resource_hash']} {r['endpoints']}", flush=True)
                elif len(rows) % 200 == 0:
                    print(f"  ... {len(rows)}/{len(cands)}", flush=True)
            time.sleep(0.25)

    threads = [threading.Thread(target=worker) for _ in range(a.threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    hits = [r for r in rows if r["resource_hash"]]
    for r in hits:
        if a.verify:
            r["probe"] = probe_root(r["resource_hash"])
            print(f"  {r['version']} {r['platform']} {r['resource_hash']} -> {r['probe']}")
    json.dump(sorted(rows, key=lambda r: (r["version"], r["platform"])), open(a.out, "w"), indent=1)
    codes: dict = {}
    for r in rows:
        codes[r["code"]] = codes.get(r["code"], 0) + 1
    print(f"done: {len(rows)} queries, codes {codes}, roots found: {len(hits)} -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

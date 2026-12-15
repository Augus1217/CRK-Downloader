"""DevPlay version metadata oracle & CDN root resolution."""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlparse

from . import cdn
from .android_pkg import inspect_android_package
from .catalog import CatalogEntry, guess_buildkey, resolve_catalog

API_KEY = "hUXVC2TopfDs8Olnq3Jd"  # public client key embedded in 2021-2024 builds
PROD_HOST = "account.prod.devsisters.cloud"
QA_HOST = "account.qa.devsisters.cloud"


@dataclass(frozen=True)
class ResolvedTarget:
    resource_hash: str
    build_key: str | None = None
    prefix: str | None = None
    cdn_host: str = cdn.CDN_HOST
    era: str | None = None
    version: str | None = None
    platform: str | None = None
    source: str = "explicit"
    compat_key: str | None = None
    resource_key: str | None = None
    entries_total: int | None = None
    planned_bytes: int | None = None
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def platform_of(version: str) -> str:
    """CRK patch numbers normally end in 1 on iOS and 2 on Android."""
    return "android" if version.rsplit(".", 1)[-1].endswith("2") else "ios"


def query_metadata(
    version: str,
    *,
    platform: str | None = None,
    store: str | None = None,
    host: str = PROD_HOST,
    compat_key: str | None = None,
    sdk_version: str = "1.6.5",
    timeout: int = 20,
) -> dict:
    """Query DevPlay /v4/metadata for a version's resource_hash and resource_endpoints."""
    plat = platform or platform_of(version)
    st = store or ("playstore" if plat == "android" else "appstore")
    body: dict = {
        "app_version": version,
        "device_id": "aabbccddeeff0011",
        "device_type": "Android" if plat == "android" else "iOS",
        "fallback_country_code": "US",
        "language": "en",
        "mid": "",
        "store": st,
        "terms_postponed": False,
    }
    if compat_key:
        body["version_compatibility_key"] = compat_key
    env_label = host.split(".")[1] if "." in host else "prod"
    headers = {
        "Content-Type": "application/json",
        "X-Bundle-Id": "com.devsisters.ck",
        "X-API-Key": API_KEY,
        "X-Platform": plat,
        "X-Store": st,
        "X-App-Version": version,
        "X-SDK-Version": sdk_version,
        "X-Os-Name": "Android" if plat == "android" else "iPhone OS",
        "X-Os-Version": "14" if plat == "android" else "17.0.0",
        "X-Env": env_label,
    }
    req = urllib.request.Request(
        f"https://{host}/v4/metadata",
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            j = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raw = e.read() or b"{}"
        try:
            j = json.loads(raw)
        except ValueError:
            j = {"code": e.code, "raw": raw.decode("utf-8", "replace")}
    return {
        "version": version,
        "platform": plat,
        "store": st,
        "host": host,
        "code": j.get("code"),
        "resource_hash": j.get("resource_hash") or "",
        "endpoints": j.get("resource_endpoints") or [],
        "update": j.get("update"),
    }


def _host_from_endpoints(endpoints: list[str]) -> str:
    for item in endpoints:
        if isinstance(item, str) and item.startswith("http"):
            host = urlparse(item).hostname
            if host:
                return host
    return cdn.CDN_HOST


def probe_root(rh: str, *, host: str | None = None) -> dict:
    """Probe whether a CDN root is live and detect its layout."""
    srv = cdn.srv_for(rh, host)
    try:
        meta = json.loads(cdn.http_get(f"{srv}/index/metadata.json").decode("utf-8"))
        files = meta["files"] if isinstance(meta, dict) else meta
        return {"live": True, "layout": "2021", "prefix": "", "entries": len(files)}
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    for rk_path in ("resourceKey.json", "index/resourceKey.json"):
        try:
            rk = json.loads(cdn.http_get(f"{srv}/{rk_path}").decode("utf-8"))
            return {"live": True, "layout": "buildkey", "prefix": "", "resource_key": rk}
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    return {"live": False}


def resolve_target(
    *,
    version: str | None = None,
    from_apk: Path | None = None,
    resource_hash: str | None = None,
    build_key: str | None = None,
    prefix: str | None = None,
    cdn_host: str | None = None,
    compat_key: str | None = None,
    platform: str | None = None,
    registry_host: str = PROD_HOST,
    live: bool = False,
    probe_manifest: bool = False,
) -> ResolvedTarget:
    """Resolve a download target from --from-apk, --version, or explicit -rh."""
    resolved: ResolvedTarget | None = None

    if from_apk is not None:
        info = inspect_android_package(Path(from_apk))
        ver = version or info.version_name
        bk = build_key or info.build_key or guess_buildkey(ver)
        ck = compat_key or info.compat_key
        rh = resource_hash
        host = cdn_host
        source = f"apk:{info.container_kind}"
        if not rh:
            if not ver:
                raise ValueError(f"Could not determine app version from {from_apk}")
            meta = query_metadata(ver, platform=platform or "android", host=registry_host, compat_key=ck)
            rh = meta["resource_hash"]
            if not rh:
                cat = resolve_catalog(ver)
                if cat:
                    rh = cat.resource_hash
                    host = host or cat.cdn_host
                    bk = bk or cat.build_key
                    prefix = prefix if prefix is not None else cat.prefix
                    source = f"apk+{cat.source}"
                else:
                    raise RuntimeError(
                        f"DevPlay {registry_host} returned no resource_hash for {ver} "
                        f"(code={meta.get('code')}, compat_key={'present' if ck else 'missing'})"
                    )
            else:
                host = host or _host_from_endpoints(meta.get("endpoints") or [])
                source = f"apk+registry:{registry_host}"
        resolved = ResolvedTarget(
            resource_hash=rh,
            build_key=bk,
            prefix=prefix,
            cdn_host=host or cdn.CDN_HOST,
            version=ver,
            platform=platform or "android",
            source=source,
            compat_key=ck,
            notes=f"package={info.package or '?'}",
        )

    elif version:
        cat: CatalogEntry | None = None if live else resolve_catalog(version)
        if cat is not None:
            resolved = ResolvedTarget(
                resource_hash=resource_hash or cat.resource_hash,
                build_key=build_key or cat.build_key,
                prefix=prefix if prefix is not None else cat.prefix,
                cdn_host=cdn_host or cat.cdn_host,
                era=cat.era,
                version=cat.version,
                platform=platform or cat.platform,
                source=f"catalog:{cat.source}",
                notes=cat.notes,
            )
        else:
            meta = query_metadata(
                version,
                platform=platform,
                host=registry_host,
                compat_key=compat_key,
            )
            rh = resource_hash or meta["resource_hash"]
            if not rh:
                raise RuntimeError(
                    f"DevPlay {registry_host} returned no resource_hash for {version} "
                    f"(code={meta.get('code')}). For 7.9+ updates not in the catalog, pass --from-apk <xapk|apkm|apk>."
                )
            resolved = ResolvedTarget(
                resource_hash=rh,
                build_key=build_key or guess_buildkey(version),
                prefix=prefix,
                cdn_host=cdn_host or _host_from_endpoints(meta.get("endpoints") or []),
                version=version,
                platform=meta["platform"],
                source=f"registry:{registry_host}",
                compat_key=compat_key,
            )

    elif resource_hash:
        cat = resolve_catalog(resource_hash)
        resolved = ResolvedTarget(
            resource_hash=resource_hash,
            build_key=build_key or (cat.build_key if cat else None),
            prefix=prefix if prefix is not None else (cat.prefix if cat else None),
            cdn_host=cdn_host or (cat.cdn_host if cat else cdn.CDN_HOST),
            era=cat.era if cat else None,
            version=cat.version if cat else None,
            platform=platform or (cat.platform if cat else None),
            source=f"explicit+{cat.source}" if cat else "explicit",
            notes=cat.notes if cat else "",
        )
    else:
        raise ValueError("Provide --version, --from-apk, or --resource-hash (-rh)")

    if probe_manifest:
        man = cdn.fetch_manifest(
            resolved.resource_hash,
            resolved.build_key,
            prefix=resolved.prefix,
            host=resolved.cdn_host,
        )
        planned = sum(int(e.get("size") or 0) for e in man["files"])
        resolved = ResolvedTarget(
            resource_hash=resolved.resource_hash,
            build_key=resolved.build_key,
            prefix=man["prefix"],
            cdn_host=resolved.cdn_host,
            era=man["era"],
            version=resolved.version,
            platform=resolved.platform,
            source=resolved.source,
            compat_key=resolved.compat_key,
            resource_key=man["resource_key"] or None,
            entries_total=len(man["files"]),
            planned_bytes=planned,
            notes=resolved.notes,
        )

    return resolved


def version_grid() -> list[tuple[str, str, str]]:
    """(version, platform, store) candidate grid for registry discovery."""
    out: list[tuple[str, str, str]] = []
    for major in range(1, 8):
        for minor in range(0, 16):
            for patch in range(0, 10):
                out.append((f"{major}.{minor}.{patch}01", "ios", "appstore"))
                out.append((f"{major}.{minor}.{patch}02", "android", "playstore"))
    for line in ("1.0", "1.1"):
        out += [(f"{line}.{p:02d}", "ios", "appstore") for p in range(100)]
        out += [(f"{line}.{p:02d}", "android", "playstore") for p in range(100)]
    return out


def scan_registry(
    versions: list[str] | None = None,
    *,
    host: str = QA_HOST,
    threads: int = 3,
    delay_s: float = 0.25,
    verify: bool = False,
    log=None,
) -> list[dict]:
    """Query DevPlay registry for specific versions or the full built-in grid."""
    cands = (
        [(v, platform_of(v), "playstore" if platform_of(v) == "android" else "appstore") for v in versions]
        if versions
        else version_grid()
    )
    if log:
        log(f"{host}: {len(cands)} versions, {threads} threads")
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
            ver, plat, store = cands[i]
            r = query_metadata(ver, platform=plat, store=store, host=host)
            with lock:
                rows.append(r)
                if log:
                    if r["resource_hash"]:
                        log(f"  *** {ver} {plat}: {r['resource_hash']} {r['endpoints']}")
                    elif len(rows) % 200 == 0:
                        log(f"  ... {len(rows)}/{len(cands)}")
            if delay_s > 0:
                time.sleep(delay_s)

    workers = [threading.Thread(target=worker) for _ in range(max(1, threads))]
    for t in workers:
        t.start()
    for t in workers:
        t.join()

    if verify:
        for r in rows:
            if r["resource_hash"]:
                ep_host = _host_from_endpoints(r.get("endpoints") or [])
                r["probe"] = probe_root(r["resource_hash"], host=ep_host)
    return sorted(rows, key=lambda r: (r["version"], r["platform"]))

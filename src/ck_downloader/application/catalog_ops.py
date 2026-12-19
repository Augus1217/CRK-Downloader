"""Catalog, package inspection, and registry resolution use cases for the CLI."""
from __future__ import annotations

from pathlib import Path

from ..domain.models import AndroidPackageInfo, CatalogEntry, ResolvedTarget
from ..infrastructure import android_pkg, catalog, registry


def list_versions(*, era: str | None = None) -> list[CatalogEntry]:
    """Return built-in catalog entries, optionally filtered by CDN era."""
    return catalog.list_catalog(era=era)


def inspect_package(path: Path) -> AndroidPackageInfo:
    """Inspect a .apk, .xapk, .apkm, unpacked dir, or global-metadata.dat."""
    return android_pkg.inspect_android_package(Path(path))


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
    registry_host: str = registry.PROD_HOST,
    live: bool = False,
    probe_manifest: bool = False,
) -> ResolvedTarget:
    """Resolve CDN download target from catalog, DevPlay registry, or Android package."""
    return registry.resolve_target(
        version=version,
        from_apk=from_apk,
        resource_hash=resource_hash,
        build_key=build_key,
        prefix=prefix,
        cdn_host=cdn_host,
        compat_key=compat_key,
        platform=platform,
        registry_host=registry_host,
        live=live,
        probe_manifest=probe_manifest,
    )


def probe_registry(
    versions: list[str] | None = None,
    *,
    host: str = registry.QA_HOST,
    threads: int = 3,
    delay_s: float = 0.25,
    verify: bool = False,
    log=None,
) -> list[dict]:
    """Query DevPlay /v4/metadata registry for specific versions or the full grid."""
    return registry.scan_registry(
        versions,
        host=host,
        threads=threads,
        delay_s=delay_s,
        verify=verify,
        log=log,
    )

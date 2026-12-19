"""Pure domain data models for CookieRun: Kingdom assets, packages, and CDN targets."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class CatalogEntry:
    version: str
    resource_hash: str
    era: str  # "2021" | "legacy-json" | "zip"
    build_key: str | None = None
    prefix: str | None = None
    cdn_host: str = "static.devscdn.com"
    platform: str = "ios"
    source: str = "public"
    aliases: tuple[str, ...] = ()
    notes: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["aliases"] = list(self.aliases)
        return d


@dataclass(frozen=True)
class AndroidPackageInfo:
    path: str
    container_kind: str        # "apk" | "xapk" | "apkm" | "dir" | "global-metadata"
    package: str | None = None
    version_name: str | None = None
    version_code: str | None = None
    compat_key: str | None = None
    build_key: str | None = None
    build_key_source: str | None = None
    base_apk_member: str | None = None
    asset_pack_member: str | None = None
    has_asset_pack: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class ResolvedTarget:
    resource_hash: str
    build_key: str | None = None
    prefix: str | None = None
    cdn_host: str = "static.devscdn.com"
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


@dataclass(slots=True)
class ZipEntry:
    name: bytes
    data: bytes
    crc: int
    crc_ok: bool
    method: int


@dataclass
class Classified:
    kind: str                     # ZIP | UnityFS | FMOD | OTHER
    detail: str = ""
    ok: bool = False              # validation result (CRC for ZIP, header/size for UnityFS)
    zip_entries: list = field(default_factory=list)
    raw: bytes = b""


@dataclass
class ResourceMember:
    """One encrypted .resource member inside an Android asset pack."""

    hash: str          # SHA1-named file stem == manifest["hash"]
    size: int          # uncompressed member size in the APK
    apk_path: Path     # path to the asset pack (or standalone APK)


@dataclass
class XapkContents:
    xapk: Path
    asset_pack: Path            # extracted asset-pack APK or standalone APK
    metadata_zeson: bytes       # raw manifest bytes from the pack
    records: list[dict]         # decrypted manifest records
    resources: list[ResourceMember]

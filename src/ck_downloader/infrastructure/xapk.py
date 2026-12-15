"""Android container unpacking (.xapk, .apkm, .apks, standalone .apk, or dir).

Supports:
  - APKPure .xapk (UnityDataAssetPack.apk + com.devsisters.ck.apk)
  - APKMirror .apkm / .apks (split_UnityDataAssetPack.apk + base.apk)
  - Standalone merged .apk (assets/metadata.zeson + assets/android/*.resource inside itself)
  - All metadata eras: assets/metadata.zson (plaintext zip) and assets/metadata.zeson
    (EncryptStream Legacy + ZipCrypto with either Kookie0551 or default password)
"""
from __future__ import annotations

import json
import zipfile
from dataclasses import dataclass
from pathlib import Path

from .android_pkg import _pick_asset_pack, _pick_base_apk
from .crypto import ZIP_PASSWORD, decrypt_legacy, gpart_of, parse_zip

METADATA_MEMBERS = ("assets/metadata.zeson", "assets/metadata.zson")
RESOURCE_PREFIX = "assets/android/"
CLASSIC_ZIP_PASSWORD = b"Kookie0551"


@dataclass
class ResourceMember:
    """One encrypted .resource member inside the asset pack."""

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


def unpack_xapk(xapk_path: Path, workdir: Path) -> tuple[Path, Path]:
    """Locate or extract the asset-pack APK (+ base APK) from an Android package.

    Returns (asset_pack_path, base_apk_path).
    """
    src = Path(xapk_path)
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)

    if src.is_dir():
        apks = [x.name for x in sorted(src.iterdir()) if x.is_file() and x.suffix.lower() == ".apk"]
        pack_name = _pick_asset_pack(apks)
        base_name = _pick_base_apk(apks)
        if pack_name:
            return src / pack_name, src / (base_name or pack_name)
        if base_name:
            with zipfile.ZipFile(src / base_name) as z:
                if any(m in z.namelist() for m in METADATA_MEMBERS):
                    return src / base_name, src / base_name
        raise ValueError(f"{src} does not contain an asset pack APK or metadata.zeson")

    with zipfile.ZipFile(src) as z:
        names = z.namelist()
        if any(m in names for m in METADATA_MEMBERS):
            # Standalone merged APK: no inner asset-pack extraction needed.
            return src, src

        pack_name = _pick_asset_pack(names)
        if not pack_name:
            raise ValueError(f"{src} does not look like a CRK XAPK/APKM/APK (no asset pack or metadata.zeson)")
        pack = workdir / pack_name
        pack_info = z.getinfo(pack_name)
        if not pack.exists() or pack.stat().st_size != pack_info.file_size:
            z.extract(pack_name, workdir)

        base_name = _pick_base_apk(names)
        base_path = workdir / (base_name or "base.apk")
        if base_name:
            base_info = z.getinfo(base_name)
            if not base_path.exists() or base_path.stat().st_size != base_info.file_size:
                z.extract(base_name, workdir)
        return pack, base_path


def load_manifest(pack: Path) -> tuple[bytes, list[dict]]:
    """Read + decrypt assets/metadata.z(e)son from the asset pack."""
    with zipfile.ZipFile(pack) as z:
        names = set(z.namelist())
        member = next((m for m in METADATA_MEMBERS if m in names), None)
        if member is None:
            raise ValueError(f"{pack} has no assets/metadata.zeson or assets/metadata.zson")
        enc = z.read(member)

    dec = enc if enc[:2] == b"PK" else decrypt_legacy(enc, gpart_of(member))
    for pw in (CLASSIC_ZIP_PASSWORD, ZIP_PASSWORD):
        entries = parse_zip(dec, pw)
        if entries and entries[0].crc_ok:
            data = json.loads(entries[0].data)
            records = data if isinstance(data, list) else data.get("files", [])
            return enc, records
    raise ValueError(f"{member}: could not decrypt inner ZIP with known passwords")


def iter_resources(pack: Path, records: list[dict]) -> list[ResourceMember]:
    """Match manifest records to APK members by SHA1 name."""
    with zipfile.ZipFile(pack) as z:
        present: dict[str, int] = {}
        for info in z.infolist():
            fn = info.filename
            if fn.startswith(RESOURCE_PREFIX) and fn.endswith(".resource"):
                stem = fn[len(RESOURCE_PREFIX) : -len(".resource")]
                present[stem.upper()] = info.file_size
    out: list[ResourceMember] = []
    for r in records:
        h = (r.get("hash") or "").upper()
        if h in present:
            out.append(ResourceMember(hash=r["hash"], size=present[h], apk_path=pack))
    return out


def read_resource(pack: Path, hash_name: str) -> bytes:
    with zipfile.ZipFile(pack) as z:
        target = RESOURCE_PREFIX + hash_name + ".resource"
        try:
            return z.read(target)
        except KeyError:
            want = target.lower()
            for info in z.infolist():
                if info.filename.lower() == want:
                    return z.read(info)
            raise


def open_xapk(xapk_path: Path, workdir: Path) -> XapkContents:
    pack, _base = unpack_xapk(Path(xapk_path), Path(workdir))
    enc, records = load_manifest(pack)
    res = iter_resources(pack, records)
    return XapkContents(
        xapk=Path(xapk_path),
        asset_pack=pack,
        metadata_zeson=enc,
        records=records,
        resources=res,
    )

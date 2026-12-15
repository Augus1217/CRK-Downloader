"""Pure-stdlib Android package inspector for CRK (.apk, .xapk, .apkm, .apks, or unpacked dir).

Reads base APK metadata (AndroidManifest.xml, resources.arsc, global-metadata.dat)
directly in memory without unpacking 1+ GB asset packs to disk.
"""
from __future__ import annotations

import io
import re
import struct
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path

from .buildkey import extract_buildkey
from .catalog import guess_buildkey

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


@dataclass(frozen=True)
class AndroidPackageInfo:
    path: str
    container_kind: str        # "apk" | "xapk" | "apkm" | "dir"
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


def _utf8_len(b: bytes, i: int) -> tuple[int, int]:
    c = b[i]
    if c & 0x80 == 0:
        return c, 1
    if c & 0xE0 == 0xC0:
        return ((c & 0x1F) << 6) | (b[i + 1] & 0x3F), 2
    if c & 0xF0 == 0xE0:
        return ((c & 0x0F) << 12) | ((b[i + 1] & 0x3F) << 6) | (b[i + 2] & 0x3F), 3
    return (
        ((c & 0x07) << 18) | ((b[i + 1] & 0x3F) << 12) | ((b[i + 2] & 0x3F) << 6) | (b[i + 3] & 0x3F),
        4,
    )


def _string_pool(b: bytes, off: int) -> list[str | None]:
    typ, _hdr, _size, n, _nst, flags, start, _styles = struct.unpack_from("<HHIIIIII", b, off)
    if typ != 0x0001:
        raise ValueError(f"not a string pool: {typ:#06x}")
    utf8 = bool(flags & (1 << 8))
    offs = struct.unpack_from(f"<{n}I", b, off + 28)
    out: list[str | None] = []
    for o in offs:
        if o == 0xFFFFFFFF:
            out.append(None)
            continue
        p = off + start + o
        if utf8:
            _, k = _utf8_len(b, p)
            ln, k2 = _utf8_len(b, p + k)
            out.append(b[p + k + k2 : p + k + k2 + ln].decode("utf-8", "replace"))
        else:
            ln = struct.unpack_from("<H", b, p)[0]
            if ln & 0x8000:
                ln2 = struct.unpack_from("<H", b, p + 2)[0]
                ln = ((ln & 0x7FFF) << 16) | ln2
                p += 4
            else:
                p += 2
            out.append(b[p : p + ln * 2].decode("utf-16-le", "replace"))
    return out


def parse_arsc_strings(b: bytes) -> dict[int, tuple[str, str, str]]:
    """Parse resources.arsc string/reference entries -> {res_id: (type_name, key_name, value)}."""
    typ, hdr, size, _pkg_count = struct.unpack_from("<HHII", b, 0)
    if typ != 0x0002:
        raise ValueError(f"not a resources.arsc: {typ:#06x}")
    gpool = _string_pool(b, hdr)
    strings: dict[int, tuple[str, str, str]] = {}
    p = hdr
    while p + 8 <= size:
        ct, _ch, cs = struct.unpack_from("<HHI", b, p)
        if cs < 8 or p + cs > size:
            break
        if ct == 0x0200:
            pid = struct.unpack_from("<I", b, p + 8)[0]
            type_off, _lt, key_off, _lk, tid_off = struct.unpack_from("<IIIII", b, p + 268)
            tnames = _string_pool(b, p + type_off)
            keys = _string_pool(b, p + key_off)
            q, end = p + type_off, p + cs
            while q + 8 <= end:
                tt, th, tsz = struct.unpack_from("<HHI", b, q)
                if tsz < 8 or q + tsz > end:
                    break
                if tt == 0x0201:
                    tid, _res0, _flags, count, entries_start = struct.unpack_from("<BBHII", b, q + 8)
                    tname = tnames[tid - 1] if 0 < tid <= len(tnames) and tnames[tid - 1] else f"?type{tid}"
                    for i, off in enumerate(struct.unpack_from(f"<{count}I", b, q + th)):
                        if off == 0xFFFFFFFF:
                            continue
                        e = q + entries_start + off
                        _esz, eflags, key_idx = struct.unpack_from("<HHI", b, e)
                        rid = (pid << 24) | ((tid + tid_off) << 16) | i
                        kname = keys[key_idx] if key_idx < len(keys) and keys[key_idx] else f"?key{key_idx}"
                        if eflags & 1:
                            continue
                        _vsz, _r0, dtype, data = struct.unpack_from("<HBBI", b, e + 8)
                        if dtype == 3:
                            val = gpool[data] if data < len(gpool) and gpool[data] is not None else ""
                        elif dtype == 1:
                            val = f"@0x{data:08x}"
                        elif dtype == 0x12:
                            val = "true" if data else "false"
                        elif dtype == 0x10:
                            val = str(struct.unpack("<i", struct.pack("<I", data))[0])
                        else:
                            val = f"<type 0x{dtype:x}> {data}"
                        strings[rid] = (tname, kname, val)
                q += tsz
        p += cs
    return strings


def parse_binary_manifest(b: bytes) -> list[tuple[str, list[tuple[str, str]]]]:
    """Parse binary AndroidManifest.xml -> [(element_name, [(attr_name, value)])]."""
    if not b.startswith(b"\x03\x00\x08\x00"):
        raise ValueError("not a binary AndroidManifest.xml")
    sz = struct.unpack_from("<I", b, 4)[0]
    pool = _string_pool(b, 8)
    p, out = 8, []
    while p + 8 <= sz:
        ct, _ch, cs = struct.unpack_from("<HHI", b, p)
        if cs < 8 or p + cs > sz:
            break
        if ct == 0x0102:
            _ns, name = struct.unpack_from("<II", b, p + 16)
            astart, asize, acount = struct.unpack_from("<HHH", b, p + 24)
            attrs: list[tuple[str, str]] = []
            for i in range(acount):
                a = p + 16 + astart + i * asize
                _ans, an, raw = struct.unpack_from("<III", b, a)
                _vs, _r0, dtype, data = struct.unpack_from("<HBBI", b, a + 12)
                if raw != 0xFFFFFFFF and raw < len(pool) and pool[raw] is not None:
                    val = pool[raw] or ""
                elif dtype == 3 and data < len(pool) and pool[data] is not None:
                    val = pool[data] or ""
                elif dtype == 1:
                    val = f"@0x{data:08x}"
                elif dtype == 0x12:
                    val = "true" if data else "false"
                elif dtype == 0x10:
                    val = str(struct.unpack("<i", struct.pack("<I", data))[0])
                else:
                    val = f"<type 0x{dtype:x}> {data}"
                aname = pool[an] if an < len(pool) and pool[an] is not None else f"?{an}"
                attrs.append((aname, val))
            elname = pool[name] if name < len(pool) and pool[name] is not None else f"?{name}"
            out.append((elname, attrs))
        p += cs
    return out


def _resolve_manifest_meta(
    manifest_bytes: bytes, arsc_bytes: bytes | None
) -> tuple[str | None, str | None, str | None, str | None]:
    """Return (package, version_name, version_code, compat_key)."""
    nodes = parse_binary_manifest(manifest_bytes)
    arsc = parse_arsc_strings(arsc_bytes) if arsc_bytes else {}
    pkg = ver_name = ver_code = compat = None
    for el, attrs in nodes:
        d = dict(attrs)
        if el == "manifest":
            pkg = pkg or d.get("package")
            ver_name = ver_name or d.get("versionName")
            ver_code = ver_code or d.get("versionCode")
        elif el == "meta-data" and d.get("name") == "com.devsisters.plugin.VersionCompatibilityKey":
            raw = d.get("value") or d.get("resource") or ""
            if raw.startswith("@0x"):
                rid = int(raw[1:], 16)
                hit = arsc.get(rid)
                if hit:
                    compat = hit[2]
            elif raw:
                compat = raw
    return pkg, ver_name, ver_code, compat


def _pick_base_apk(names: list[str]) -> str | None:
    apks = [n for n in names if n.lower().endswith(".apk")]
    if not apks:
        return None
    for preferred in ("base.apk", "com.devsisters.ck.apk"):
        if preferred in apks:
            return preferred
    non_split = [n for n in apks if "assetpack" not in n.lower() and not n.lower().startswith("split_config")]
    return non_split[0] if non_split else sorted(apks)[0]


def _pick_asset_pack(names: list[str]) -> str | None:
    apks = [n for n in names if n.lower().endswith(".apk")]
    for preferred in ("UnityDataAssetPack.apk", "split_UnityDataAssetPack.apk"):
        if preferred in apks:
            return preferred
    for n in apks:
        if "assetpack" in n.lower():
            return n
    return None


def _inspect_apk_zip(zf: zipfile.ZipFile) -> tuple[str | None, str | None, str | None, str | None, str | None, str | None, bool]:
    names = set(zf.namelist())
    pkg = ver_name = ver_code = compat = bk = bk_src = None
    if "AndroidManifest.xml" in names:
        arsc = zf.read("resources.arsc") if "resources.arsc" in names else None
        try:
            pkg, ver_name, ver_code, compat = _resolve_manifest_meta(zf.read("AndroidManifest.xml"), arsc)
        except Exception:
            pass
    md_member = "assets/bin/Data/Managed/Metadata/global-metadata.dat"
    if md_member in names:
        try:
            bk = extract_buildkey(zf.read(md_member))
            bk_src = "global-metadata.dat"
        except ValueError:
            pass
    if bk is None and ver_name:
        guessed = guess_buildkey(ver_name)
        if guessed:
            bk = guessed
            bk_src = "catalog"
    has_assets = any(n in names for n in ("assets/metadata.zeson", "assets/metadata.zson"))
    return pkg, ver_name, ver_code, compat, bk, bk_src, has_assets


def inspect_android_package(path: Path) -> AndroidPackageInfo:
    """Inspect a .apk, .xapk, .apkm, .apks, or unpacked directory."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(p)

    if p.is_dir():
        apks = [x.name for x in sorted(p.iterdir()) if x.is_file() and x.suffix.lower() == ".apk"]
        base_name = _pick_base_apk(apks)
        pack_name = _pick_asset_pack(apks)
        if base_name:
            with zipfile.ZipFile(p / base_name) as zf:
                pkg, vn, vc, ck, bk, bks, has_self = _inspect_apk_zip(zf)
            return AndroidPackageInfo(
                path=str(p),
                container_kind="dir",
                package=pkg,
                version_name=vn,
                version_code=vc,
                compat_key=ck,
                build_key=bk,
                build_key_source=bks,
                base_apk_member=base_name,
                asset_pack_member=pack_name or (base_name if has_self else None),
                has_asset_pack=bool(pack_name or has_self),
            )
        # Direct unpacked base APK directory
        man_path = p / "AndroidManifest.xml"
        arsc_path = p / "resources.arsc"
        md_path = p / "assets/bin/Data/Managed/Metadata/global-metadata.dat"
        pkg = vn = vc = ck = bk = bks = None
        if man_path.exists():
            pkg, vn, vc, ck = _resolve_manifest_meta(
                man_path.read_bytes(), arsc_path.read_bytes() if arsc_path.exists() else None
            )
        if md_path.exists():
            try:
                bk = extract_buildkey(md_path.read_bytes())
                bks = "global-metadata.dat"
            except ValueError:
                pass
        if bk is None and vn:
            bk = guess_buildkey(vn)
            if bk:
                bks = "catalog"
        has_assets = (p / "assets/metadata.zeson").exists() or (p / "assets/metadata.zson").exists()
        return AndroidPackageInfo(
            path=str(p),
            container_kind="dir",
            package=pkg,
            version_name=vn,
            version_code=vc,
            compat_key=ck,
            build_key=bk,
            build_key_source=bks,
            has_asset_pack=has_assets,
        )

    # Single file: could be global-metadata.dat raw? Let's detect zip first.
    if not zipfile.is_zipfile(p):
        data = p.read_bytes()
        bk = extract_buildkey(data)
        return AndroidPackageInfo(
            path=str(p),
            container_kind="global-metadata",
            build_key=bk,
            build_key_source="global-metadata.dat",
        )

    with zipfile.ZipFile(p) as outer:
        names = outer.namelist()
        if "AndroidManifest.xml" in names:
            pkg, vn, vc, ck, bk, bks, has_self = _inspect_apk_zip(outer)
            return AndroidPackageInfo(
                path=str(p),
                container_kind="apk",
                package=pkg,
                version_name=vn,
                version_code=vc,
                compat_key=ck,
                build_key=bk,
                build_key_source=bks,
                base_apk_member=p.name,
                asset_pack_member=p.name if has_self else None,
                has_asset_pack=has_self,
            )
        base_name = _pick_base_apk(names)
        if not base_name:
            raise ValueError(f"{p} contains neither AndroidManifest.xml nor a base .apk")
        pack_name = _pick_asset_pack(names)
        kind = "apkm" if p.suffix.lower() in (".apkm", ".apks") or (pack_name and pack_name.startswith("split_")) else "xapk"
        with zipfile.ZipFile(io.BytesIO(outer.read(base_name))) as base_zf:
            pkg, vn, vc, ck, bk, bks, has_self = _inspect_apk_zip(base_zf)
        return AndroidPackageInfo(
            path=str(p),
            container_kind=kind,
            package=pkg,
            version_name=vn,
            version_code=vc,
            compat_key=ck,
            build_key=bk,
            build_key_source=bks,
            base_apk_member=base_name,
            asset_pack_member=pack_name or (base_name if has_self else None),
            has_asset_pack=bool(pack_name or has_self),
        )

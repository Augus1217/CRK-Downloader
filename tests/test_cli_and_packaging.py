"""Offline tests for catalog, Android package inspection, registry resolution, unified extract, index/search, diff, and CLI."""
from __future__ import annotations

import base64
import io
import json
import struct
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ck_downloader.application import diffing, extract, indexer  # noqa: E402
from ck_downloader.cli import main as cli_main  # noqa: E402
from ck_downloader.infrastructure import android_pkg, catalog, cdn, registry, xapk  # noqa: E402
from ck_downloader.infrastructure.crypto import (  # noqa: E402
    EPOCH_SALT,
    MK_DEFAULT,
    ZIP_PASSWORD,
    _update_keys,
    chacha20_keystream,
    decrypt_legacy,
    hkdf_sha256,
    legacy_key,
)


def _zipcrypto_encrypt(data: bytes, password: bytes) -> bytes:
    k0, k1, k2 = 0x12345678, 0x23456789, 0x34567890
    for b in password:
        k0, k1, k2 = _update_keys(k0, k1, k2, b)
    out = bytearray()
    for b in data:
        t = (k2 | 2) & 0xFFFF
        out.append(b ^ (((t * (t ^ 1)) >> 8) & 0xFF))
        k0, k1, k2 = _update_keys(k0, k1, k2, b)
    return bytes(out)


def _encrypt_legacy(plain: bytes, gpart: str) -> bytes:
    k = legacy_key(gpart)
    buf = bytearray(plain)
    for x in range(min(len(buf), 16384)):
        buf[x] ^= k[x & 63]
    x = 16400
    while x < len(buf):
        r = x & 7
        v = buf[x]
        ror = ((v >> r) | (v << (8 - r))) & 0xFF if r else v
        buf[x] = ror ^ k[x & 63]
        x += 1025
    return bytes(buf)


def _make_encrypted_single_entry_zip(member: str, payload: bytes, password: bytes) -> bytes:
    """Create a stored ZIP whose single entry is ZipCrypto-encrypted with `password`."""
    import zlib

    crc = zlib.crc32(payload) & 0xFFFFFFFF
    hdr12 = bytearray(b"\x11" * 11 + bytes([(crc >> 24) & 0xFF]))
    enc = _zipcrypto_encrypt(bytes(hdr12) + payload, password)
    name_b = member.encode("utf-8")
    local = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50,
        20,
        1,
        0,
        0,
        0,
        crc,
        len(enc),
        len(payload),
        len(name_b),
        0,
    ) + name_b + enc
    cd = struct.pack(
        "<IHHHHHHIIIHHHHHII",
        0x02014B50,
        20,
        20,
        1,
        0,
        0,
        0,
        crc,
        len(enc),
        len(payload),
        len(name_b),
        0,
        0,
        0,
        0,
        0,
        0,
    ) + name_b
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(local), 0)
    return local + cd + eocd


def _make_string_pool(strings: list[str], *, utf8: bool = True) -> bytes:
    encoded = bytearray()
    offs = []
    for s in strings:
        offs.append(len(encoded))
        if utf8:
            b = s.encode("utf-8")
            encoded.append(len(s) & 0x7F)
            encoded.append(len(b) & 0x7F)
            encoded.extend(b + b"\x00")
        else:
            b = s.encode("utf-16-le")
            encoded.extend(struct.pack("<H", len(s)))
            encoded.extend(b + b"\x00\x00")
    while len(encoded) % 4:
        encoded.append(0)
    hdr_sz = 28
    str_start = hdr_sz + len(offs) * 4
    total = str_start + len(encoded)
    flags = (1 << 8) if utf8 else 0
    hdr = struct.pack("<HHIIIIII", 0x0001, hdr_sz, total, len(strings), 0, flags, str_start, 0)
    return hdr + struct.pack(f"<{len(offs)}I", *offs) + bytes(encoded)


def _make_binary_manifest(package: str, version_name: str, version_code: int, compat_ref_id: int) -> bytes:
    pool_strs = [
        "manifest",
        "package",
        "versionName",
        "versionCode",
        "meta-data",
        "name",
        "value",
        "com.devsisters.plugin.VersionCompatibilityKey",
        package,
        version_name,
    ]
    pool = _make_string_pool(pool_strs)

    def start_el(name_idx: int, attrs: list[tuple[int, int, int, int]]) -> bytes:
        # attrs: (attr_name_idx, raw_str_idx_or_ffffffff, dtype, data)
        abuf = b"".join(
            struct.pack("<IIIHBBI", 0xFFFFFFFF, an, raw, 8, 0, dtype, data)
            for an, raw, dtype, data in attrs
        )
        cs = 36 + len(abuf)
        return struct.pack(
            "<HHIIIIIHHHHHH",
            0x0102, 16, cs,
            1, 0xFFFFFFFF,
            0xFFFFFFFF, name_idx,
            20, 20, len(attrs), 0, 0, 0,
        ) + abuf

    el1 = start_el(
        0,
        [
            (1, 8, 3, 8),
            (2, 9, 3, 9),
            (3, 0xFFFFFFFF, 0x10, version_code),
        ],
    )
    el2 = start_el(
        4,
        [
            (5, 7, 3, 7),
            (6, 0xFFFFFFFF, 1, compat_ref_id),
        ],
    )
    total = 8 + len(pool) + len(el1) + len(el2)
    return struct.pack("<HHI", 0x0003, 8, total) + pool + el1 + el2


def _make_arsc(compat_key_uuid: str, res_id: int = 0x7F010000) -> bytes:
    pkg_id = (res_id >> 24) & 0xFF
    type_id = (res_id >> 16) & 0xFF
    entry_idx = res_id & 0xFFFF
    assert entry_idx == 0 and type_id == 1

    gpool = _make_string_pool([compat_key_uuid])
    tpool = _make_string_pool(["string"])
    kpool = _make_string_pool(["compat_key"])

    # Type chunk (0x0201)
    type_hdr_sz = 20 + 20
    entries_start = type_hdr_sz + 4
    entry = struct.pack("<HHI", 8, 0, 0) + struct.pack("<HBBI", 8, 0, 3, 0)
    type_body = struct.pack("<I", 0) + entry
    type_chunk_sz = type_hdr_sz + len(type_body)
    type_chunk = (
        struct.pack("<HHI", 0x0201, type_hdr_sz, type_chunk_sz)
        + struct.pack("<BBHII", type_id, 0, 0, 1, entries_start)
        + b"\x00" * 20
        + type_body
    )

    pkg_hdr_sz = 288
    type_off = pkg_hdr_sz
    key_off = type_off + len(tpool) + len(type_chunk)
    pkg_sz = key_off + len(kpool)
    pkg_hdr = bytearray(pkg_hdr_sz)
    struct.pack_into("<HHI", pkg_hdr, 0, 0x0200, pkg_hdr_sz, pkg_sz)
    struct.pack_into("<I", pkg_hdr, 8, pkg_id)
    struct.pack_into("<IIIII", pkg_hdr, 268, type_off, 1, key_off, 1, 0)
    pkg_chunk = bytes(pkg_hdr) + tpool + type_chunk + kpool

    total = 12 + len(gpool) + len(pkg_chunk)
    return struct.pack("<HHII", 0x0002, 12, total, 1) + gpool + pkg_chunk


def _make_global_metadata(build_key: str) -> bytes:
    salt12 = bytes.fromhex("0123456789abcdef01234567")
    info = b"EncryptStream/v2/Data/BuildKey_" + salt12.hex().upper().encode()
    km = hkdf_sha256(MK_DEFAULT, EPOCH_SALT, info, 44)
    ks = chacha20_keystream(km[:32], km[32:44], 0, 36)
    ct = bytes(a ^ b for a, b in zip(build_key.encode(), ks))
    b64 = base64.b64encode(salt12 + ct)
    assert len(b64) == 64
    hdr = bytearray(0x20)
    sl_off = 0x20
    sld = sl_off + 8
    struct.pack_into("<II", hdr, 8, sl_off, 1)
    struct.pack_into("<I", hdr, 16, sld)
    return bytes(hdr) + struct.pack("<II", 64, 0) + b64


def _make_v1_strings(pairs: dict[str, str]) -> bytes:
    def uleb(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                break
        return bytes(out)

    body = b""
    for k, v in pairs.items():
        kb, vb = k.encode(), v.encode()
        body += uleb(len(kb)) + kb + uleb(len(vb)) + vb
    return struct.pack("<II", 1, len(pairs)) + body


def _make_characterlists_pb(entries: list[tuple[int, str, int]]) -> bytes:
    def varint(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                break
        return bytes(out)

    out = bytearray()
    for db_id, res_name, ctype in entries:
        sub = (
            varint((1 << 3) | 0) + varint(db_id)
            + varint((8 << 3) | 0) + varint(ctype)
            + varint((12 << 3) | 2) + varint(len(res_name)) + res_name.encode()
        )
        out += varint((1 << 3) | 2) + varint(len(sub)) + sub
    return bytes(out)


# ---------------------------------------------------------------- catalog & registry
def test_catalog_resolution_and_buildkey_guess():
    latest = catalog.resolve_catalog("latest")
    assert latest is not None and latest.version == "7.11.202"
    hist = catalog.resolve_catalog("2021")
    assert hist is not None and hist.resource_hash == "b8K2pap1iKrlRREb" and hist.era == "2021"
    wb = catalog.resolve_catalog("3.11")
    assert wb is not None and wb.prefix and wb.resource_hash == "kZpeAURXJxCmnheb"
    assert catalog.guess_buildkey("7.7.501") == catalog.BUILDKEY_OVERRIDES["7.7.501"]
    assert catalog.guess_buildkey("7.5.202") == catalog.LINE_BUILDKEYS["7.5"]


def test_android_pkg_inspects_apkm_and_xapk(tmp_path):
    bk = "11111111-2222-3333-4444-555555555555"
    compat = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    base_buf = io.BytesIO()
    with zipfile.ZipFile(base_buf, "w") as bz:
        bz.writestr("AndroidManifest.xml", _make_binary_manifest("com.devsisters.ck", "7.12.102", 999, 0x7F010000))
        bz.writestr("resources.arsc", _make_arsc(compat, 0x7F010000))
        bz.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", _make_global_metadata(bk))

    apkm = tmp_path / "crk.apkm"
    with zipfile.ZipFile(apkm, "w") as z:
        z.writestr("base.apk", base_buf.getvalue())
        z.writestr("split_UnityDataAssetPack.apk", b"PK\x05\x06" + b"\x00" * 18)

    info = android_pkg.inspect_android_package(apkm)
    assert info.container_kind == "apkm"
    assert info.package == "com.devsisters.ck"
    assert info.version_name == "7.12.102"
    assert info.version_code == "999"
    assert info.compat_key == compat
    assert info.build_key == bk
    assert info.build_key_source == "global-metadata.dat"
    assert info.has_asset_pack is True


def test_resolve_target_from_apk_and_probe(tmp_path, monkeypatch):
    bk = "11111111-2222-3333-4444-555555555555"
    compat = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    apk = tmp_path / "single.apk"
    with zipfile.ZipFile(apk, "w") as bz:
        bz.writestr("AndroidManifest.xml", _make_binary_manifest("com.devsisters.ck", "7.12.102", 1000, 0x7F010000))
        bz.writestr("resources.arsc", _make_arsc(compat, 0x7F010000))
        bz.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", _make_global_metadata(bk))
        bz.writestr("assets/metadata.zeson", b"stub")

    monkeypatch.setattr(
        registry,
        "query_metadata",
        lambda ver, **kw: {
            "version": ver,
            "platform": "android",
            "code": 20000,
            "resource_hash": "NEWROOT123456789",
            "endpoints": ["main", "https://static.devscdn.com/ck/resource/NEWROOT123456789"],
        },
    )
    monkeypatch.setattr(
        cdn,
        "fetch_manifest",
        lambda rh, build_key, prefix=None, host=None: {
            "srv": "https://static.devscdn.com/ck/resource/NEWROOT123456789",
            "prefix": "/ABC",
            "resource_key": "patch-data-111-222-333",
            "files": [{"key": "a", "hash": "0" * 40, "size": 123}],
            "era": "zip",
            "source": "metadata.zip",
        },
    )
    res = registry.resolve_target(from_apk=apk, probe_manifest=True)
    assert res.resource_hash == "NEWROOT123456789"
    assert res.build_key == bk
    assert res.compat_key == compat
    assert res.entries_total == 1
    assert res.planned_bytes == 123


# ---------------------------------------------------------------- xapk/apkm/classic + unified extract/index/search
def test_xapk_supports_apkm_standalone_and_classic_password(tmp_path):
    records = [{"key": "files/direct-upload/server/cfg.json", "hash": "A" * 40, "size": 7}]
    inner_zip = _make_encrypted_single_entry_zip("metadata.json", json.dumps(records).encode(), b"Kookie0551")
    enc_meta = _encrypt_legacy(inner_zip, "metadata")

    standalone = tmp_path / "old_classic.apk"
    with zipfile.ZipFile(standalone, "w") as z:
        z.writestr("assets/metadata.zeson", enc_meta)
        z.writestr("assets/android/" + ("A" * 40) + ".resource", b'{"a":1}')

    contents = xapk.open_xapk(standalone, tmp_path / "work")
    assert contents.asset_pack == standalone
    assert contents.records == records
    assert len(contents.resources) == 1


def test_unified_extract_index_search_without_xapk(tmp_path):
    import hashlib

    ab_index = {
        "Infos": [
            {"name": "cookie0001_stand", "files": ["a.png"], "labels": ["cookie", "stand"]},
        ]
    }
    lk_index = {"Index": {"GUID-1": "cookie0001_stand.png"}}
    zeml_raw = _make_v1_strings({"CharacterList.Name.1733776347": "GingerBrave"})
    char_pb = _make_characterlists_pb([(1733776347, "cookie0001", 1)])

    ab_enc = _encrypt_legacy(_make_encrypted_single_entry_zip("assetbundle_index.json", json.dumps(ab_index).encode(), ZIP_PASSWORD), "assetbundle_index")
    lk_enc = _encrypt_legacy(_make_encrypted_single_entry_zip("assetlinker_index.json", json.dumps(lk_index).encode(), ZIP_PASSWORD), "assetlinker_index")
    zeml_enc = _encrypt_legacy(_make_encrypted_single_entry_zip("strings.xml", zeml_raw, ZIP_PASSWORD), "en_cookietalk_1")
    pbs_enc = _encrypt_legacy(_make_encrypted_single_entry_zip("protobuf-binaries/CharacterLists", char_pb, ZIP_PASSWORD), "PatchBinarySetClient")

    blobs = [
        ("files/direct-upload/android/assetbundle_index.zeson", ab_enc),
        ("files/direct-upload/android/assetlinker_index.zeson", lk_enc),
        ("files/direct-upload/common/en_cookietalk_1.zeml", zeml_enc),
        ("files/direct-upload/common/PatchBinarySetClient.zeson", pbs_enc),
    ]
    records = []
    pack_buf = io.BytesIO()
    with zipfile.ZipFile(pack_buf, "w") as pz:
        for k, blob in blobs:
            h = hashlib.sha1(blob).hexdigest().upper()
            pz.writestr(f"assets/android/{h}.resource", blob)
            records.append({"key": k, "hash": h, "size": len(blob)})
        meta_enc = _encrypt_legacy(_make_encrypted_single_entry_zip("metadata.json", json.dumps(records).encode(), ZIP_PASSWORD), "metadata")
        pz.writestr("assets/metadata.zeson", meta_enc)

    apkm = tmp_path / "bundle.apkm"
    with zipfile.ZipFile(apkm, "w") as outer:
        outer.writestr("split_UnityDataAssetPack.apk", pack_buf.getvalue())

    out_dir = tmp_path / "Extracted"
    stats = extract.run_extract(apkm, out_dir=out_dir, layout="bundle", jobs=1)
    assert stats["errors"] == 0
    assert (out_dir / "assetbundle_index.json").exists()
    assert (out_dir / "assets" / "en_cookietalk_1" / "strings.xml.json").exists()
    assert (out_dir / "assets" / "PatchBinarySetClient" / "protobuf-binaries" / "CharacterLists").exists()

    # Now run `index` WITHOUT --xapk and `search` by character display name!
    assert cli_main(["index", "--extract-dir", str(out_dir), "--no-names", "--json"]) == 0
    hits = indexer.search(out_dir / "index", ["GingerBrave"])
    assert hits["counts"]["cookies"] == 1
    assert hits["cookies"][0]["id"] == "cookie0001"
    assert hits["cookies"][0]["names"]["en"] == "GingerBrave"


def test_indexer_works_directly_on_cdn_download_dir(tmp_path):
    dec = tmp_path / "dec"
    (dec / "en").mkdir(parents=True)
    (dec / "protobuf-binaries").mkdir(parents=True)
    (dec / "assetbundle_index.json").write_text(
        json.dumps({"Infos": [{"name": "cookie0661_gacha", "files": [], "labels": ["gacha"]}]}),
        encoding="utf-8",
    )
    (dec / "assetlinker_index.json").write_text(json.dumps({"Index": {}}), encoding="utf-8")
    (dec / "en" / "strings.xml").write_bytes(_make_v1_strings({"CharacterList.Name.2001": "Shadow Milk Cookie"}))
    (dec / "protobuf-binaries" / "CharacterLists").write_bytes(_make_characterlists_pb([(2001, "cookie0661", 1)]))

    res = indexer.build_index(tmp_path, with_names=False)
    assert res["cookies"]["cookie0661"]["names"]["en"] == "Shadow Milk Cookie"
    hits = indexer.search(tmp_path / "index", ["Shadow Milk"])
    assert hits["counts"]["cookies"] == 1
    assert hits["cookies"][0]["id"] == "cookie0661"


# ---------------------------------------------------------------- diff & CLI JSON purity
def test_diff_manifests_and_cli_json(tmp_path, capsys):
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    out_list = tmp_path / "restore.json"
    old.write_text(json.dumps({"files": [
        {"key": "a", "hash": "1", "size": 10},
        {"key": "removed", "hash": "2", "size": 20},
    ]}))
    new.write_text(json.dumps({"files": [
        {"key": "a", "hash": "3", "size": 15},
        {"key": "added", "hash": "4", "size": 25},
    ]}))
    assert cli_main(["diff", str(old), str(new), "--missing-only", "--out", str(out_list), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["only_old"] == ["removed"]
    assert payload["only_new"] == ["added"]
    assert payload["changed"] == ["a"]
    assert json.loads(out_list.read_text()) == [{"key": "removed", "hash": "2", "size": 20}]


def test_cli_versions_and_resolve_json(capsys):
    assert cli_main(["versions", "--era", "2021", "--json"]) == 0
    vers = json.loads(capsys.readouterr().out)
    assert any(v["version"] == "1.1.31" for v in vers)

    assert cli_main(["resolve", "--version", "latest", "--json"]) == 0
    res = json.loads(capsys.readouterr().out)
    assert res["version"] == "7.11.202"
    assert res["resource_hash"] == "w76yP7voHX1E6yxO"


def test_cli_version_flag(capsys):
    import ck_downloader

    with pytest.raises(SystemExit) as ei:
        cli_main(["--version"])
    assert ei.value.code == 0
    assert ck_downloader.__version__ in capsys.readouterr().out


def test_extract_dec_missing_dir_exits_2(tmp_path, capsys):
    out = tmp_path / "out"
    assert cli_main(["extract-dec", str(tmp_path / "missing"), str(out)]) == 2
    assert "not found" in capsys.readouterr().err
    assert not out.exists()

"""Tests for the DevPlay CDN download use case and manifest fetching (no network)."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import urllib.error
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ck_downloader.application import download as dl  # noqa: E402
from ck_downloader.infrastructure import cdn  # noqa: E402
from ck_downloader.infrastructure.crypto import (  # noqa: E402
    EPOCH_SALT,
    MK_DEFAULT,
    decrypt_v2,
    gpart_of,
    legacy_key,
)

PLAIN_KEY = "files/direct-upload/android/plain.bundle"
PLAIN = b"PK\x03\x04" + b"plain-payload" * 8

V2_SECRET = "cur-secret"
V2_KEY = "files/direct-upload/android/thing.bundle"
V2_PLAIN = b"PK\x03\x04" + b"v2-payload" * 8

LEGACY_KEY = "files/direct-upload/android/Master.assets.bank"
# > 16400 bytes so the sparse rotation points are exercised too.
LEGACY_PLAIN = b"RIFF" + bytes(range(256)) * 80


def sha1u(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest().upper()


def encrypt_v2(plain: bytes, secret: str, key: str) -> bytes:
    """decrypt_v2 only XORs a position-derived keystream, so it is its own inverse."""
    return decrypt_v2(plain, secret, gpart_of(key), MK_DEFAULT, EPOCH_SALT)


def encrypt_legacy(plain: bytes, key: str) -> bytes:
    """Inverse of decrypt_legacy (dense XOR + sparse ROTL8 points)."""
    k = legacy_key(key.rsplit("/", 1)[-1])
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


def entry(key: str, payload: bytes) -> dict:
    return {"key": key, "hash": sha1u(payload), "size": len(payload)}


def install_fake_cdn(monkeypatch, files: list, payloads: dict, era: str = "zip"):
    monkeypatch.setattr(
        cdn,
        "fetch_manifest",
        lambda rh, bk, prefix=None: {
            "srv": "https://cdn.example/resource/RH",
            "prefix": "/PREFIX",
            "resource_key": "RK",
            "files": files,
            "era": era,
            "source": "metadata.zip" if era == "zip" else "metadata.json",
        },
    )
    monkeypatch.setattr(cdn, "bundle_pass", lambda *a, **k: (V2_SECRET, "prev-secret"))
    monkeypatch.setattr(cdn, "download_entry", lambda srv, prefix, e: payloads[e["key"]])


def test_run_download_decrypts_all_schemes(tmp_path, monkeypatch):
    bp_key = "files/direct-upload/common/bundle_pass.zson"
    bp_payload = b'{"current": "cur-secret", "previous": "prev-secret"}'
    files = [
        entry(PLAIN_KEY, PLAIN),
        entry(V2_KEY, b""),
        entry(LEGACY_KEY, b""),
        entry(bp_key, bp_payload),
    ]
    payloads = {
        PLAIN_KEY: PLAIN,
        V2_KEY: encrypt_v2(V2_PLAIN, V2_SECRET, V2_KEY),
        LEGACY_KEY: encrypt_legacy(LEGACY_PLAIN, LEGACY_KEY),
        bp_key: bp_payload,
    }
    files[1]["hash"] = sha1u(payloads[V2_KEY])
    files[1]["size"] = len(payloads[V2_KEY])
    files[2]["hash"] = sha1u(payloads[LEGACY_KEY])
    files[2]["size"] = len(payloads[LEGACY_KEY])
    install_fake_cdn(monkeypatch, files, payloads)

    report = dl.run_download("RH", tmp_path, build_key="BK")

    assert report["ok"] == 4
    assert report["failed"] == 0
    assert report["hash_mismatch"] == 0
    assert (report["plaintext"], report["v2"], report["legacy"]) == (2, 1, 1)
    dec = tmp_path / "dec"
    assert (dec / "plain").read_bytes() == PLAIN          # zip payloads keep no suffix
    assert (dec / "thing").read_bytes() == V2_PLAIN
    # Legacy uses the full basename (Master.assets.bank), not the stem; RIFF gets .bundle.
    assert (dec / "Master.assets.bundle").read_bytes() == LEGACY_PLAIN
    assert json.loads((tmp_path / "bundle_pass.json").read_text())["current"] == V2_SECRET
    assert json.loads((tmp_path / "manifest.json").read_text())["files"] == files
    assert json.loads((tmp_path / "report.json").read_text())["ok"] == 4


def test_run_download_unpacks_zeson(tmp_path, monkeypatch):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zz:
        zz.writestr("strings/a.json", '{"k":"v"}')
    payload = inner.getvalue()
    key = "files/direct-upload/common/metadata.zeson"
    install_fake_cdn(monkeypatch, [entry(key, payload)], {key: payload})

    report = dl.run_download("RH", tmp_path, build_key="BK")

    assert report["ok"] == 1
    assert json.loads((tmp_path / "dec" / "strings" / "a.json").read_text()) == {"k": "v"}


def test_run_download_accepts_empty_json_arrays(tmp_path, monkeypatch):
    """Real CDN entries exist that are literally b'[]' (server placement assets)."""
    key = "files/direct-upload/server/InitialGuildStructurePlacementAsset_myTiles.json"
    install_fake_cdn(monkeypatch, [entry(key, b"[]")], {key: b"[]"})

    report = dl.run_download("RH", tmp_path, build_key="BK")

    assert report["ok"] == 1
    assert report["plaintext"] == 1
    assert (tmp_path / "dec" / "InitialGuildStructurePlacementAsset_myTiles").read_bytes() == b"[]"


def test_run_download_only_and_list_filters(tmp_path, monkeypatch):
    a, b, c = "files/direct-upload/android/a", "files/direct-upload/android/b", "files/direct-upload/ios/c"
    files = [entry(a, PLAIN), entry(b, PLAIN), entry(c, PLAIN)]
    install_fake_cdn(monkeypatch, files, {a: PLAIN, b: PLAIN, c: PLAIN})

    only = dl.run_download("RH", tmp_path / "only", build_key="BK", only="android")
    assert only["entries_selected"] == 2

    listing = tmp_path / "list.json"
    listing.write_text(json.dumps([{"key": c, "hash": sha1u(PLAIN), "size": len(PLAIN)}]))
    listed = dl.run_download("RH", tmp_path / "listed", build_key="BK", list_file=listing)
    assert listed["entries_selected"] == 1
    assert listed["ok"] == 1


def test_run_download_counts_hash_mismatch(tmp_path, monkeypatch):
    key = PLAIN_KEY
    bad = {"key": key, "hash": "0" * 40, "size": len(PLAIN)}
    install_fake_cdn(monkeypatch, [bad], {key: PLAIN})

    report = dl.run_download("RH", tmp_path, build_key="BK")

    assert report["hash_mismatch"] == 1
    assert report["ok"] == 1  # content still decrypted; mismatch is reported, not fatal


def test_run_download_dry_writes_nothing(tmp_path, monkeypatch):
    files = [entry(PLAIN_KEY, PLAIN)]
    install_fake_cdn(monkeypatch, files, {PLAIN_KEY: PLAIN})

    report = dl.run_download("RH", tmp_path, build_key="BK", dry=True)

    assert report["dry"] is True
    assert report["ok"] == 0
    assert report["entries_selected"] == 1
    assert not (tmp_path / "dec").exists()


def test_run_download_legacy_era_skips_bundle_pass(tmp_path, monkeypatch):
    legacy_cipher = encrypt_legacy(LEGACY_PLAIN, LEGACY_KEY)
    files = [{"key": LEGACY_KEY, "hash": sha1u(legacy_cipher), "size": len(legacy_cipher)}]
    install_fake_cdn(monkeypatch, files, {LEGACY_KEY: legacy_cipher}, era="legacy-json")

    def boom(*a, **k):
        raise AssertionError("bundle_pass must not be fetched for a pre-7.9 manifest")

    monkeypatch.setattr(cdn, "bundle_pass", boom)

    report = dl.run_download("RH", tmp_path, build_key="63ea3a57-0000-0000-0000-000000000000")

    assert report["era"] == "legacy-json"
    assert report["ok"] == 1
    assert report["legacy"] == 1
    assert report["v2"] == 0


def test_download_entry_quotes_spaces(monkeypatch):
    seen = {}

    def fake_get(url, timeout=60):
        seen["url"] = url
        return b"data"

    monkeypatch.setattr(cdn, "http_get", fake_get)
    key = "files/direct-upload/common/world_map list 1"
    cdn.download_entry("https://h/ck/resource/RH", "/PREFIX", {"key": key})

    assert "%20" in seen["url"]
    assert " " not in seen["url"]
    assert seen["url"] == (
        "https://h/ck/resource/RH/files/PREFIX/direct-upload/common/world_map%20list%201"
    )


def test_fetch_manifest_zip_era(monkeypatch):
    meta = {"files": [{"key": "files/x", "hash": "A" * 40, "size": 1}]}
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zz:
        zz.writestr("metadata.json", json.dumps(meta))

    def fake_get(url, timeout=60):
        if url.endswith("/resourceKey.json"):
            return b'"RK"'
        if url.endswith("/metadata.zip"):
            return zbuf.getvalue()
        raise AssertionError(url)

    monkeypatch.setattr(cdn, "http_get", fake_get)
    man = cdn.fetch_manifest("RH", "BK")

    assert man["era"] == "zip"
    assert man["resource_key"] == "RK"
    assert man["prefix"] == "/" + sha1u(b"RKBK")
    assert man["files"] == meta["files"]


def test_fetch_manifest_legacy_json_fallback(monkeypatch):
    meta = {"files": [{"key": "files/y", "hash": "B" * 40, "size": 2}], "delta_files": []}

    def fake_get(url, timeout=60):
        if url.endswith("/resourceKey.json"):
            return b'"RK"'
        if url.endswith("/metadata.zip"):
            raise urllib.error.HTTPError(url, 404, "Not Found", None, None)
        if url.endswith("/metadata.json"):
            return json.dumps(meta).encode()
        raise AssertionError(url)

    monkeypatch.setattr(cdn, "http_get", fake_get)
    man = cdn.fetch_manifest("RH", "BK")

    assert man["era"] == "legacy-json"
    assert man["source"] == "metadata.json"
    assert man["files"] == meta["files"]


def test_cli_download_parser():
    from ck_downloader.cli import build_parser

    args = build_parser().parse_args(["download", "-rh", "RH"])
    assert args.cmd == "download"
    assert args.resource_hash == "RH"
    assert args.out == "cdndownload"
    assert args.dry is False
    assert args.prefix is None


def test_decrypt_entry_accepts_plaintext_text():
    """Unity .manifest / .atlas files are plaintext text, not containers."""
    key = "files/direct-upload/android/item_frame.manifest"
    data = b"ManifestFileVersion: 0\nCRC: 1053089645\nHashes:\n  AssetFileHash:\n"
    pt, kind, scheme = dl.decrypt_entry(data, key, [], MK_DEFAULT, EPOCH_SALT)
    assert (pt, kind, scheme) == (data, "text", "plaintext")


def test_run_download_saves_plaintext_text_with_extension(tmp_path, monkeypatch):
    key = "files/direct-upload/android/item_frame.manifest"
    payload = b"ManifestFileVersion: 0\nCRC: 1\n"
    install_fake_cdn(monkeypatch, [entry(key, payload)], {key: payload})

    report = dl.run_download("RH", tmp_path, build_key="BK")

    assert report["ok"] == 1
    assert report["text"] == 1
    assert (tmp_path / "dec" / "item_frame.manifest").read_bytes() == payload


def test_fetch_manifest_with_prefix_skips_resource_key(monkeypatch):
    calls = []

    def fake_get(url, timeout=60):
        calls.append(url)
        if url.endswith("/metadata.zip"):
            raise urllib.error.HTTPError(url, 404, "Not Found", None, None)
        if url.endswith("/metadata.json"):
            return json.dumps({"files": [{"key": "files/x", "hash": "C" * 40, "size": 3}]}).encode()
        raise AssertionError(url)

    monkeypatch.setattr(cdn, "http_get", fake_get)
    man = cdn.fetch_manifest("RH", None, prefix="/4934B0EB23D6CBF777950EF0B5A3160CF7DACBB3")

    assert man["prefix"] == "/4934B0EB23D6CBF777950EF0B5A3160CF7DACBB3"
    assert man["era"] == "legacy-json"
    assert not any("resourceKey.json" in c for c in calls)

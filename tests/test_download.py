"""Tests for the DevPlay CDN download use case and manifest fetching (no network)."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import urllib.error
import zipfile
from pathlib import Path

import pytest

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
        lambda rh, bk, prefix=None, host=None: {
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


def test_legacy_tries_the_stem_too_for_older_roots():
    """2022–2023 roots key Legacy by the stem (vox_x.bank -> "vox_x"); 7.9 keys by the
    full basename. Real failing entry: common/fmod/vox_ja_cookie0027.bank of 4.14.x."""
    key = "files/direct-upload/common/fmod/vox_ja_cookie0027.bank"
    stem_cipher = encrypt_legacy(LEGACY_PLAIN, "vox_ja_cookie0027")      # keyed WITHOUT extension
    assert dl.decrypt_entry(stem_cipher, key, [], MK_DEFAULT, EPOCH_SALT) == (LEGACY_PLAIN, "riff", "legacy")
    base_cipher = encrypt_legacy(LEGACY_PLAIN, LEGACY_KEY)               # keyed WITH extension (7.9)
    assert dl.decrypt_entry(base_cipher, LEGACY_KEY, [], MK_DEFAULT, EPOCH_SALT) == (LEGACY_PLAIN, "riff", "legacy")


def test_looks_text_counts_characters_not_bytes():
    """A UTF-8 CSV of Korean strings is text: 3 bytes per character sank the old byte ratio.
    (files/ck-id-map/PatchDataIdMap.csv of the 2021 root was the one unclassified file.)"""
    row = "쿠키런킹덤,1723650914\r\nStructure>Deco>Chair,1480665053\r\n"
    body = (row * 400).encode("utf-8")          # > 8192 B: the sample window can cut a character
    assert dl._looks_text(body)
    assert dl.decrypt_entry(body, "files/ck-id-map/PatchDataIdMap.csv", [], MK_DEFAULT, EPOCH_SALT,
                            encrypted=False) == (body, "text", "plaintext")


def test_looks_text_still_rejects_binary():
    assert not dl._looks_text(hashlib.sha512(b"cipher").digest() * 200)
    assert not dl._looks_text(b"\x00\x01\x02\x03")
    assert not dl._looks_text(b"UnityFS\x00\x00\x00\x08")
    assert not dl._looks_text(b"")


def test_tiny_ciphertext_is_decrypted_before_being_called_text():
    """Two encrypted bytes are printable ASCII surprisingly often; decryption gets first say."""
    key = "files/direct-upload/server/Empty.json"
    secret = next(f"s{i}" for i in range(10000)
                  if all(32 <= c < 127 for c in encrypt_v2(b"[]", f"s{i}", key)))
    cipher = encrypt_v2(b"[]", secret, key)
    assert dl._looks_text(cipher)                               # the ambiguity is real
    assert dl.decrypt_entry(cipher, key, [secret], MK_DEFAULT, EPOCH_SALT) == (b"[]", "json", "v2")
    # nothing decrypts it and it still reads as text: stays text (tiny plaintext is not lost)
    assert dl.decrypt_entry(cipher, key, [], MK_DEFAULT, EPOCH_SALT) == (cipher, "text", "plaintext")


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


# ---------------------------------------------------------------- 2021 roots: token-less, not encrypted
# Real bytes of files/protobuf-binaries/LoadingTypes from the 1.1.31 root.
PB_KEY = "files/protobuf-binaries/LoadingTypes"
PB = b"\n\x1f\n\tBattleTip\x12\x12loading_default_14" + b"\x10\x01"


def test_is_protobuf_is_a_strict_walk():
    assert dl._is_protobuf(PB)
    assert dl._is_protobuf(b"\x0a\x02\x10\x01")
    assert not dl._is_protobuf(PB + b"\x00")               # trailing garbage
    assert not dl._is_protobuf(b"\x0a\x7f\x10\x01")        # length runs past the buffer
    assert not dl._is_protobuf(b"")
    assert not dl._is_protobuf(b'{"a": 1}')                # '{' would be a wire type 3 group
    assert not dl._is_protobuf(hashlib.sha512(b"cipher").digest())   # ciphertext-like


def test_decrypt_entry_accepts_plaintext_protobuf():
    """2021 roots store protobuf-binaries unencrypted; there is no magic number."""
    assert dl.decrypt_entry(PB, PB_KEY, [], MK_DEFAULT, EPOCH_SALT, encrypted=False) == (
        PB, "protobuf", "plaintext")


# Real bytes of files/protobuf-binaries/InitialProfiles (1.1.31 root): field 1 = varint.
TINY_PB_KEY = "files/protobuf-binaries/InitialProfiles"
TINY_PB = bytes.fromhex("0a06088ffabe8605")


def test_2021_root_never_runs_legacy_on_plaintext_protobuf():
    """Regression: the Legacy XOR of this 8-byte protobuf parses as protobuf as well,
    so guess-then-decrypt silently produced garbage. The era decides that nothing is
    encrypted; in encrypted eras the behaviour is unchanged (no protobuf there)."""
    assert dl.decrypt_entry(TINY_PB, TINY_PB_KEY, [], MK_DEFAULT, EPOCH_SALT) == (None, None, None)
    assert dl.decrypt_entry(TINY_PB, TINY_PB_KEY, [], MK_DEFAULT, EPOCH_SALT, encrypted=False) == (
        TINY_PB, "protobuf", "plaintext")


def test_encrypted_eras_are_untouched_by_protobuf_support():
    cipher = encrypt_legacy(LEGACY_PLAIN, LEGACY_KEY)
    assert dl.decrypt_entry(cipher, LEGACY_KEY, [], MK_DEFAULT, EPOCH_SALT) == (LEGACY_PLAIN, "riff", "legacy")
    assert dl.decrypt_entry(cipher, LEGACY_KEY, ["wrong"], MK_DEFAULT, EPOCH_SALT) == (
        LEGACY_PLAIN, "riff", "legacy")


def test_run_download_2021_era_saves_protobuf_verbatim_and_skips_decryption(tmp_path, monkeypatch):
    empty_key = "files/protobuf-binaries/ChampionsLeagues"       # a real zero-byte entry

    def boom(*a, **k):
        raise AssertionError("a 2021 root holds no encrypted entry; Legacy must not run")

    monkeypatch.setattr(dl, "decrypt_legacy", boom)
    install_fake_cdn(monkeypatch, [entry(PB_KEY, PB), entry(TINY_PB_KEY, TINY_PB), entry(empty_key, b"")],
                     {PB_KEY: PB, TINY_PB_KEY: TINY_PB, empty_key: b""}, era="2021")

    report = dl.run_download("RH", tmp_path, build_key="BK")

    assert (report["era"], report["ok"], report["failed"], report["protobuf"]) == ("2021", 3, 0, 2)
    assert (report["plaintext"], report["v2"], report["legacy"]) == (3, 0, 0)
    assert (tmp_path / "dec" / "protobuf" / "LoadingTypes.bin").read_bytes() == PB
    assert (tmp_path / "dec" / "protobuf" / "InitialProfiles.bin").read_bytes() == TINY_PB
    assert (tmp_path / "dec" / "ChampionsLeagues").read_bytes() == b""


def test_fetch_manifest_2021_tokenless_root(monkeypatch):
    """2021 layout: resourceKey and the list sit under index/; no BuildKey, no file token."""
    files = [{"name": "LoadingTypes", "key": PB_KEY, "hash": "D" * 40, "size": len(PB)}]

    def fake_get(url, timeout=60):
        if url.endswith("/index/resourceKey.json"):
            return b'"RK21"'
        if url.endswith("/index/metadata.json"):
            return json.dumps(files).encode()
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

    monkeypatch.setattr(cdn, "http_get", fake_get)
    assert cdn.resource_key("RH") == "RK21"

    man = cdn.fetch_manifest("RH", "BK")      # no --prefix: both 7.x shapes 404, then the 2021 one

    assert (man["era"], man["source"]) == ("2021", "metadata.json")
    assert (man["prefix"], man["resource_key"], man["files"]) == ("", "RK21", files)

    explicit = cdn.fetch_manifest("RH", None, prefix="")         # `--prefix ""` is the same root
    assert (explicit["era"], explicit["prefix"]) == ("2021", "")
    assert cdn.fetch_manifest("RH", None)["era"] == "2021"        # build_key=None falls back, no crash


def test_fetch_manifest_2021_fallback_only_on_404(monkeypatch):
    """A broken server must surface its error, not be mistaken for a 2021 root."""

    def fake_get(url, timeout=60):
        if url.endswith("/resourceKey.json"):
            return b'"RK"'
        if url.endswith("/metadata.zip"):
            raise urllib.error.HTTPError(url, 404, "Not Found", None, None)
        if url.endswith("/metadata.json"):
            raise urllib.error.HTTPError(url, 503, "Boom", None, None)
        raise AssertionError(url)

    monkeypatch.setattr(cdn, "http_get", fake_get)
    with pytest.raises(urllib.error.HTTPError) as ei:
        cdn.fetch_manifest("RH", "BK")
    assert ei.value.code == 503


# ---------------------------------------------------------------- CDN host override (staging-only roots)
# Pre-launch roots found in the QA registry may exist only on static-stg.devscdn.com;
# 0.2.1 / 0.2.2 / 1.0.2 return 404 on the production host (2026-12-06).
def test_fetch_manifest_honours_cdn_host(monkeypatch):
    calls = []

    def fake_get(url, timeout=60):
        calls.append(url)
        if url.endswith("/index/resourceKey.json"):
            return b'"RK"'
        raise urllib.error.HTTPError(url, 404, "Not Found", None, None)

    monkeypatch.setattr(cdn, "http_get", fake_get)
    with pytest.raises(urllib.error.HTTPError):
        cdn.fetch_manifest("RH", "BK", host="static-stg.devscdn.com")
    assert calls and all(u.startswith("https://static-stg.devscdn.com/ck/resource/RH") for u in calls)


def test_run_download_passes_the_cdn_host(tmp_path, monkeypatch):
    seen = {}

    def fake_manifest(rh, bk, prefix=None, host=None):
        seen["host"] = host
        return {"srv": f"https://{host}/ck/resource/{rh}", "prefix": "", "resource_key": "RK",
                "files": [entry(PLAIN_KEY, PLAIN)], "era": "2021", "source": "metadata.json"}

    monkeypatch.setattr(cdn, "fetch_manifest", fake_manifest)
    monkeypatch.setattr(cdn, "download_entry", lambda srv, prefix, e: PLAIN)
    dl.run_download("RH", tmp_path, cdn_host="static-stg.devscdn.com")
    assert seen["host"] == "static-stg.devscdn.com"


def test_run_download_resume_and_force(tmp_path, monkeypatch):
    a, b = "files/direct-upload/android/a", "files/direct-upload/android/b"
    files = [entry(a, PLAIN), entry(b, PLAIN)]
    calls = []

    def fake_dl(srv, prefix, e):
        calls.append(e["key"])
        return PLAIN

    install_fake_cdn(monkeypatch, files, {a: PLAIN, b: PLAIN})
    monkeypatch.setattr(cdn, "download_entry", fake_dl)

    r1 = dl.run_download("RH", tmp_path, build_key="BK", jobs=2)
    assert (r1["ok"], r1["skipped"], len(calls)) == (2, 0, 2)

    calls.clear()
    r2 = dl.run_download("RH", tmp_path, build_key="BK", jobs=2)
    assert (r2["ok"], r2["skipped"], len(calls)) == (0, 2, 0)

    # Deleting one output forces only that entry to re-download on resume.
    (tmp_path / "dec" / "b").unlink()
    calls.clear()
    r3 = dl.run_download("RH", tmp_path, build_key="BK", jobs=2)
    assert (r3["ok"], r3["skipped"], calls) == (1, 1, [b])

    # force=True ignores checkpoint and re-downloads all.
    calls.clear()
    r4 = dl.run_download("RH", tmp_path, build_key="BK", jobs=2, force=True)
    assert (r4["ok"], r4["skipped"], len(calls)) == (2, 0, 2)


def test_run_download_records_http_failure_and_continues(tmp_path, monkeypatch):
    from ck_downloader.cli import main as cli_main

    a, b = "files/direct-upload/android/good", "files/direct-upload/android/broken"
    files = [entry(a, PLAIN), entry(b, PLAIN)]
    install_fake_cdn(monkeypatch, files, {a: PLAIN, b: PLAIN})

    def flaky_dl(srv, prefix, e):
        if e["key"] == b:
            raise urllib.error.HTTPError("https://cdn.example/x", 500, "Server Error", None, None)
        return PLAIN

    monkeypatch.setattr(cdn, "download_entry", flaky_dl)
    rc = cli_main(["download", "-rh", "RH", "-bk", "BK", "--out", str(tmp_path), "--jobs", "2"])
    assert rc == 1
    rep = json.loads((tmp_path / "report.json").read_text())
    assert (rep["ok"], rep["failed"]) == (1, 1)
    assert (tmp_path / "failures.json").exists()
    assert (tmp_path / "dec" / "good").read_bytes() == PLAIN


def test_http_get_retries_transient_503(monkeypatch):
    import requests

    attempts = [0]

    class Resp:
        def __init__(self, code, content=b""):
            self.status_code = code
            self.content = content
            self.reason = "Err" if code >= 400 else "OK"
            self.headers = {}

    def fake_get(self, url, timeout=60):
        attempts[0] += 1
        if attempts[0] < 3:
            return Resp(503)
        return Resp(200, b"ok-bytes")

    monkeypatch.setattr(requests.Session, "get", fake_get)
    monkeypatch.setattr(cdn.time, "sleep", lambda _: None)
    with cdn.download_session(jobs=2, retries=3):
        got = cdn.http_get("https://cdn.example/test")
    assert got == b"ok-bytes"
    assert attempts[0] == 3


def test_run_download_with_extract_end_to_end(tmp_path, monkeypatch):
    key = "files/direct-upload/server/cfg.json"
    install_fake_cdn(monkeypatch, [entry(key, b'{"hello":1}')], {key: b'{"hello":1}'})
    rep = dl.run_download("RH", tmp_path, build_key="BK", extract=True, extract_jobs=1, layout="bundle")
    assert rep["ok"] == 1
    assert rep["extract"]["json"] == 1
    assert (tmp_path / "extracted" / "assets" / "_server" / "cfg.json").read_bytes() == b'{"hello":1}'


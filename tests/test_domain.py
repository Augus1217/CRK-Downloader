"""Unit tests for the pure CRK domain layer (no I/O)."""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ck_downloader.domain import eras, formats  # noqa: E402
from ck_downloader.domain.models import CatalogEntry, ResolvedTarget, ZipEntry  # noqa: E402


def test_era_predicates():
    assert eras.is_encrypted_era("zip") is True
    assert eras.is_encrypted_era("legacy-json") is True
    assert eras.is_encrypted_era("2021") is False
    assert eras.uses_bundle_pass("zip") is True
    assert eras.uses_bundle_pass("legacy-json") is False
    assert eras.uses_bundle_pass("2021") is False


def test_zip_password_candidates():
    assert eras.zip_password_candidates() == (eras.CLASSIC_ZIP_PASSWORD, eras.ZIP_PASSWORD)
    assert eras.zip_password_candidates(classic_first=False) == (eras.ZIP_PASSWORD, eras.CLASSIC_ZIP_PASSWORD)
    preferred = b"preferred"
    got = eras.zip_password_candidates(preferred=preferred)
    assert got[0] == preferred and len(got) == 3
    assert eras.zip_password_candidates(preferred=eras.ZIP_PASSWORD) == (eras.ZIP_PASSWORD, eras.CLASSIC_ZIP_PASSWORD)


def test_patchset_zip_password():
    expected = hashlib.sha1((eras.DEFAULT_RESOURCE_KEY_711 + eras.ZIP_PW_SALT).encode()).hexdigest().upper().encode()
    assert eras.patchset_zip_password() == expected
    assert eras.patchset_zip_password("other-key") != expected


def test_platform_of_version():
    assert eras.platform_of_version("7.11.201") == "ios"
    assert eras.platform_of_version("7.11.202") == "android"
    assert eras.platform_of_version("1.1.31") == "ios"


def test_gpart_and_uuid():
    assert eras.gpart_of("files/direct-upload/android/bundle_pass.zson") == "bundle_pass"
    assert eras.gpart_of("a/b/Master.assets.bank") == "Master.assets"
    assert eras.is_uuid36(b"bda24e6c-a05c-4687-b82e-39d886b5d3fa")
    assert not eras.is_uuid36(b"BDA24E6C-A05C-4687-B82E-39D886B5D3FA")
    assert not eras.is_uuid36(b"not-a-uuid")


def test_split_zeml_name():
    assert eras.split_zeml_name("de_cookietalk_1073961114") == ("de", "cookietalk", "1073961114")
    assert eras.split_zeml_name("zh-Hant_cutscene_42") == ("zh-Hant", "cutscene", "42")
    assert eras.split_zeml_name("en_strings") == ("en", "strings", "")


def test_sniff_and_text_and_protobuf():
    assert formats.sniff_container(b"UnityFS\x00abc") == "unityfs"
    assert formats.sniff_container(b"PK\x03\x04abc") == "zip"
    assert formats.sniff_container(b'{"a":1}') == "json"
    assert formats.sniff_container(b"[]") == "json"
    assert formats.sniff_container(b"\x00\x01") is None
    assert formats.looks_like_text(b"hello world\n" * 50)
    assert not formats.looks_like_text(b"\x00\x01\x02\x03")
    assert formats.is_protobuf_wire(b"\x0a\x02\x10\x01")
    assert not formats.is_protobuf_wire(b'{"a":1}')
    assert not formats.is_protobuf_wire(b"")


def test_unique_name_and_dec_filename():
    used: set[str] = set()
    assert formats.unique_name("a.png", used) == "a.png"
    assert formats.unique_name("a.png", used) == "a~2.png"
    assert formats.unique_name("a.png", used) == "a~3.png"
    used2: set[str] = set()
    assert formats.dec_filename("files/x/bundle", "unityfs", used2) == "bundle.bundle"
    assert formats.dec_filename("files/x/assetbundle_index.zeson", "zip", used2) == "assetbundle_index.zeson"
    assert formats.dec_filename("files/x/cfg", "json", used2) == "cfg.json"
    assert formats.dec_filename("files/x/msg", "protobuf", used2) == "msg.bin"


def test_safe_name():
    assert formats.safe_name("a/b:c*d") == "a_b_c_d"
    assert formats.safe_name("") == "unnamed"


def test_domain_models_roundtrip():
    e = CatalogEntry(version="1.1.31", resource_hash="b8K2pap1iKrlRREb", era="2021", aliases=("2021",))
    d = e.to_dict()
    assert d["aliases"] == ["2021"] and d["version"] == "1.1.31"
    t = ResolvedTarget(resource_hash="RH")
    assert t.to_dict()["cdn_host"] == "static.devscdn.com"
    z = ZipEntry(b"x", b"data", 1, True, 0)
    assert z.name == b"x" and z.crc_ok is True

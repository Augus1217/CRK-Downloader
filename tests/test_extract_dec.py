"""Regression probe for the extract-dec extractor.

Builds tiny synthetic containers in a tmp dir and asserts each extractor path
produces a real, decodable file — no network, no game data needed.
"""
import json
import struct
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ck_downloader.application import extract_dec  # noqa: E402


def test_safe_name():
    assert extract_dec.safe("a/b:c*d") == "a_b_c_d"
    assert extract_dec.safe("") == "unnamed"
    assert extract_dec.safe("x" * 300).__len__() == 110


def test_handle_plain_json(tmp_path):
    dec = tmp_path / "dec"
    dec.mkdir()
    (dec / "cfg.json").write_text('{"a": 1}', encoding="utf-8")
    out = tmp_path / "out"
    name, stats, errs = extract_dec.handle((str(dec / "cfg.json"), str(out), {}))
    assert stats["json"] == 1, (name, stats, errs)
    assert (out / "json" / "cfg.json.json").exists()


def test_handle_zip_container(tmp_path):
    dec = tmp_path / "dec"
    dec.mkdir()
    src = dec / "sample.zeson"
    with zipfile.ZipFile(src, "w") as z:
        z.writestr("inner.json", b'{"k": "v"}')
    out = tmp_path / "out"
    _name, stats, errs = extract_dec.handle((str(src), str(out), {}))
    assert stats["zip_ok"] == 1, (stats, errs)
    assert (out / "zip" / "sample" / "inner.json").read_bytes() == b'{"k": "v"}'


def test_handle_unknown_container(tmp_path):
    dec = tmp_path / "dec"
    dec.mkdir()
    src = dec / "weird.bin"
    src.write_bytes(b"\xde\xad\xbe\xef" + b"\x00" * 64)
    _name, stats, _errs = extract_dec.handle((str(src), str(tmp_path / "out"), {}))
    assert stats["unknown"] == 1


def test_handle_never_raises(tmp_path):
    """A file declared UnityFS but garbage must be counted, not crash."""
    dec = tmp_path / "dec"
    dec.mkdir()
    src = dec / "broken.bundle"
    src.write_bytes(b"UnityFS\x00" + b"junk" * 10)
    _name, stats, _errs = extract_dec.handle((str(src), str(tmp_path / "out"), {}))
    assert stats.get("ufs_load_fail", 0) + stats.get("hard_fail", 0) >= 1


# ---------------------------------------------------------------- layout=bundle
def test_cat_dir_type_layout():
    assert extract_dec._cat_dir(Path("/o"), "type", "images", "b1") == Path("/o/images/b1")


def test_cat_dir_bundle_layout():
    assert extract_dec._cat_dir(Path("/o"), "bundle", "images", "b1") == Path("/o/assets/b1")


def test_cat_dir_bundle_strips_bad_chars():
    got = extract_dec._cat_dir(Path("/o"), "bundle", "images", "a/b:c")
    assert got == Path("/o/assets/a_b_c")


def test_claim_type_layout_allows_overwrite():
    assert extract_dec._claim(Path("/d"), "x.png", None) == Path("/d/x.png")


def test_claim_bundle_layout_never_collides():
    used = set()
    a = extract_dec._claim(Path("/d"), "x.png", used)
    b = extract_dec._claim(Path("/d"), "x.png", used)
    c = extract_dec._claim(Path("/d"), "x.png", used)
    assert a.name == "x.png"
    assert b.name == "x~2.png"
    assert c.name == "x~3.png"
    assert len(used) == 3


def test_claim_case_insensitive_collision():
    """SMB is case-insensitive: A.png and a.png are the same file on disk."""
    used = set()
    a = extract_dec._claim(Path("/d"), "A.png", used)
    b = extract_dec._claim(Path("/d"), "a.png", used)
    assert a.name == "A.png" and b.name == "a~2.png"


def test_zip_parts_keeps_subdirs():
    assert extract_dec._zip_parts("protobuf-binaries/BattleGroups") == ["protobuf-binaries", "BattleGroups"]


def test_zip_parts_blocks_traversal():
    assert extract_dec._zip_parts("../../etc/passwd") == ["etc", "passwd"]


def test_zip_parts_empty():
    assert extract_dec._zip_parts("") == ["unnamed"]


def test_handle_zip_bundle_layout_creates_real_subdir(tmp_path):
    dec = tmp_path / "dec"
    dec.mkdir()
    src = dec / "sample.zeson"
    with zipfile.ZipFile(src, "w") as z:
        z.writestr("protobuf-binaries/BattleGroups.bin", b"\x01\x02")
    out = tmp_path / "out"
    _name, stats, errs = extract_dec.handle(
        (str(src), str(out), {"layout": "bundle"}))
    assert stats["zip_entry"] == 1, (stats, errs)
    got = out / "assets" / "sample" / "protobuf-binaries" / "BattleGroups.bin"
    assert got.read_bytes() == b"\x01\x02"


def test_handle_zip_type_layout_keeps_double_underscore(tmp_path):
    dec = tmp_path / "dec"
    dec.mkdir()
    src = dec / "sample.zeson"
    with zipfile.ZipFile(src, "w") as z:
        z.writestr("protobuf-binaries/BattleGroups.bin", b"\x01\x02")
    out = tmp_path / "out"
    extract_dec.handle((str(src), str(out), {}))
    got = out / "zip" / "sample" / "protobuf-binaries__BattleGroups.bin"
    assert got.exists()


def test_handle_json_bundle_layout(tmp_path):
    dec = tmp_path / "dec"
    dec.mkdir()
    (dec / "cfg.json").write_text('{"a": 1}', encoding="utf-8")
    out = tmp_path / "out"
    _n, stats, _e = extract_dec.handle((str(dec / "cfg.json"), str(out), {"layout": "bundle"}))
    assert stats["json"] == 1
    assert (out / "assets" / "_server" / "cfg.json.json").exists()


def test_layout_flag_changes_logdir(tmp_path):
    """--layout must get its own checkpoint so the two passes never mix."""
    dec = tmp_path / "dec"
    dec.mkdir()
    out = tmp_path / "out"
    assert extract_dec.run_extract_dec([str(dec), str(out), "--layout", "bundle"]) == 0
    assert (out / "_log_bundle").is_dir()
    assert not (out / "_log").exists()

    assert extract_dec.run_extract_dec([str(dec), str(out)]) == 0
    assert (out / "_log").is_dir()

    assert extract_dec.run_extract_dec([str(dec), str(out), "--only-mono", "--layout", "bundle"]) == 0
    assert (out / "_log_mono_bundle").is_dir()


def test_layout_bundle_does_not_touch_type_tree(tmp_path):
    """The bundle pass must not write into images/ sprites/ etc."""
    dec = tmp_path / "dec"
    dec.mkdir()
    with zipfile.ZipFile(dec / "c.zeson", "w") as z:
        z.writestr("a/b.txt", b"x")
    out = tmp_path / "out"
    extract_dec.handle((str(dec / "c.zeson"), str(out), {"layout": "bundle"}))
    for cat in ("zip", "images", "sprites", "audio", "mono", "text"):
        assert not (out / cat).exists(), cat
    assert (out / "assets" / "c").exists()


def test_rebuild_fsb5_tolerant_exists():
    """Tolerant Vorbis fallback must be importable (no native crash)."""
    pytest.importorskip("fsb5")  # optional dependency; the fallback needs it
    from ck_downloader.application.extract_dec import rebuild_fsb5_tolerant
    assert callable(rebuild_fsb5_tolerant)
    # non-Vorbis sample should raise cleanly, not crash
    class FakeSample:
        metadata = {}
    try:
        rebuild_fsb5_tolerant(FakeSample())
    except ValueError as e:
        assert "VORBISDATA" in str(e)
    else:
        raise AssertionError("expected ValueError for non-Vorbis sample")


def test_null_texture_sprite_is_not_an_error():
    """A Sprite with path_id==0 texture PPtr is a data-less UI Sprite.

    UnityPy raises FileNotFoundError on .image for these; extract-dec must
    count them as sprite_null (not obj_err) and never emit an error line.
    """
    class FakeTex:
        path_id = 0
    class FakeRD:
        texture = FakeTex()
    class FakeSprite:
        m_Name = 'empty_ui_sprite'
        m_RD = FakeRD()
        path_id = 7
        @property
        def image(self):
            raise FileNotFoundError('File cab-xxx not found')
    class FakeObj:
        type = type('T', (), {'name': 'Sprite'})()
        path_id = 7
        def read(self): return FakeSprite()
    class SerializedFile:
        objects = {7: FakeObj()}
    class FakeBF:
        files = {'CAB-x': SerializedFile()}
    class FakeEnv:
        files = {'bundle': FakeBF()}

    import sys, types
    fake_unitypy = types.ModuleType('UnityPy')
    fake_unitypy.load = lambda raw: FakeEnv()
    orig = sys.modules.get('UnityPy')
    sys.modules['UnityPy'] = fake_unitypy
    try:
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'x.bundle'
            p.write_bytes(b'UnityFS\x00')
            stats, errs = __import__('collections').Counter(), []
            extract_dec.extract_unityfs(p, Path(td), 'x',
                dict(images=False, sprites=True, text=False, meshes=False,
                     video=False, audio=False), stats, errs)
            assert stats['sprite_null'] == 1, stats
            assert stats['obj_err'] == 0, stats
            assert errs == [], errs
    finally:
        if orig is None: del sys.modules['UnityPy']
        else: sys.modules['UnityPy'] = orig

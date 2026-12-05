"""Regression probe for the v2 localization string-table parser.

Builds a synthetic v2 table (same header/deflate layout as the game's base
language tables) and asserts the key inventory round-trips. v1 path is also
covered to guard against regressions.
"""
import struct
import sys
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ck_downloader.infrastructure.zeml import parse_string_table, parse_string_table_v2  # noqa: E402


def build_v2(keys, value_ids, value_blob=b"hello world", key_offsets=(0, 1, 2)):
    keys_blob = b"\x00".join(k.encode() for k in keys) + b"\x00"
    ids_blob = struct.pack("<%dI" % len(value_ids), *value_ids)
    off_blob = struct.pack("<%dI" % len(key_offsets), *key_offsets)
    comp = lambda b: zlib.compressobj(9, zlib.DEFLATED, -15)
    def raw_deflate(b):
        c = comp(b); return c.compress(b) + c.flush()
    sk, si, so = raw_deflate(keys_blob), raw_deflate(ids_blob), raw_deflate(off_blob)
    H = [len(keys), 2, 2, 0, len(value_blob), len(sk), len(si), len(so), 4096]
    return (struct.pack("<II", 2, 0) + b"".join(struct.pack("<I", h) for h in H)
            + value_blob + sk + si + so)


def test_v2_parse_keys():
    keys = ["UIStringList.Text.A", "CharacterList.Name.1234", "SkillDescription.Cookie0022"]
    data = build_v2(keys, [0, 1, 2], key_offsets=(0, 10, 20))
    v = parse_string_table_v2(data)
    assert v["version"] == 2
    assert v["keys"] == keys
    assert v["value_ids"] == [0, 1, 2]
    assert v["value_blob"] == b"hello world"
    assert v["header"][0] == 3


def test_v2_parse_via_compat_entrypoint():
    keys = ["A.B.C", "D.E.F"]
    data = build_v2(keys, [0, 1])
    got = parse_string_table(data)
    assert list(got.keys()) == keys
    assert all(v == "" for v in got.values())  # values still pending stage 3


def test_v2_rejects_non_v2():
    assert parse_string_table_v2(b"\x01\x00\x00\x00") == {}
    assert parse_string_table_v2(b"short") == {}


def test_v1_still_works():
    # [ver=1][count=2][klen][key][vlen][val] ...
    def uleb(n):
        out = bytearray()
        while True:
            b = n & 0x7f; n >>= 7
            if n: out.append(b | 0x80)
            else: out.append(b); break
        return bytes(out)
    payload = b""
    for k, v in [("a", "1"), ("b", "2")]:
        payload += uleb(len(k)) + k.encode() + uleb(len(v)) + v.encode()
    data = struct.pack("<II", 1, 2) + payload
    assert parse_string_table(data) == {"a": "1", "b": "2"}


def test_v2_full_decode_with_preset_dictionary():
    """Real v2 table: 194,473 keys -> real values via zlib+dict value chunks.

    Uses the saved raw_en_strings.xml if present (integration probe), else
    builds a minimal synthetic table with an FDICT zlib stream.
    """
    import struct, zlib
    from ck_downloader.infrastructure.zeml import parse_string_table, parse_string_table_v2
    probe = Path('/home/augus/.zcode/workspace/default/probe/raw_en_strings.xml')
    if probe.exists():
        v = parse_string_table_v2(probe.read_bytes())
        assert len(v['keys']) == 194473
        assert len(v.get('values', [])) == 99537
        assert v['encoding'] == 'utf-8'
        tbl = parse_string_table(probe.read_bytes())
        assert tbl['RewardMail.MailHeadKr.1143521330'].startswith('Compensation for Decor')
    else:
        # synthetic: dictionary + one FDICT zlib chunk holding 2 values
        keys = ['A.B', 'C.D']
        vids = [0, 1]
        dictionary = b'hello world'
        # values blob = b'First\x00Second' ; offsets [0,6,12]
        vals = b'FirstSecond'
        offs = [0, 5, 11]
        dz = zlib.compressobj(9, zlib.DEFLATED, 15, 8, 0, zdict=dictionary)
        chunk = dz.compress(vals) + dz.flush()
        # assemble minimal table
        keys_blob = b'\x00'.join(k.encode() for k in keys) + b'\x00'
        def raw(b):
            c = zlib.compressobj(9, zlib.DEFLATED, -15); return c.compress(b) + c.flush()
        sk, si, so = raw(keys_blob), raw(struct.pack('<2I', *vids)), raw(struct.pack('<3I', *offs))
        H = [2, 2, 1, len(vals), len(dictionary), len(sk), len(si), len(so), 4096]
        data = (struct.pack('<II', 2, 0) + struct.pack('<9I', *H) + dictionary
                + sk + si + so + struct.pack('<2I', 0, len(vals))
                + struct.pack('<2I', 0, len(chunk)) + chunk)
        v = parse_string_table_v2(data)
        assert v['values'] == ['First', 'Second']

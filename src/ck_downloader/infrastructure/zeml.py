"""Localization (.zeml) binary string-table parser.

v1 table (cookietalk/cutscene splits):
    [version u32 LE][count u32 LE]
    then count x [klen ULEB128][key utf8][vlen ULEB128][value utf8]

v2 table (base language tables: en/ja/ko/zh-Hant):
    [version=2 u32][count u32][9 x u32 header H]
    [value blob: H[4] bytes]
    [raw-deflate stream 1: keys, H[5] compressed bytes]
    [raw-deflate stream 2: value IDs, H[6] compressed bytes]
    [raw-deflate stream 3: key offsets, H[7] compressed bytes]
    ... optional trailing value chunks (zstd frames) ...
    H[0] = key count, H[1] = unique value count, H[8] = 4096 block size

File naming: <lang>_<category>_<id>.zeml  (e.g. de_cookietalk_1073961114)
"""
from __future__ import annotations

import struct
import zlib


def _read_u32_table(data: bytes, pos: int) -> tuple[list[int], int]:
    """Read a monotonic u32 table (stops on first decrease / out-of-range)."""
    vals = []
    n = len(data)
    while pos + 4 <= n:
        v = struct.unpack_from("<I", data, pos)[0]
        if vals and v < vals[-1]:
            break
        vals.append(v)
        pos += 4
    return vals, pos


def _uleb128(data: bytes, p: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        b = data[p]
        p += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, p
        shift += 7
        if shift > 28:
            raise ValueError("uleb128 too long")


def parse_string_table_v2(data: bytes) -> dict:
    """Parse a v2 base localization table into its components.

    Returns {} when the data is not a v2 table. On success:
      {
        "version": 2,
        "keys": list[str],          # H[0] keys, plain text
        "value_ids": list[int],     # H[0] unique-value indices (parallel to keys)
        "key_offsets": list[int],   # H[1]+1 key-group boundaries
        "value_blob": bytes,        # H[4] bytes (dictionary/suffix table)
        "header": list[int],        # the 9 u32 header values H
        "value_chunks": list[bytes] | None,  # zstd value frames if present
      }
    Value strings themselves require decoding the zstd chunks (not yet done).
    """
    if len(data) < 44:
        return {}
    version, count = struct.unpack("<II", data[:8])
    if version != 2:
        return {}
    H = [struct.unpack_from("<I", data, 8 + i * 4)[0] for i in range(9)]
    nkeys, nuniq, blob_len = H[0], H[1], H[4]
    if not (0 < nkeys < 1000000 and 0 <= blob_len < 10_000_000):
        return {}
    blob_start = 44
    streams = []
    p = blob_start + blob_len
    for comp in H[5:8]:  # 3 raw-deflate streams
        if comp <= 0 or p + comp > len(data):
            return {}
        try:
            streams.append(zlib.decompress(data[p : p + comp], -15))
        except zlib.error:
            return {}
        p += comp
    keys_blob, ids_blob, off_blob = streams
    keys = [k.decode("utf-8", "replace") for k in keys_blob.split(b"\x00") if k]
    n = len(ids_blob) // 4
    value_ids = list(struct.unpack_from("<%dI" % n, ids_blob, 0)) if n else []
    m = len(off_blob) // 4
    key_offsets = list(struct.unpack_from("<%dI" % m, off_blob, 0)) if m else []
    result = {
        "version": 2,
        "keys": keys,
        "value_ids": value_ids,
        "key_offsets": key_offsets,
        "value_blob": data[blob_start : blob_start + blob_len],
        "header": H,
        "value_chunks": None,
    }
    # Value region: two monotonic u32 tables (cumulative decompressed sizes /
    # compressed offsets) followed by H[2] zlib streams with a preset dictionary.
    # The 32KB blob at [44] is the zlib dictionary (its adler32 == stream DICTID).
    if p < len(data):
        nchunks = H[2]
        # Fixed counts: monotonic probing would over-read because the zlib
        # header bytes after t2 can decode as a larger u32.
        n = nchunks + 1
        if p + 2 * n * 4 <= len(data):
            t1 = list(struct.unpack_from("<%dI" % n, data, p)); after = p + n * 4
            t2 = list(struct.unpack_from("<%dI" % n, data, after)); after2 = after + n * 4
            dictionary = data[blob_start : blob_start + blob_len]
            chunks = []
            ok = True
            for i in range(nchunks):
                s, e = after2 + t2[i], after2 + t2[i + 1]
                if not (0 <= s < e <= len(data)):
                    ok = False; break
                try:
                    dz = zlib.decompressobj(15, zdict=dictionary)
                    out = dz.decompress(data[s:e]) + dz.flush()
                except zlib.error:
                    ok = False; break
                if len(out) != t1[i + 1] - t1[i]:
                    ok = False; break
                chunks.append(out)
            if ok and chunks:
                value_blob = b"".join(chunks)
                # Detect encoding: CJK locales are UTF-16LE (many NUL bytes).
                sample = value_blob[:4096]
                enc = "utf-16-le" if sample.count(0) / max(1, len(sample)) > 0.08 else "utf-8"
                result["value_blob"] = value_blob
                result["value_chunks"] = chunks
                result["encoding"] = enc
                result["values"] = [
                    value_blob[key_offsets[i]:key_offsets[i + 1]].decode(enc, "replace")
                    if i + 1 < len(key_offsets) else ""
                    for i in range(H[1])
                ]
    return result


def parse_string_table(data: bytes) -> dict[str, str]:
    if len(data) < 8:
        return {}
    version, count = struct.unpack("<II", data[:8])
    if version == 2:
        v2 = parse_string_table_v2(data)
        if v2:
            values = v2.get("values")
            if values:
                return {k: values[vid] if 0 <= vid < len(values) else ""
                        for k, vid in zip(v2["keys"], v2["value_ids"])}
            return {k: "" for k in v2["keys"]}
        return {}
    if version != 1 or count > 1000000:
        return {}
    out: dict[str, str] = {}
    p = 8
    n = len(data)
    try:
        for _ in range(count):
            if p + 2 > n:
                break
            klen, p = _uleb128(data, p)
            key = data[p : p + klen]
            p += klen
            vlen, p = _uleb128(data, p)
            val = data[p : p + vlen]
            p += vlen
            out[key.decode("utf-8", "replace")] = val.decode("utf-8", "replace")
    except IndexError:
        pass
    return out


def split_zeml_name(gpart: str) -> tuple[str, str, str]:
    """de_cookietalk_1073961114 -> (lang='de', category='cookietalk', id='1073961114')
    zh-Hant_cookietalk_x    -> (lang='zh-Hant', ...)
    """
    parts = gpart.split("_", 2)
    if len(parts) >= 3 and (len(parts[0]) == 2 or parts[0] in ("zh-Hant", "zh-Hans", "pt-BR", "es-419")):
        return parts[0], parts[1], parts[2]
    if len(parts) == 2:
        return parts[0], parts[1], ""
    return "", gpart, ""

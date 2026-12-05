#!/usr/bin/env python3
"""Build cookieNNNN -> English character name map from CRK game data.

Sources:
  1. CharacterLists protobuf (PatchBinarySetClient): CharacterList.ResourceName
     (field 12) = 'cookieNNNN', CharacterList.CharId (field 1) = DB ID.
  2. Localization v2 table (en/strings.xml): CharacterList.Name.<DB_ID> -> name.

Usage:
  python3 build_cookie_name_map.py <characterlists.bin> <en_strings.xml> [--out map.json]
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ck_downloader.infrastructure.zeml import parse_string_table  # noqa: E402


def _varint(data: bytes, p: int) -> tuple[int, int]:
    result = shift = 0
    while p < len(data):
        b = data[p]; p += 1
        result |= (b & 0x7f) << shift
        if not b & 0x80:
            return result, p
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")
    raise ValueError("truncated varint")


def parse_characterlists(data: bytes) -> list[dict]:
    """Parse `repeated CharacterList data` (field 1 = length-delimited)."""
    out = []
    p = 0
    n = len(data)
    while p < n:
        tag, p = _varint(data, p)
        field, wire = tag >> 3, tag & 7
        if field != 1 or wire != 2:
            break
        ln, p = _varint(data, p)
        sub = data[p:p + ln]; p += ln
        rec = {}
        q = 0
        while q < len(sub):
            t, q = _varint(sub, q)
            f, w = t >> 3, t & 7
            if w == 0:
                v, q = _varint(sub, q); rec[f] = v
            elif w == 2:
                l, q = _varint(sub, q)
                rec[f] = sub[q:q + l].decode("utf-8", "replace"); q += l
            elif w == 5:
                q += 4
            elif w == 1:
                q += 8
            else:
                break
        out.append(rec)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("characterlists")
    ap.add_argument("en_strings")
    ap.add_argument("--out", default="cookie_id_to_name.json")
    a = ap.parse_args()
    recs = parse_characterlists(Path(a.characterlists).read_bytes())
    tbl = parse_string_table(Path(a.en_strings).read_bytes())
    names = {int(k.rsplit(".", 1)[1]): v for k, v in tbl.items()
             if k.startswith("CharacterList.Name.")}
    mapping: dict[str, str] = {}
    rec_for: dict[str, dict] = {}
    for r in recs:
        res = r.get(12)
        cid = r.get(1)
        if not isinstance(res, str) or not isinstance(cid, int):
            continue
        if not (res.startswith("cookie") and res[6:].isdigit()):
            continue
        name = names.get(cid)
        if not name:
            continue
        # Multiple records share a ResourceName (skins, decoys). Prefer the
        # playable cookie (charType==1) with the largest DB ID / cleanest name.
        # Prefer the canonical playable cookie: charType==1, not a summon/
        # decoy/substitute, and the name ending in "Cookie" (or a known
        # single-name hero like GingerBrave). Larger DB ID wins ties.
        def quality(rec, nm):
            ctype = rec.get(8, 0)
            bad = any(x in nm for x in ("Decoy", "Tiger", "Bunny", "Island", "Servant", "Soul"))
            return (1 if ctype == 1 and not bad else 0,
                    1 if nm.endswith("Cookie") else 0,
                    rec.get(1, 0))
        prev_rec = rec_for.get(res)
        if prev_rec is None or quality(r, name) > quality(prev_rec, mapping[res]):
            mapping[res] = name
            rec_for[res] = r
    Path(a.out).write_text(json.dumps(mapping, ensure_ascii=False, indent=1))
    print(f"wrote {a.out}: {len(mapping)} cookie IDs")
    return 0


if __name__ == "__main__":
    sys.exit(main())

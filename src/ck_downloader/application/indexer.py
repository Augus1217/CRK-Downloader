"""Index/search use case — works on XAPK/APKM/APK extractions AND CDN downloads.

Indexes:
  1. bundle catalog   : assetbundle_index.json (bundles, files, labels, deps)
  2. asset linker     : assetlinker_index.json (GUID -> asset name)
  3. localization     : .zeml / strings.xml / decoded strings.xml.json tables
  4. cookies          : cookieNNNN -> display names (from CharacterLists + localization)
  5. asset names      : optional UnityFS object name pass (--with-names)
"""
from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path

from ..infrastructure import xapk
from ..infrastructure.crypto import ZIP_PASSWORD, decrypt_legacy, gpart_of, parse_zip
from ..infrastructure.zeml import parse_string_table, split_zeml_name

INDEX_GPARTS = ("assetbundle_index", "assetlinker_index")
COOKIE_RE = re.compile(r"cookie(\d{3,4})(s\d{2})?$", re.IGNORECASE)
LANG_CODES = {"en", "ja", "ko", "zh-Hant", "zh-Hans", "de", "fr", "es", "th", "id", "pt", "pt-BR", "es-419", "ru", "vi"}


def _varint(data: bytes, p: int) -> tuple[int, int]:
    result = shift = 0
    while p < len(data):
        b = data[p]
        p += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, p
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")
    raise ValueError("truncated varint")


def parse_characterlists(data: bytes) -> list[dict]:
    """Parse `repeated CharacterList data` protobuf (field 1 = length-delimited)."""
    out = []
    p = 0
    n = len(data)
    while p < n:
        tag, p = _varint(data, p)
        field, wire = tag >> 3, tag & 7
        if field != 1 or wire != 2:
            break
        ln, p = _varint(data, p)
        sub = data[p : p + ln]
        p += ln
        rec: dict = {}
        q = 0
        while q < len(sub):
            t, q = _varint(sub, q)
            f, w = t >> 3, t & 7
            if w == 0:
                v, q = _varint(sub, q)
                rec[f] = v
            elif w == 2:
                l, q = _varint(sub, q)
                rec[f] = sub[q : q + l].decode("utf-8", "replace")
                q += l
            elif w == 5:
                q += 4
            elif w == 1:
                q += 8
            else:
                break
        out.append(rec)
    return out


def _read_zip_first(dec: bytes) -> bytes | None:
    for pw in (b"Kookie0551", ZIP_PASSWORD):
        entries = parse_zip(dec, pw)
        if entries and entries[0].crc_ok:
            return entries[0].data
    if entries := parse_zip(dec):
        return entries[0].data
    return None


def _ensure_index_files(pack: Path, extract_dir: Path) -> None:
    extract_dir.mkdir(parents=True, exist_ok=True)
    if (extract_dir / "assetbundle_index.json").exists() and (extract_dir / "assetlinker_index.json").exists():
        return
    for r in xapk.load_manifest(pack)[1]:
        gpart = gpart_of(r["key"])
        if gpart in INDEX_GPARTS:
            enc = xapk.read_resource(pack, r["hash"])
            data = _read_zip_first(enc if enc[:2] == b"PK" else decrypt_legacy(enc, gpart))
            if data:
                (extract_dir / f"{gpart}.json").write_bytes(data)


def _find_index_json(roots: list[Path], stem: str) -> Path | None:
    candidates = (
        f"{stem}.json",
        f"{stem}.zeson.json",
        f"{stem}.json",
    )
    for root in roots:
        for name in candidates:
            p = root / name
            if p.is_file():
                return p
        for pat in (f"**/{stem}.json", f"**/{stem}*.json"):
            hits = sorted(root.glob(pat))
            if hits:
                return hits[0]
    return None


def _collect_localization_from_xapk(pack: Path, records: list[dict]) -> dict:
    tables: dict[str, dict[str, str]] = {}
    meta: dict[str, dict] = {}
    for r in records:
        if not r["key"].endswith(".zeml"):
            continue
        gpart = gpart_of(r["key"])
        lang, category, _sid = split_zeml_name(gpart)
        try:
            enc = xapk.read_resource(pack, r["hash"])
            dec = enc if enc[:2] == b"PK" else decrypt_legacy(enc, gpart)
            data = _read_zip_first(dec)
            if not data:
                continue
            table = parse_string_table(data)
        except Exception:
            continue
        tables.setdefault(gpart, {}).update(table)
        meta[gpart] = {"lang": lang, "category": category, "strings": len(table)}
    inverted: dict[str, dict[str, str]] = {}
    for gpart, table in tables.items():
        lang = meta[gpart]["lang"]
        for k, v in table.items():
            inverted.setdefault(k, {})[lang or gpart] = v
    return {"files": meta, "strings": inverted}


def _collect_localization_from_dirs(roots: list[Path]) -> dict:
    meta: dict[str, dict] = {}
    inverted: dict[str, dict[str, str]] = {}
    seen_files: set[Path] = set()

    def add_table(tag: str, lang: str, category: str, table: dict[str, str]) -> None:
        if not table:
            return
        meta[tag] = {"lang": lang, "category": category, "strings": len(table)}
        lang_key = lang or tag
        for k, v in table.items():
            inverted.setdefault(k, {})[lang_key] = v

    for root in roots:
        if not root.is_dir():
            continue
        # 1) Already-decoded JSON string tables (extract-dec output)
        for p in sorted(root.rglob("*strings.xml.json")):
            rp = p.resolve()
            if rp in seen_files:
                continue
            seen_files.add(rp)
            try:
                tbl = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(tbl, dict):
                continue
            stem = p.name.split("__")[0]
            lang, cat, _ = split_zeml_name(stem)
            if lang not in LANG_CODES:
                lang = ""
            if not lang and p.parent.name in LANG_CODES:
                lang, cat = p.parent.name, "base"
            if not lang:
                plang, pcat, _ = split_zeml_name(p.parent.name)
                if plang in LANG_CODES:
                    lang, cat = plang, pcat
            if not lang:
                # e.g. zip/_localization/en__strings.xml.json
                parts = p.name.split("__")
                if parts and parts[0] in LANG_CODES:
                    lang, cat = parts[0], "base"
            add_table(str(p.relative_to(root)), lang, cat, tbl)

        # 2) Raw binary strings.xml (CDN download dec/<lang>/strings.xml or dec/<gpart>__strings.xml)
        for p in sorted(root.rglob("strings.xml")):
            rp = p.resolve()
            if rp in seen_files:
                continue
            seen_files.add(rp)
            raw = p.read_bytes()
            if raw[:4] in (b"<?xm", b"<str"):
                continue
            tbl = parse_string_table(raw)
            if not tbl:
                continue
            lang = p.parent.name if p.parent.name in LANG_CODES else ""
            cat = "base" if lang else "strings"
            add_table(str(p.relative_to(root)), lang, cat, tbl)

        # 3) Packed .zeml zips sitting in dec/
        for p in sorted(root.rglob("*.zeml")):
            rp = p.resolve()
            if rp in seen_files:
                continue
            seen_files.add(rp)
            gpart = p.stem
            lang, cat, _ = split_zeml_name(gpart)
            try:
                raw = p.read_bytes()
                if raw[:2] != b"PK":
                    continue
                inner = _read_zip_first(raw)
                if not inner:
                    continue
                tbl = parse_string_table(inner)
                add_table(gpart, lang, cat, tbl)
            except Exception:
                continue

    return {"files": meta, "strings": inverted}


def _find_characterlists(roots: list[Path], pack: Path | None = None, records: list[dict] | None = None) -> bytes | None:
    for root in roots:
        if not root.is_dir():
            continue
        for pat in ("**/CharacterLists", "**/CharacterLists.bin", "**/*__CharacterLists", "**/*__CharacterLists.bin"):
            hits = sorted(root.glob(pat))
            if hits:
                return hits[0].read_bytes()
    if pack is not None and records:
        for r in records:
            if "PatchBinarySet" in r.get("key", ""):
                try:
                    gpart = gpart_of(r["key"])
                    enc = xapk.read_resource(pack, r["hash"])
                    dec = enc if enc[:2] == b"PK" else decrypt_legacy(enc, gpart)
                    for pw in (b"Kookie0551", ZIP_PASSWORD):
                        for e in parse_zip(dec, pw):
                            if e.name.decode("utf-8", "replace").endswith("CharacterLists") and e.crc_ok:
                                return e.data
                except Exception:
                    continue
    return None


def _collect_asset_names_xapk(pack: Path, records: list[dict], progress: int = 100, log_stream=None) -> dict:
    import UnityPy

    stream = sys.stdout if log_stream is None else log_stream
    out: dict[str, dict] = {}
    ufs = [r for r in records if not r["key"].endswith((".zeml", ".bank", ".zson", ".zeson"))]
    t0 = time.time()
    for i, r in enumerate(ufs):
        gpart = gpart_of(r["key"])
        try:
            enc = xapk.read_resource(pack, r["hash"])
            dec = enc if enc[:7] == b"UnityFS" else decrypt_legacy(enc, gpart)
            env = UnityPy.load(dec)
            names: dict[str, list[str]] = {}
            for _p, bundle in getattr(env, "files", {}).items():
                for f in getattr(bundle, "files", {}).values():
                    if type(f).__name__ != "SerializedFile":
                        continue
                    for obj in f.objects.values():
                        try:
                            if obj.type.name in ("Texture2D", "Sprite", "TextAsset", "AudioClip", "Mesh"):
                                data = obj.read()
                                nm = getattr(data, "m_Name", "") or ""
                                if nm:
                                    names.setdefault(obj.type.name, []).append(nm)
                        except Exception:
                            pass
            if names:
                out[gpart] = {k: sorted(set(v)) for k, v in names.items()}
        except Exception:
            continue
        if progress and (i + 1) % progress == 0:
            print(f"  names-pass [{i + 1}/{len(ufs)}] {time.time() - t0:.0f}s", file=stream, flush=True)
    return out


def _collect_asset_names_bundles(roots: list[Path], progress: int = 100, log_stream=None) -> dict:
    import UnityPy

    stream = sys.stdout if log_stream is None else log_stream
    bundles: list[Path] = []
    seen: set[str] = set()
    for r in roots:
        if not r.is_dir():
            continue
        for p in sorted(r.glob("*.bundle")):
            if p.stem not in seen:
                seen.add(p.stem)
                bundles.append(p)
    out: dict[str, dict] = {}
    t0 = time.time()
    for i, p in enumerate(bundles):
        try:
            raw = p.read_bytes()
            if raw[:7] != b"UnityFS":
                continue
            env = UnityPy.load(raw)
            names: dict[str, list[str]] = {}
            for _p, bundle in getattr(env, "files", {}).items():
                for f in getattr(bundle, "files", {}).values():
                    if type(f).__name__ != "SerializedFile":
                        continue
                    for obj in f.objects.values():
                        try:
                            if obj.type.name in ("Texture2D", "Sprite", "TextAsset", "AudioClip", "Mesh"):
                                data = obj.read()
                                nm = getattr(data, "m_Name", "") or ""
                                if nm:
                                    names.setdefault(obj.type.name, []).append(nm)
                        except Exception:
                            pass
            if names:
                out[p.stem] = {k: sorted(set(v)) for k, v in names.items()}
        except Exception:
            continue
        if progress and (i + 1) % progress == 0:
            print(f"  names-pass [{i + 1}/{len(bundles)}] {time.time() - t0:.0f}s", file=stream, flush=True)
    return out


def _cookie_index(
    bundles: dict,
    localization: dict,
    charlists_bytes: bytes | None = None,
) -> dict:
    """cookieNNNN -> {id, bundles, labels, names: {lang: display_name}}."""
    cookies: dict[str, dict] = {}
    for name, meta in bundles.items():
        m = COOKIE_RE.search(name)
        if not m:
            continue
        cid = "cookie" + m.group(1)
        c = cookies.setdefault(cid, {"id": cid, "bundles": [], "labels": set(), "names": {}})
        c["bundles"].append(name)
        c["labels"].update(meta.get("labels", []))

    loc_strings = localization.get("strings", {})

    # 1) Exact mapping via CharacterLists protobuf -> CharacterList.Name.<DB_ID>
    if charlists_bytes:
        try:
            recs = parse_characterlists(charlists_bytes)
            best: dict[str, tuple[tuple[int, int, int], int]] = {}
            for r in recs:
                res = r.get(12)
                db_id = r.get(1)
                if not isinstance(res, str) or not isinstance(db_id, int):
                    continue
                if not (res.startswith("cookie") and res[6:].isdigit()):
                    continue
                langs = loc_strings.get(f"CharacterList.Name.{db_id}") or {}
                en_name = langs.get("en") or next(iter(langs.values()), "")
                if not en_name:
                    continue
                ctype = r.get(8, 0)
                bad = any(x in en_name for x in ("Decoy", "Tiger", "Bunny", "Island", "Servant", "Soul"))
                score = (1 if ctype == 1 and not bad else 0, 1 if en_name.endswith("Cookie") else 0, db_id)
                if res not in best or score > best[res][0]:
                    best[res] = (score, db_id)
            for cid, (_score, db_id) in best.items():
                langs = loc_strings.get(f"CharacterList.Name.{db_id}") or {}
                c = cookies.setdefault(cid, {"id": cid, "bundles": [], "labels": set(), "names": {}})
                for lang, val in langs.items():
                    if val:
                        c["names"][lang] = val
        except Exception:
            pass

    # 2) Fallback: localization keys containing cookieNNNN directly
    for key, langs in loc_strings.items():
        m = re.search(r"cookie(\d{3,4})", key.lower())
        if not m:
            continue
        cid = "cookie" + m.group(1)
        if cid in cookies:
            for lang, val in langs.items():
                cookies[cid]["names"].setdefault(lang, val)

    for c in cookies.values():
        c["labels"] = sorted(c["labels"])
        c["bundles"].sort()
    return dict(sorted(cookies.items()))


def build_index(
    extract_dir: Path,
    xapk_path: Path | None = None,
    work_dir: Path | None = None,
    with_names: bool = True,
    with_localization: bool = True,
    log_stream=None,
) -> dict:
    stream = sys.stdout if log_stream is None else log_stream
    extract_dir = Path(extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)
    result: dict = {"bundles": {}, "labels": {}, "linker": {}, "localization": {}, "assets": {}, "cookies": {}}

    pack = None
    records: list[dict] = []
    if xapk_path:
        contents = xapk.open_xapk(Path(xapk_path), work_dir or extract_dir / "_work")
        pack, records = contents.asset_pack, contents.records
        _ensure_index_files(pack, extract_dir)

    search_roots = [
        p
        for p in (
            extract_dir,
            extract_dir / "dec",
            extract_dir / "extracted",
            extract_dir / "zip",
            extract_dir / "assets",
        )
        if p.exists()
    ]

    ab = _find_index_json(search_roots, "assetbundle_index")
    if ab and ab.exists():
        for it in json.loads(ab.read_text(encoding="utf-8")).get("Infos", []):
            result["bundles"][it.get("name", "")] = {
                "files": it.get("files", []),
                "dependencies": it.get("dependencies", []),
                "localization_files": it.get("localization_files", []),
                "labels": it.get("labels", []),
            }
            for lab in it.get("labels", []) or []:
                result["labels"].setdefault(lab, []).append(it.get("name", ""))

    lk = _find_index_json(search_roots, "assetlinker_index")
    if lk and lk.exists():
        result["linker"] = json.loads(lk.read_text(encoding="utf-8")).get("Index", {})

    if with_localization:
        if pack:
            print("parsing localization (.zeml from package) ...", file=stream, flush=True)
            result["localization"] = _collect_localization_from_xapk(pack, records)
        else:
            print("parsing localization (from extracted/dec dirs) ...", file=stream, flush=True)
            result["localization"] = _collect_localization_from_dirs(search_roots)
    else:
        lp = extract_dir / "localization.json"
        if lp.exists():
            result["localization"] = json.loads(lp.read_text(encoding="utf-8"))

    if with_names:
        if pack:
            print("collecting asset names (UnityPy name-only pass) ...", file=stream, flush=True)
            result["assets"] = _collect_asset_names_xapk(pack, records, log_stream=stream)
        elif (extract_dir / "dec").is_dir() or any(extract_dir.glob("*.bundle")):
            print("collecting asset names (UnityPy bundle pass) ...", file=stream, flush=True)
            result["assets"] = _collect_asset_names_bundles(search_roots, log_stream=stream)

    charlists_bytes = _find_characterlists(search_roots, pack=pack, records=records)
    result["cookies"] = _cookie_index(result["bundles"], result["localization"], charlists_bytes)

    slim = {k: result[k] for k in ("bundles", "labels", "linker", "cookies")}
    (extract_dir / "index" / "asset_index.json").parent.mkdir(parents=True, exist_ok=True)
    (extract_dir / "index" / "asset_index.json").write_text(
        json.dumps(slim, indent=1, ensure_ascii=False), encoding="utf-8"
    )
    if result["localization"] and result["localization"].get("strings"):
        (extract_dir / "localization.json").write_text(
            json.dumps(result["localization"], indent=1, ensure_ascii=False), encoding="utf-8"
        )
    if result["assets"]:
        (extract_dir / "asset_names.json").write_text(
            json.dumps(result["assets"], indent=1, ensure_ascii=False), encoding="utf-8"
        )
    return result


def search(index_dir: Path, terms: list[str], limit: int = 40, with_localization: bool = True) -> dict:
    p = Path(index_dir)
    idx_file = p / "asset_index.json"
    if not idx_file.exists() and (p / "index" / "asset_index.json").exists():
        idx_file = p / "index" / "asset_index.json"
    idx = json.loads(idx_file.read_text(encoding="utf-8"))
    low = [t.lower() for t in terms]
    hits: dict = {"cookies": [], "bundles": [], "linker": [], "strings": [], "counts": {}}

    for _cid, c in idx.get("cookies", {}).items():
        hay = (
            c.get("id", "")
            + " "
            + " ".join(c.get("bundles", []))
            + " "
            + " ".join(c.get("labels", []))
            + " "
            + " ".join(str(v) for v in c.get("names", {}).values())
        ).lower()
        if any(t in hay for t in low):
            hits["cookies"].append(c)

    for name, meta in idx.get("bundles", {}).items():
        hay = (
            name
            + " "
            + " ".join(meta.get("labels", []))
            + " "
            + " ".join(meta.get("files", []))
        ).lower()
        if any(t in hay for t in low):
            hits["bundles"].append({"name": name, "labels": meta["labels"], "files": len(meta["files"])})

    for guid, name in idx.get("linker", {}).items():
        if any(t in name.lower() for t in low):
            hits["linker"].append({"guid": guid, "name": name})

    if with_localization:
        loc_path = idx_file.parent.parent / "localization.json"
        if not loc_path.exists():
            loc_path = Path("Extracted") / "localization.json"
        if loc_path.exists():
            loc = json.loads(loc_path.read_text(encoding="utf-8"))
            for key, langs in loc.get("strings", {}).items():
                if any(t in key.lower() or any(t in str(v).lower() for v in langs.values()) for t in low):
                    hits["strings"].append({"key": key, "values": langs})
                    if len(hits["strings"]) >= limit:
                        break

    for k in ("cookies", "bundles", "linker", "strings"):
        hits[k] = hits[k][:limit]
        hits["counts"][k] = len(hits[k])
    return hits

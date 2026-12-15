#!/usr/bin/env python3
"""CRK dec/ -> original asset files.

Layout under --out (default --layout type):
  images/<bundle>/<name>.png      Texture2D (full atlas, original pixels)
  sprites/<bundle>/<name>.png     Sprite (only when no Texture2D of same name)
  text/<bundle>/<name><.ext>      TextAsset (spine .skel/.atlas, csv, bytes...)
  meshes/<bundle>/<name>.obj      Mesh
  audio/<bank>/<name>.ogg         FSB5 sample (Vorbis)
  video/<bundle>/<name>.mp4       VideoClip (resS slice)
  fmod/<name>.fev                 RIFF/FEV event project (or .bank if fsb5 absent)
  zip/<container>/<entry>         zeson/zson/PatchBinarySet inner files
  json/<name>.json                plaintext server JSON / decoded .zeml strings
  protobuf/<name>.bin             2021-era protobuf binaries
  mono/<bundle>/<name>.json       MonoBehaviour typetree
  _log/<...>.jsonl                per-file result (resume log)

With --layout bundle everything from one container lands in one directory:
  assets/<bundle>/<name>.<ext>    all categories, side by side
  assets/<container>/<path>       zip inner files keep their real subdirs
  assets/_server/<name>.json      plaintext server JSON (not from a bundle)
  Name collisions inside a bundle get a ~2/~3 suffix instead of overwriting.
"""
from __future__ import annotations

import argparse
import json
import os
import struct
import sys
import time
import traceback
import zipfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from ..infrastructure.zeml import parse_string_table

ZIP_PW_INNER = "6yC&Gq#HgmbQ6JQ6CktijiJK9?SjM!K8!zrd$trDc4"
ZIP_PW_PATCHSET = "d8a1a1c37f0ca0ed3a1b6e6ba9b8b3a4"  # placeholder, replaced at runtime
RK = "patch-data-dc6cec-23bd7b-39c076"
SALT = "1u05t4Obdu+YxKapFTxDZA=="


def safe(name, maxlen=110):
    s = "".join(c if (c.isalnum() or c in "._- @+()[]") else "_" for c in str(name))
    return (s[:maxlen] or "unnamed").strip(" .") or "unnamed"


def patchset_pw():
    import hashlib
    return hashlib.sha1((RK + SALT).encode()).hexdigest().upper().encode()


def _cat_dir(out: Path, layout: str, cat: str, container: str) -> Path:
    """Directory holding one container's files, for the given layout."""
    if layout == "bundle":
        return out / "assets" / safe(container)
    return out / cat / container


def _claim(directory: Path, filename: str, used: set | None) -> Path:
    """Path for `filename` inside `directory`, suffixing ~2/~3 on collision."""
    if used is None:
        return directory / filename
    base, ext = os.path.splitext(filename)
    cand, n = filename, 1
    while cand.lower() in used:
        n += 1
        cand = "%s~%d%s" % (base, n, ext)
    used.add(cand.lower())
    return directory / cand


def _zip_parts(entry: str) -> list[str]:
    """Split a zip entry into safe path components (keeps real subdirs, no ..)."""
    parts = [p for p in entry.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    return [safe(p) for p in parts] or ["unnamed"]


# ---------------------------------------------------------------- UnityFS
TEXT_EXT_OK = {
    ".atlas", ".skel", ".csv", ".json", ".txt", ".bytes", ".xml", ".yaml",
    ".fnt", ".asset", ".obj", ".proto", ".pb", ".bin", ".dat", ".ini",
    ".shader", ".hlsl", ".lua", ".js", ".ts", ".tsv", ".html",
}


def extract_unityfs(
    path: Path,
    out: Path,
    bundle: str,
    do,
    stats: Counter,
    errs: list,
    layout: str = "type",
    used: set | None = None,
):
    import UnityPy

    raw = path.read_bytes()
    try:
        env = UnityPy.load(raw)
    except Exception as e:
        stats["ufs_load_fail"] += 1
        errs.append((bundle, "load: %r" % (e,)))
        return

    terms = [s.lower() for s in do.get("search") or ()] or None

    def keep(name: str) -> bool:
        if not terms:
            return True
        low = name.lower()
        return any(t in low for t in terms)

    for _p, bf in list(env.files.items()):
        rsrc = {}
        for k, v in list(getattr(bf, "files", {}).items()):
            if str(k).endswith(".resource") and hasattr(v, "bytes"):
                rsrc[str(k).rsplit("/", 1)[-1]] = v.bytes

        serialized = [
            f for f in (bf.files.values() if hasattr(bf, "files") else [])
            if type(f).__name__ == "SerializedFile"
        ]
        for sf in serialized:
            tex_names = set()
            objs = list(sf.objects.values())
            if do.get("images", True):
                for obj in objs:
                    if obj.type.name != "Texture2D":
                        continue
                    try:
                        d = obj.read()
                        nm = d.m_Name or f"obj_{obj.path_id}"
                        tex_names.add(nm)
                        if not keep(nm):
                            continue
                        img = d.image
                        if img is None:
                            stats["img_null"] += 1
                            continue
                        dst = _cat_dir(out, layout, "images", bundle)
                        dst.mkdir(parents=True, exist_ok=True)
                        fp = _claim(dst, safe(nm) + ".png", used)
                        img.save(fp, compress_level=3)
                        stats["png"] += 1
                        stats["png_bytes"] += fp.stat().st_size
                    except Exception as e:
                        stats["obj_err"] += 1
                        if len(errs) < 300:
                            errs.append((bundle, "Texture2D: %r" % (e,)))
            if do.get("sprites", True):
                for obj in objs:
                    if obj.type.name != "Sprite":
                        continue
                    try:
                        d = obj.read()
                        nm = d.m_Name or f"obj_{obj.path_id}"
                        if nm in tex_names:
                            stats["sprite_dup"] += 1
                            continue
                        if not keep(nm):
                            continue
                        tex = getattr(getattr(d, "m_RD", None), "texture", None)
                        if tex is None or getattr(tex, "path_id", None) == 0:
                            stats["sprite_null"] += 1
                            continue
                        img = d.image
                        if img is None:
                            stats["img_null"] += 1
                            continue
                        dst = _cat_dir(out, layout, "sprites", bundle)
                        dst.mkdir(parents=True, exist_ok=True)
                        img.save(_claim(dst, safe(nm) + ".png", used), compress_level=3)
                        stats["sprite_png"] += 1
                    except FileNotFoundError:
                        stats["sprite_null"] += 1
                    except Exception as e:
                        stats["obj_err"] += 1
                        if len(errs) < 300:
                            errs.append((bundle, "Sprite: %r" % (e,)))
            if do.get("text", True):
                for obj in objs:
                    if obj.type.name != "TextAsset":
                        continue
                    try:
                        d = obj.read()
                        nm = d.m_Name or f"obj_{obj.path_id}"
                        if not keep(nm):
                            continue
                        s = d.m_Script
                        data = s.encode("utf-8", "surrogateescape") if isinstance(s, str) else bytes(s)
                        dst = _cat_dir(out, layout, "text", bundle)
                        dst.mkdir(parents=True, exist_ok=True)
                        ext = os.path.splitext(nm)[1].lower()
                        fn = safe(nm) if ext in TEXT_EXT_OK else safe(nm) + ".bytes"
                        _claim(dst, fn, used).write_bytes(data)
                        stats["text"] += 1
                    except Exception as e:
                        stats["obj_err"] += 1
                        if len(errs) < 300:
                            errs.append((bundle, "TextAsset: %r" % (e,)))
            if do.get("meshes", True):
                for obj in objs:
                    if obj.type.name != "Mesh":
                        continue
                    try:
                        d = obj.read()
                        nm = d.m_Name or f"obj_{obj.path_id}"
                        if not keep(nm):
                            continue
                        dst = _cat_dir(out, layout, "meshes", bundle)
                        dst.mkdir(parents=True, exist_ok=True)
                        _claim(dst, safe(nm) + ".obj", used).write_text(d.export(), encoding="utf-8")
                        stats["mesh"] += 1
                    except Exception as e:
                        stats["obj_err"] += 1
                        if len(errs) < 300:
                            errs.append((bundle, "Mesh: %r" % (e,)))
            if do.get("video", True):
                for obj in objs:
                    if obj.type.name != "VideoClip":
                        continue
                    try:
                        d = obj.read()
                        nm = d.m_Name or f"obj_{obj.path_id}"
                        if not keep(nm):
                            continue
                        er = getattr(d, "m_ExternalResources", None)
                        src = str(getattr(er, "m_Source", "") or "")
                        key = src.rsplit("/", 1)[-1]
                        off = int(getattr(er, "m_Offset", 0) or 0)
                        size = int(getattr(er, "m_Size", 0) or 0)
                        blob = rsrc.get(key)
                        if blob is None or not size:
                            stats["video_missing"] += 1
                            continue
                        dst = _cat_dir(out, layout, "video", bundle)
                        dst.mkdir(parents=True, exist_ok=True)
                        _claim(dst, safe(nm) + ".mp4", used).write_bytes(blob[off : off + size])
                        stats["video"] += 1
                    except Exception as e:
                        stats["obj_err"] += 1
                        if len(errs) < 300:
                            errs.append((bundle, "VideoClip: %r" % (e,)))
            if do.get("audio", True):
                for obj in objs:
                    if obj.type.name != "AudioClip":
                        continue
                    try:
                        d = obj.read()
                        nm = d.m_Name or f"obj_{obj.path_id}"
                        if not keep(nm):
                            continue
                        for aname, adata in d.samples.items():
                            dst = _cat_dir(out, layout, "audio", bundle)
                            dst.mkdir(parents=True, exist_ok=True)
                            _claim(dst, safe(nm) + "_" + safe(aname), used).write_bytes(adata)
                            stats["audio"] += 1
                    except Exception as e:
                        stats["obj_err"] += 1
                        if len(errs) < 300:
                            errs.append((bundle, "AudioClip: %r" % (e,)))
    stats["ufs_ok"] += 1


# ---------------------------------------------------------------- MonoBehaviour
def _node_names(tt):
    out = []
    for ch in getattr(tt, "m_Children", []) or []:
        out.append(ch.m_Name)
    return out


def _ser(v, depth=0):
    if depth > 6:
        return "..."
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (bytes, bytearray)):
        return {"__bytes__": len(v)}
    if isinstance(v, dict):
        return {str(k): _ser(x, depth + 1) for k, x in list(v.items())[:500]}
    if isinstance(v, (list, tuple)):
        return [_ser(x, depth + 1) for x in v[:500]]
    dd = getattr(v, "__dict__", None)
    if isinstance(dd, dict):
        out = {}
        for k, x in dd.items():
            if k.startswith("_") or k in ("assets_file", "object_reader"):
                continue
            out[k] = _ser(x, depth + 1)
        if out:
            return out
    for attr in ("m_Name", "name"):
        if hasattr(v, attr):
            try:
                return {attr: getattr(v, attr)}
            except Exception:
                pass
    return str(v)[:200]


def extract_mono(
    path: Path,
    out: Path,
    bundle: str,
    stats: Counter,
    errs: list,
    layout: str = "type",
    used: set | None = None,
):
    import UnityPy

    try:
        env = UnityPy.load(path.read_bytes())
    except Exception as e:
        stats["mono_load_fail"] += 1
        errs.append((bundle, "mono load: %r" % (e,)))
        return
    for _p, bf in list(env.files.items()):
        for f in (bf.files.values() if hasattr(bf, "files") else []):
            if type(f).__name__ != "SerializedFile":
                continue
            for obj in f.objects.values():
                if obj.type.name != "MonoBehaviour":
                    continue
                try:
                    st = obj.serialized_type
                    cls = getattr(st, "m_ClassName", None) or ""
                    nodes = _node_names(getattr(st, "node", None))
                    if not nodes:
                        stats["mono_notree"] += 1
                        continue
                    d = obj.read(check_read=False)
                    rec = {}
                    for nm in nodes:
                        if nm in ("m_GameObject", "m_Script"):
                            continue
                        try:
                            rec[nm] = _ser(getattr(d, nm))
                        except Exception:
                            rec[nm] = "<err>"
                    if not rec:
                        continue
                    name = getattr(d, "m_Name", None) or f"obj_{obj.path_id}"
                    dst = _cat_dir(out, layout, "mono", bundle)
                    dst.mkdir(parents=True, exist_ok=True)
                    payload = {"_class": cls, "_name": name, **rec}
                    _claim(dst, safe(name) + ".json", used).write_text(
                        json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8"
                    )
                    stats["mono"] += 1
                except Exception as e:
                    stats["mono_err"] += 1
                    if len(errs) < 300:
                        errs.append((bundle, "MonoBehaviour: %r" % (e,)))


# ---------------------------------------------------------------- FSB5 banks
def rebuild_fsb5_tolerant(sample):
    """Rebuild a Vorbis sample, dropping truncated/invalid tail packets."""
    import ctypes
    import io
    from fsb5.vorbis import (
        MetadataChunkType,
        OggPacket,
        OggStreamState,
        VorbisComment,
        VorbisInfo,
        get_header_info,
        ogg,
        rebuild_comment_header,
        rebuild_id_header,
        rebuild_setup_header,
        vorbis,
        vorbis_header_lookup,
        write_packets,
    )

    if MetadataChunkType.VORBISDATA not in sample.metadata:
        raise ValueError("no VORBISDATA chunk")
    crc32 = sample.metadata[MetadataChunkType.VORBISDATA].crc32
    quality, channels, rate = vorbis_header_lookup[crc32]
    bs_short, bs_long, setup = get_header_info(quality, channels, rate)
    info = VorbisInfo()
    comment = VorbisComment()
    state = OggStreamState(1)
    out = io.BytesIO()
    hdrs = [
        rebuild_id_header(sample.channels, sample.frequency, bs_short, bs_long),
        rebuild_comment_header(),
        rebuild_setup_header(setup),
    ]
    for h in hdrs:
        vorbis.vorbis_synthesis_headerin(info, comment, h)
        ogg.ogg_stream_packetin(state, h)
        write_packets(state, out)
    write_packets(state, out, func=ogg.ogg_stream_flush)
    packetno = hdrs[-1].packetno
    granulepos = 0
    prev = 0
    skipped = 0
    raw = vorbis.vorbis_packet_blocksize
    orig = raw.errcheck
    raw.errcheck = lambda result, func, args: result
    try:
        p = 0
        n = len(sample.data)
        while p + 2 <= n:
            sz = struct.unpack_from("<H", sample.data, p)[0]
            p += 2
            if not sz:
                break
            if p + sz > n:
                skipped += 1
                break
            buf = sample.data[p : p + sz]
            p += sz
            pkt = OggPacket()
            cb = ctypes.create_string_buffer(buf, sz)
            pkt.packet = ctypes.cast(cb, ctypes.POINTER(ctypes.c_char))
            pkt.bytes = sz
            pkt.packetno = packetno
            packetno += 1
            nsz = struct.unpack_from("<H", sample.data, p)[0] if p + 2 <= n else 0
            pkt.e_o_s = 1 if not nsz else 0
            bs = raw(info, pkt)
            if not bs or bs < 0:
                skipped += 1
                continue
            granulepos = int(granulepos + (bs + prev) / 4) if prev else 0
            pkt.granulepos = granulepos
            prev = bs
            ogg.ogg_stream_packetin(state, pkt)
            write_packets(state, out)
    finally:
        raw.errcheck = orig
    return bytes(out.getbuffer()), skipped


def extract_bank(
    path: Path,
    out: Path,
    name: str,
    do,
    stats: Counter,
    errs: list,
    layout: str = "type",
    used: set | None = None,
):
    data = path.read_bytes()
    i = data.find(b"FSB5")
    if i < 0:
        dst = _cat_dir(out, layout, "fmod", name)
        dst.mkdir(parents=True, exist_ok=True)
        _claim(dst, safe(name) + ".fev", used).write_bytes(data)
        stats["fev"] += 1
        return
    if not do.get("audio", True):
        return
    try:
        import fsb5
    except ImportError:
        dst = _cat_dir(out, layout, "fmod", name)
        dst.mkdir(parents=True, exist_ok=True)
        _claim(dst, safe(name) + ".bank", used).write_bytes(data)
        stats["bank_no_fsb5"] += 1
        return
    try:
        f = fsb5.FSB5(data[i:])
    except Exception as e:
        stats["fsb_parse_fail"] += 1
        errs.append((name, "fsb5: %r" % (e,)))
        return
    dst = _cat_dir(out, layout, "audio", safe(name))
    dst.mkdir(parents=True, exist_ok=True)
    for s in f.samples:
        try:
            blob = f.rebuild_sample(s)
            ext = f.get_sample_extension() or "ogg"
            if not ext.startswith("."):
                ext = "." + ext
            _claim(dst, safe(s.name) + ext, used).write_bytes(bytes(blob))
            stats["ogg"] += 1
        except Exception as e:
            try:
                blob, _skipped = rebuild_fsb5_tolerant(s)
                ext = f.get_sample_extension() or "ogg"
                if not ext.startswith("."):
                    ext = "." + ext
                _claim(dst, safe(s.name) + ext, used).write_bytes(blob)
                stats["ogg"] += 1
                stats["ogg_recovered"] += 1
            except Exception as e2:
                stats["ogg_fail"] += 1
                if len(errs) < 300:
                    errs.append((name, "sample %r: %r / fallback: %r" % (getattr(s, "name", "?"), e, e2)))
    stats["bank_ok"] += 1


# ---------------------------------------------------------------- zip containers
def extract_zip(
    path: Path,
    out: Path,
    name: str,
    do,
    stats: Counter,
    errs: list,
    layout: str = "type",
):
    try:
        zz = zipfile.ZipFile(path)
    except Exception as e:
        stats["zip_fail"] += 1
        errs.append((name, "zip: %r" % (e,)))
        return
    ps_pw = patchset_pw() if name.startswith("PatchBinarySet") else None
    for n in zz.namelist():
        info = zz.getinfo(n)
        pwd = None
        if info.flag_bits & 1:
            pwd = ps_pw if ps_pw else ZIP_PW_INNER.encode()
        blob = None
        if pwd is not None:
            for cand_pw in dict.fromkeys((pwd, ZIP_PW_INNER.encode(), b"Kookie0551")):
                try:
                    blob = zz.read(n, pwd=cand_pw)
                    break
                except Exception:
                    blob = None
            if blob is None:
                stats["zip_entry_fail"] += 1
                if len(errs) < 300:
                    errs.append((name, f"entry {n}: bad ZipCrypto password or corrupt"))
                continue
        else:
            try:
                blob = zz.read(n)
            except Exception as e:
                stats["zip_entry_fail"] += 1
                if len(errs) < 300:
                    errs.append((name, "entry %s: %r" % (n, e)))
                continue
        if layout == "bundle":
            parts = _zip_parts(n)
        else:
            parts = [safe(n.replace("/", "__"))]
        sub = _cat_dir(out, layout, "zip", safe(name))
        for p in parts[:-1]:
            sub = sub / p
        sub.mkdir(parents=True, exist_ok=True)
        base = parts[-1]
        if n.endswith("strings.xml") and blob[:4] not in (b"<?xm", b"<str"):
            try:
                table = parse_string_table(blob)
                if table:
                    (sub / (safe(base) + ".json")).write_text(
                        json.dumps(table, ensure_ascii=False, indent=1), encoding="utf-8"
                    )
                    stats["zeml"] += 1
                    stats["strings"] += len(table)
                    continue
            except Exception:
                pass
        (sub / base).write_bytes(blob)
        stats["zip_entry"] += 1
    stats["zip_ok"] += 1


# ---------------------------------------------------------------- dispatcher
def handle(args):
    src, out, do = args
    layout = do.get("layout", "type")
    src, out = Path(src), Path(out)
    rel = do.get("rel_name")
    stats, errs = Counter(), []
    name = src.name
    stem = name.rsplit(".", 1)[0] if "." in name else name
    used = set() if layout == "bundle" else None
    try:
        with open(src, "rb") as fh:
            head = fh.read(8)
        if head[:7] == b"UnityFS":
            extract_unityfs(src, out, stem, do, stats, errs, layout, used)
            if do.get("mono"):
                extract_mono(src, out, stem, stats, errs, layout, used)
        elif head[:4] == b"PK\x03\x04":
            extract_zip(src, out, stem, do, stats, errs, layout)
        elif head[:4] in (b"RIFF", b"FSB5"):
            extract_bank(src, out, stem, do, stats, errs, layout, used)
        elif head[:1] in (b"{", b"["):
            if layout == "bundle":
                dst = out / "assets" / "_server"
            else:
                dst = out / "json"
            dst.mkdir(parents=True, exist_ok=True)
            out_name = safe(rel.replace("/", "__")) if (rel and "/" in rel) else safe(name)
            (dst / (out_name + ".json")).write_bytes(src.read_bytes())
            stats["json"] += 1
        elif name.endswith("strings.xml") and head[:4] not in (b"<?xm", b"<str"):
            raw_bytes = src.read_bytes()
            table = parse_string_table(raw_bytes)
            if table:
                if layout == "bundle":
                    parts = _zip_parts(rel or name)
                    dst = out / "assets" / "_localization"
                    for p in parts[:-1]:
                        dst = dst / p
                    dst.mkdir(parents=True, exist_ok=True)
                    (dst / (parts[-1] + ".json")).write_text(
                        json.dumps(table, ensure_ascii=False, indent=1), encoding="utf-8"
                    )
                else:
                    dst = out / "zip" / "_localization"
                    dst.mkdir(parents=True, exist_ok=True)
                    out_name = safe((rel or name).replace("/", "__")) + ".json"
                    (dst / out_name).write_text(
                        json.dumps(table, ensure_ascii=False, indent=1), encoding="utf-8"
                    )
                stats["zeml"] += 1
                stats["strings"] += len(table)
            else:
                stats["unknown"] += 1
        elif rel and (rel.startswith("protobuf/") or "protobuf-binaries" in rel):
            dst = (out / "assets" / "_protobuf") if layout == "bundle" else (out / "protobuf")
            dst.mkdir(parents=True, exist_ok=True)
            (dst / safe(name)).write_bytes(src.read_bytes())
            stats["protobuf"] += 1
        elif src.suffix.lower() in (".manifest", ".txt", ".csv", ".xml", ".atlas", ".skel", ".json"):
            dst = (out / "assets" / "_text") if layout == "bundle" else (out / "text" / "_files")
            dst.mkdir(parents=True, exist_ok=True)
            out_name = safe(rel.replace("/", "__")) if (rel and "/" in rel) else safe(name)
            (dst / out_name).write_bytes(src.read_bytes())
            stats["text"] += 1
        else:
            stats["unknown"] += 1
    except Exception:
        stats["hard_fail"] += 1
        errs.append((rel or name, traceback.format_exc(limit=2)))
    return rel or name, dict(stats), errs[:5]


def extract_dec_dir(
    dec_dir: Path,
    out_dir: Path,
    *,
    jobs: int = 6,
    only: str | None = None,
    types: tuple[str, ...] | None = None,
    search: list[str] | None = None,
    no_images: bool = False,
    no_sprites: bool = False,
    no_audio: bool = False,
    no_video: bool = False,
    no_text: bool = False,
    no_meshes: bool = False,
    no_mono: bool = False,
    only_mono: bool = False,
    layout: str = "type",
    export_spine: bool = False,
    log_stream=None,
) -> dict:
    """Programmatic entry point for extracting an entire dec/ tree."""
    stream = sys.stdout if log_stream is None else log_stream
    if types is not None:
        tset = set(types)
        do = dict(
            images="texture" in tset or "images" in tset,
            sprites="sprite" in tset or "sprites" in tset,
            audio="audio" in tset,
            video="video" in tset,
            text="text" in tset,
            meshes="mesh" in tset or "meshes" in tset,
            mono=not no_mono,
            layout=layout,
            search=search or [],
        )
    else:
        do = dict(
            images=not no_images,
            sprites=not no_sprites,
            audio=not no_audio,
            video=not no_video,
            text=not no_text,
            meshes=not no_meshes,
            mono=not no_mono,
            layout=layout,
            search=search or [],
        )
    if only_mono:
        do.update(images=False, sprites=False, audio=False, video=False, text=False, meshes=False, mono=True)

    dec, out = Path(dec_dir), Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    suffix = "_mono" if only_mono else ""
    if layout != "type":
        suffix += "_" + layout
    logdir = out / ("_log" + suffix)
    logdir.mkdir(exist_ok=True)

    names = sorted(p.relative_to(dec).as_posix() for p in dec.rglob("*") if p.is_file())
    if only:
        names = [n for n in names if only in n]
    done = set()
    for lf in logdir.glob("*.jsonl"):
        for line in lf.read_text(errors="replace").splitlines():
            try:
                done.add(json.loads(line)["name"])
            except Exception:
                pass
    todo = [n for n in names if n not in done]
    print(f"{len(names)} files, {len(done)} already done, {len(todo)} to do", file=stream, flush=True)

    agg = Counter()
    t0 = time.time()
    with open(logdir / f"run_{int(t0)}.jsonl", "a", buffering=1) as log:
        if jobs <= 1 or len(todo) <= 1:
            for i, n in enumerate(todo, 1):
                item_do = {**do, "rel_name": n}
                name, st, errs = handle((str(dec / n), str(out), item_do))
                agg.update(st)
                log.write(json.dumps({"name": name, "stats": st, "errs": errs}, ensure_ascii=False) + "\n")
                if i % 50 == 0:
                    el = max(1e-6, time.time() - t0)
                    print(
                        f"[{i}/{len(todo)}] {el:.0f}s ({i/el:.1f}/s) "
                        f"png={agg['png']} spr={agg['sprite_png']} txt={agg['text']} "
                        f"ogg={agg['ogg']} mp4={agg['video']} mesh={agg['mesh']} "
                        f"zeml={agg['zeml']} err={agg['obj_err']+agg['hard_fail']}",
                        file=stream,
                        flush=True,
                    )
        else:
            with ProcessPoolExecutor(jobs) as ex:
                futs = {ex.submit(handle, (str(dec / n), str(out), {**do, "rel_name": n})): n for n in todo}
                for i, fut in enumerate(as_completed(futs), 1):
                    name, st, errs = fut.result()
                    agg.update(st)
                    log.write(json.dumps({"name": name, "stats": st, "errs": errs}, ensure_ascii=False) + "\n")
                    if i % 50 == 0:
                        el = max(1e-6, time.time() - t0)
                        print(
                            f"[{i}/{len(todo)}] {el:.0f}s ({i/el:.1f}/s) "
                            f"png={agg['png']} spr={agg['sprite_png']} txt={agg['text']} "
                            f"ogg={agg['ogg']} mp4={agg['video']} mesh={agg['mesh']} "
                            f"zeml={agg['zeml']} err={agg['obj_err']+agg['hard_fail']}",
                            file=stream,
                            flush=True,
                        )

    result = dict(agg)
    if export_spine:
        from .spine import export_spine_atlases
        sp = export_spine_atlases([out], recursive=True)
        result["spine_ok"] = sp["ok"]
        result["spine_missing_pages"] = sp["missing_pages"]

    if result.get("bank_no_fsb5"):
        print(
            f"[extract-dec] note: {result['bank_no_fsb5']} FSB5 audio bank(s) saved raw in fmod/ "
            f"(install optional fsb5 for .ogg extraction: pip install \"ck-downloader[audio]\")",
            file=stream,
            flush=True,
        )

    result["files_total"] = len(names)
    result["files_done"] = len(todo)
    result["elapsed_s"] = round(time.time() - t0, 1)
    result["out_dir"] = str(out)
    (out / "stats.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    print("DONE", json.dumps(result, indent=1), file=stream, flush=True)
    return result


def run_extract_dec(argv: list[str] | None = None, *, log_stream=None) -> int:
    ap = argparse.ArgumentParser(prog="ck-downloader extract-dec")
    ap.add_argument("dec_dir")
    ap.add_argument("out_dir")
    ap.add_argument("--jobs", "-j", type=int, default=6)
    ap.add_argument("--only", default=None, help="filename substring filter")
    ap.add_argument("--no-images", action="store_true")
    ap.add_argument("--no-sprites", action="store_true")
    ap.add_argument("--no-audio", action="store_true")
    ap.add_argument("--no-video", action="store_true")
    ap.add_argument("--no-text", action="store_true")
    ap.add_argument("--no-meshes", action="store_true")
    ap.add_argument("--no-mono", action="store_true")
    ap.add_argument("--only-mono", action="store_true", help="only export MonoBehaviour JSONs")
    ap.add_argument(
        "--layout",
        "-L",
        choices=("type", "bundle"),
        default="type",
        help="type=grouped by category (images/ sprites/ ...); bundle=per-container directory (assets/<bundle>/)",
    )
    ap.add_argument("--export-spine", action="store_true", help="merge multi-page Spine .atlas files")
    a = ap.parse_args(argv)

    res = extract_dec_dir(
        Path(a.dec_dir),
        Path(a.out_dir),
        jobs=a.jobs,
        only=a.only,
        no_images=a.no_images,
        no_sprites=a.no_sprites,
        no_audio=a.no_audio,
        no_video=a.no_video,
        no_text=a.no_text,
        no_meshes=a.no_meshes,
        no_mono=a.no_mono,
        only_mono=a.only_mono,
        layout=a.layout,
        export_spine=a.export_spine,
        log_stream=log_stream,
    )
    return 1 if res.get("hard_fail", 0) > 0 else 0


if __name__ == "__main__":
    raise SystemExit(run_extract_dec())

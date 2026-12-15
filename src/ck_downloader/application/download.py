"""download use case — DevPlay CDN full asset download + decryption (Phase 3).

Mirrors scripts/cdn_pipeline.py as a package use case so `ck-downloader download`
runs the whole chain:

  resourceKey.json -> metadata.zip|metadata.json -> bundle_pass -> per-entry GET
  -> decrypt (plaintext | v2 | legacy) -> <out>/dec/ [-> optional extract-dec]

All three CDN eras are supported:
  7.9+   metadata.zip   ZipCrypto, BuildKey from the APK's BuildState blob
  <=7.8  metadata.json  plaintext, BuildKey is a literal UUID in global-metadata.dat
  2021   index/metadata.json + index/resourceKey.json, no BuildKey, no file token,
         nothing encrypted (UnityFS / RIFF / JSON / protobuf all plaintext)
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from ..infrastructure import cdn
from ..infrastructure.crypto import (
    EPOCH_SALT,
    MK_DEFAULT,
    decrypt_legacy,
    decrypt_v2,
    gpart_of,
    sniff_container,
)

CONTAINER_SUFFIX = {"unityfs": ".bundle", "riff": ".bundle", "fsb5": ".bundle", "ogg": ".bundle"}
ZESON_SUFFIXES = (".zeson", ".zson")
CHECKPOINT_FILE = "_download_done.jsonl"


def sha1u(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest().upper()


def _looks_text(data: bytes) -> bool:
    """Plaintext text files (Unity .manifest, .atlas, CSV with CJK text, ...) are not containers."""
    sample = data[:8192]
    if not sample:
        return False
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError as e:
        if e.start < len(sample) - 4:
            return False
        sample = sample[: e.start]
        text = sample.decode("utf-8", errors="ignore")
        if not text:
            return False
    if any(ord(ch) < 32 or 127 <= ord(ch) < 160 for ch in text if ch not in "\t\n\r"):
        return False
    printable = sum(1 for ch in text if ch in "\t\n\r" or 32 <= ord(ch) < 127)
    return printable / len(text) >= 0.5


def _is_protobuf(data: bytes) -> bool:
    """True when the whole buffer parses as protobuf wire format."""

    def varint(pos: int):
        v, shift = 0, 0
        while pos < len(data) and shift < 70:
            b = data[pos]
            v |= (b & 0x7F) << shift
            pos += 1
            if not b & 0x80:
                return v, pos
            shift += 7
        return None

    pos = fields = 0
    while pos < len(data):
        tag = varint(pos)
        if tag is None or tag[0] >> 3 == 0:
            return False
        pos, wt = tag[1], tag[0] & 7
        if wt == 0:
            v = varint(pos)
            if v is None:
                return False
            pos = v[1]
        elif wt == 1:
            pos += 8
        elif wt == 2:
            ln = varint(pos)
            if ln is None:
                return False
            pos = ln[1] + ln[0]
        elif wt == 5:
            pos += 4
        else:
            return False
        if pos > len(data):
            return False
        fields += 1
    return fields > 0


def decrypt_entry(
    data: bytes,
    key: str,
    secrets: list[str],
    mk: bytes,
    salt: bytes,
    encrypted: bool = True,
):
    """Content-sniffed decryption. Returns (plaintext, kind, scheme) or (None, None, None)."""
    if not data:
        return data, "text", "plaintext"
    kind = sniff_container(data)
    if kind:
        return data, kind, "plaintext"
    texty = _looks_text(data)
    if texty and (not encrypted or len(data) >= 32):
        return data, "text", "plaintext"
    if not encrypted:
        return (data, "protobuf", "plaintext") if _is_protobuf(data) else (None, None, None)
    stem = gpart_of(key)
    for sec in secrets:
        cand = decrypt_v2(data, sec, stem, mk, salt)
        kind = sniff_container(cand)
        if kind:
            return cand, kind, "v2"
    basename = key.replace("\\", "/").rsplit("/", 1)[-1]
    for name in dict.fromkeys((basename, stem)):
        cand = decrypt_legacy(data, name)
        kind = sniff_container(cand)
        if kind:
            return cand, kind, "legacy"
    if texty:
        return data, "text", "plaintext"
    return None, None, None


def _unique_name(name: str, used: set[str]) -> str:
    if name not in used:
        used.add(name)
        return name
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    n = 2
    while True:
        cand = f"{stem}~{n}.{ext}" if ext else f"{stem}~{n}"
        if cand not in used:
            used.add(cand)
            return cand
        n += 1


def _unique_path(dec_dir: Path, rel: str, used: set[str]) -> Path:
    rel = rel.replace("\\", "/")
    parent, _, base = rel.rpartition("/")
    name = _unique_name(base, used)
    dst = dec_dir / parent / name if parent else dec_dir / name
    dst.parent.mkdir(parents=True, exist_ok=True)
    return dst


def _write_atomic(dst: Path, data: bytes) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.{threading.get_ident()}.part")
    tmp.write_bytes(data)
    os.replace(tmp, dst)


def _save_raw(raw_dir: Path, key: str, data: bytes) -> None:
    raw_dir.mkdir(parents=True, exist_ok=True)
    _write_atomic(raw_dir / key.replace("\\", "/").replace("/", "_"), data)


def _load_checkpoint(ckpt: Path, dec_dir: Path) -> tuple[dict[str, dict], set[str]]:
    """Load completed records whose output files still exist on disk."""
    done: dict[str, dict] = {}
    used: set[str] = set()
    if not ckpt.exists():
        return done, used
    for line in ckpt.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        outs = rec.get("outputs") or []
        if all((dec_dir / rel).is_file() for rel in outs):
            done[rec["key"]] = rec
            for rel in outs:
                used.add(Path(rel).name)
    return done, used


def run_download(
    resource_hash: str,
    out_dir: Path,
    *,
    build_key: str | None = None,
    prefix: str | None = None,
    mk: bytes | None = None,
    salt: bytes | None = None,
    only: str | None = None,
    list_file: str | Path | None = None,
    limit: int | None = None,
    dry: bool = False,
    keep_raw: bool = False,
    cdn_host: str | None = None,
    jobs: int = 8,
    retries: int = 3,
    resume: bool = True,
    force: bool = False,
    extract: bool = False,
    extract_out: Path | None = None,
    layout: str = "type",
    extract_jobs: int = 6,
    export_spine: bool = False,
    log_stream=None,
) -> dict:
    stream = sys.stdout if log_stream is None else log_stream
    build_key = build_key or cdn.BUILDKEY_165
    mk = MK_DEFAULT if mk is None else mk
    salt = EPOCH_SALT if salt is None else salt
    out = Path(out_dir)
    jobs = max(1, int(jobs))
    retries = max(0, int(retries))
    t0 = time.time()

    with cdn.download_session(jobs=jobs, retries=retries):
        man = cdn.fetch_manifest(resource_hash, build_key, prefix=prefix, host=cdn_host)
        srv, prefix, rk, files_all, era = (
            man["srv"],
            man["prefix"],
            man["resource_key"],
            man["files"],
            man["era"],
        )
        print(
            f"[download] {resource_hash} era={era} resource_key={rk or '-'} entries={len(files_all)}",
            file=stream,
            flush=True,
        )

        allow = None
        if list_file:
            raw = json.loads(Path(list_file).read_text(encoding="utf-8"))
            entries = raw.get("files", raw) if isinstance(raw, dict) else raw
            allow = {e["key"] if isinstance(e, dict) else str(e) for e in entries}
        files = [
            e
            for e in files_all
            if (allow is None or e["key"] in allow) and (only is None or only in e["key"])
        ]
        if limit is not None:
            files = files[:limit]
        planned = sum(int(e.get("size") or 0) for e in files)
        print(
            f"[download] selected {len(files)}/{len(files_all)} entries, {planned / 2**20:.1f} MiB",
            file=stream,
            flush=True,
        )

        has_bp = any(e["key"].endswith("/bundle_pass.zson") for e in files_all)
        if has_bp:
            cur, prev = cdn.bundle_pass(srv, prefix, files_all, build_key, mk, salt)
            secrets = [cur, prev, build_key, ""]
            print(f"[download] bundle_pass current={cur!r} previous={prev!r}", file=stream, flush=True)
        else:
            cur, prev = "", ""
            secrets = [] if era in ("legacy-json", "2021") else [build_key, ""]
            msg = (
                "[download] no bundle_pass: legacy era, v2 skipped"
                if era in ("legacy-json", "2021")
                else "[download] no bundle_pass entry: v2 falls back to BuildKey/empty"
            )
            print(msg, file=stream, flush=True)

        dec_dir = out / "dec"
        raw_dir = out / "raw"
        ckpt_path = out / CHECKPOINT_FILE

        done_map: dict[str, dict] = {}
        used: set[str] = set()
        if not dry and resume and not force:
            done_map, used = _load_checkpoint(ckpt_path, dec_dir)

        todo = []
        skipped = 0
        for e in files:
            prev_rec = done_map.get(e["key"])
            if prev_rec and prev_rec.get("hash", "") == (e.get("hash") or ""):
                skipped += 1
            else:
                todo.append(e)

        todo_bytes = sum(int(e.get("size") or 0) for e in todo)
        report: dict = {
            "resource_hash": resource_hash,
            "build_key": build_key,
            "prefix": prefix,
            "resource_key": rk,
            "cdn_host": cdn_host or cdn.CDN_HOST,
            "era": era,
            "entries_total": len(files_all),
            "entries_selected": len(files),
            "planned_bytes": planned,
            "skipped": skipped,
            "ok": 0,
            "failed": 0,
            "plaintext": 0,
            "text": 0,
            "protobuf": 0,
            "v2": 0,
            "legacy": 0,
            "hash_mismatch": 0,
            "bytes_in": 0,
            "bytes_out": 0,
            "elapsed_s": 0.0,
            "dry": dry,
            "failures": [],
        }
        if dry:
            report["elapsed_s"] = round(time.time() - t0, 1)
            return report

        dec_dir.mkdir(parents=True, exist_ok=True)
        if force and ckpt_path.exists():
            ckpt_path.unlink()

        try:
            free = shutil.disk_usage(dec_dir).free
            if todo_bytes > 0 and free < int(todo_bytes * 1.1):
                print(
                    f"[download] warning: low disk space ({free / 2**30:.2f} GiB free, "
                    f"need ~{todo_bytes / 2**30:.2f} GiB)",
                    file=stream,
                    flush=True,
                )
        except OSError:
            pass

        if skipped:
            print(
                f"[download] resuming: {skipped} already complete, {len(todo)} remaining ({todo_bytes / 2**20:.1f} MiB)",
                file=stream,
                flush=True,
            )

        (out / "manifest.json").write_text(
            json.dumps(
                {
                    "resource_hash": resource_hash,
                    "build_key": build_key,
                    "prefix": prefix,
                    "resource_key": rk,
                    "cdn_host": cdn_host or cdn.CDN_HOST,
                    "era": era,
                    "files": files,
                },
                ensure_ascii=False,
                indent=1,
            ),
            encoding="utf-8",
        )
        (out / "bundle_pass.json").write_text(
            json.dumps({"current": cur, "previous": prev}, ensure_ascii=False, indent=1),
            encoding="utf-8",
        )

        lock = threading.Lock()
        all_failures: list[dict] = []
        last_log = [time.time()]
        processed = [0]

        def process_one(e: dict) -> None:
            key = e["key"]
            expected_hash = (e.get("hash") or "").upper()
            raw_candidate = raw_dir / key.replace("\\", "/").replace("/", "_")
            data: bytes | None = None
            if resume and not force and raw_candidate.is_file() and expected_hash:
                cached = raw_candidate.read_bytes()
                if sha1u(cached) == expected_hash:
                    data = cached
            if data is None:
                try:
                    data = cdn.download_entry(srv, prefix, e)
                except Exception as ex:
                    with lock:
                        report["failed"] += 1
                        fail_rec = {"key": key, "hash": e.get("hash"), "reason": f"download failed: {ex}"}
                        all_failures.append(fail_rec)
                        if len(report["failures"]) < 200:
                            report["failures"].append(fail_rec)
                        print(f"  DL FAIL {key}: {ex}", file=stream, flush=True)
                    return

            actual_hash = sha1u(data)
            mismatch = bool(expected_hash and expected_hash != actual_hash)
            pt, kind, scheme = decrypt_entry(data, key, secrets, mk, salt, encrypted=era != "2021")
            if pt is None:
                _save_raw(raw_dir, key, data)
                with lock:
                    report["bytes_in"] += len(data)
                    if mismatch:
                        report["hash_mismatch"] += 1
                    report["failed"] += 1
                    fail_rec = {"key": key, "hash": e.get("hash"), "reason": "decrypt failed"}
                    all_failures.append(fail_rec)
                    if len(report["failures"]) < 200:
                        report["failures"].append(fail_rec)
                    print(f"  DEC FAIL {key}", file=stream, flush=True)
                return

            if keep_raw:
                _save_raw(raw_dir, key, data)

            written_rel: list[str] = []
            if kind == "zip" and key.lower().endswith(ZESON_SUFFIXES):
                inner_items = cdn.extract_zeson(pt)
                with lock:
                    targets = [( _unique_path(dec_dir, nm, used), blob) for nm, blob in inner_items.items()]
                for dst, blob in targets:
                    _write_atomic(dst, blob)
                    written_rel.append(dst.relative_to(dec_dir).as_posix())
            elif kind == "text":
                base = key.replace("\\", "/").rsplit("/", 1)[-1]
                with lock:
                    name = _unique_name(base, used)
                dst = dec_dir / name
                _write_atomic(dst, pt)
                written_rel.append(name)
            elif kind == "protobuf":
                base = key.replace("\\", "/").rsplit("/", 1)[-1] + ".bin"
                with lock:
                    name = _unique_name(base, used)
                dst = dec_dir / "protobuf" / name
                _write_atomic(dst, pt)
                written_rel.append(f"protobuf/{name}")
            else:
                target_base = gpart_of(key) + CONTAINER_SUFFIX.get(kind, "")
                with lock:
                    name = _unique_name(target_base, used)
                dst = dec_dir / name
                _write_atomic(dst, pt)
                written_rel.append(name)

            with lock:
                report["bytes_in"] += len(data)
                if mismatch:
                    report["hash_mismatch"] += 1
                    print(f"  HASH MISMATCH {key}", file=stream, flush=True)
                report["ok"] += 1
                report[scheme] += 1
                if kind == "text":
                    report["text"] += 1
                elif kind == "protobuf":
                    report["protobuf"] += 1
                report["bytes_out"] += len(pt)
                ckpt_fh.write(
                    json.dumps(
                        {"key": key, "hash": e.get("hash") or "", "outputs": written_rel},
                        ensure_ascii=False,
                    )
                    + "\n"
                )

        with open(ckpt_path, "a", encoding="utf-8", buffering=1) as ckpt_fh:
            if jobs == 1 or len(todo) <= 1:
                for e in todo:
                    process_one(e)
                    processed[0] += 1
                    now = time.time()
                    if processed[0] % 100 == 0 or (now - last_log[0] >= 2.0 and processed[0] < len(todo)):
                        last_log[0] = now
                        el = max(1e-6, now - t0)
                        rate = report["bytes_in"] / el / 2**20
                        print(
                            f"  ...{processed[0]}/{len(todo)} ({report['bytes_in']/2**20:.1f}/{todo_bytes/2**20:.1f} MiB, "
                            f"{rate:.1f} MiB/s) ok={report['ok']} fail={report['failed']}",
                            file=stream,
                            flush=True,
                        )
            else:
                with ThreadPoolExecutor(max_workers=jobs) as pool:
                    futs = [pool.submit(process_one, e) for e in todo]
                    for fut in as_completed(futs):
                        fut.result()
                        processed[0] += 1
                        now = time.time()
                        if processed[0] % 100 == 0 or (now - last_log[0] >= 2.0 and processed[0] < len(todo)):
                            last_log[0] = now
                            el = max(1e-6, now - t0)
                            rate = report["bytes_in"] / el / 2**20
                            eta = (todo_bytes - report["bytes_in"]) / max(1.0, report["bytes_in"] / el) if report["bytes_in"] > 0 else 0
                            print(
                                f"  ...{processed[0]}/{len(todo)} ({report['bytes_in']/2**20:.1f}/{todo_bytes/2**20:.1f} MiB, "
                                f"{rate:.1f} MiB/s, ETA ~{eta:.0f}s) ok={report['ok']} fail={report['failed']}",
                                file=stream,
                                flush=True,
                            )

    if all_failures:
        (out / "failures.json").write_text(
            json.dumps(all_failures, ensure_ascii=False, indent=1), encoding="utf-8"
        )
    elif (out / "failures.json").exists():
        (out / "failures.json").unlink()

    report["elapsed_s"] = round(time.time() - t0, 1)
    (out / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print(
        f"[download] done: ok={report['ok']} skipped={report['skipped']} fail={report['failed']} "
        f"({report['plaintext']} plaintext / {report['v2']} v2 / {report['legacy']} legacy, "
        f"{report['text']} text, {report['protobuf']} protobuf)",
        file=stream,
        flush=True,
    )

    if extract and (report["ok"] > 0 or report["skipped"] > 0):
        from .extract_dec import extract_dec_dir

        ex_out = Path(extract_out) if extract_out else (out / "extracted")
        print(f"[download] extracting dec/ -> {ex_out} (layout={layout}) ...", file=stream, flush=True)
        report["extract"] = extract_dec_dir(
            dec_dir,
            ex_out,
            jobs=extract_jobs,
            layout=layout,
            export_spine=export_spine,
            log_stream=stream,
        )

    return report

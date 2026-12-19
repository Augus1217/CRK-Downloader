"""ck-downloader CLI."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .domain.formats import ALL_ASSET_TYPES

TYPE_CHOICES = [*ALL_ASSET_TYPES, "all"]


def _hex_bytes(value: str) -> bytes:
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a hex string: {value!r}") from None


def _expand_types(values: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    if "all" in values:
        return ALL_ASSET_TYPES
    return tuple(dict.fromkeys(values))


def _dump_json(obj) -> None:
    print(json.dumps(obj, indent=1, ensure_ascii=False))


def _log_stream(json_mode: bool):
    return sys.stderr if json_mode else sys.stdout


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ck-downloader",
        description="CookieRun: Kingdom asset downloader/extractor (XAPK/APKM/APK/IPA + DevPlay CDN)",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    # ---- versions
    pv = sub.add_parser("versions", help="list built-in public versions and historical CDN roots")
    pv.add_argument("--era", choices=("2021", "legacy-json", "zip"), default=None, help="filter by CDN era")
    pv.add_argument("--json", action="store_true", help="output JSON")

    # ---- resolve
    pr = sub.add_parser("resolve", help="resolve resource_hash / BuildKey / CDN host from version or APK/XAPK/APKM")
    pr.add_argument("--version", "-v", default=None, help="game version or alias (e.g. latest, 7.11.202, 2021, 3.11)")
    pr.add_argument("--from-apk", "-a", default=None, help="extract version + compat key + BuildKey from .apk/.xapk/.apkm")
    pr.add_argument("--resource-hash", "-rh", default=None, help="explicit CDN resource hash")
    pr.add_argument("--build-key", "-bk", default=None, help="override BuildKey")
    pr.add_argument("--prefix", default=None, help="override 40-hex index prefix")
    pr.add_argument("--cdn-host", default=None, help="override CDN hostname")
    pr.add_argument("--compat-key", default=None, help="override VersionCompatibilityKey (7.9+)")
    pr.add_argument("--platform", choices=("ios", "android"), default=None)
    pr.add_argument("--registry-host", default="account.prod.devsisters.cloud")
    pr.add_argument("--live", action="store_true", help="query DevPlay /v4/metadata instead of using the local catalog")
    pr.add_argument("--probe", action="store_true", help="also fetch the CDN manifest and report entry count / size")
    pr.add_argument("--json", action="store_true", help="output JSON")

    # ---- buildkey
    pb = sub.add_parser("buildkey", help="extract BuildKey (and Android compat key) from APK/XAPK/APKM/global-metadata.dat")
    pb.add_argument("path", help="path to .apk, .xapk, .apkm, unpacked dir, or global-metadata.dat")
    pb.add_argument("--json", action="store_true", help="output JSON")

    # ---- download
    pd = sub.add_parser("download", help="download + decrypt assets from the DevPlay CDN (with concurrency & resume)")
    pd.add_argument("--resource-hash", "-rh", default=None, help="resource hash (e.g. w76yP7voHX1E6yxO)")
    pd.add_argument("--version", "-v", default=None, help="version or alias (e.g. latest, 7.11.202, 7.0.001, 2021, 3.11)")
    pd.add_argument("--from-apk", "-a", default=None, help="auto-read version, compat key & BuildKey from .apk/.xapk/.apkm")
    pd.add_argument("--build-key", "-bk", default=None, help="per-version BuildKey")
    pd.add_argument("--prefix", default=None, help="pre-computed index prefix (40 hex) for Wayback/legacy roots")
    pd.add_argument("--cdn-host", default=None, help="CDN hostname (default static.devscdn.com; e.g. static-stg.devscdn.com)")
    pd.add_argument("--compat-key", default=None, help="VersionCompatibilityKey override when querying /v4/metadata")
    pd.add_argument("--platform", choices=("ios", "android"), default=None)
    pd.add_argument("--out", "-o", default="cdndownload", help="output dir (dec/ + manifest.json + report.json)")
    pd.add_argument("--only", default=None, help="only entries whose key contains this substring")
    pd.add_argument("--list", "-l", default=None, help="JSON file with entries ({key,hash,size}) or bare keys to restrict to")
    pd.add_argument("--limit", type=int, default=None, help="process only the first N entries")
    pd.add_argument("--jobs", "-j", type=int, default=8, help="concurrent HTTP download workers (default: 8)")
    pd.add_argument("--retries", type=int, default=3, help="per-file HTTP retries on transient errors (default: 3)")
    pd.add_argument("--no-resume", action="store_true", help="do not skip entries already verified in _download_done.jsonl")
    pd.add_argument("--force", action="store_true", help="ignore checkpoint and re-download everything")
    pd.add_argument("--mk", type=_hex_bytes, default=None, help="MK hex override (64 hex chars)")
    pd.add_argument("--salt", type=_hex_bytes, default=None, help="EpochSalt hex override (32 hex chars)")
    pd.add_argument("--dry", action="store_true", help="fetch the manifest and report the plan, download nothing")
    pd.add_argument("--keep-raw", action="store_true", help="also keep ciphertext under raw/")
    pd.add_argument("--extract", action="store_true", help="automatically run extract-dec after download finishes")
    pd.add_argument("--extract-out", default=None, help="output directory for --extract (default: <out>/extracted)")
    pd.add_argument("--layout", "-L", choices=("type", "bundle"), default="type", help="asset layout for --extract")
    pd.add_argument("--extract-jobs", type=int, default=6, help="worker processes for --extract (default: 6)")
    pd.add_argument("--export-spine", action="store_true", help="merge multi-page Spine .atlas files when extracting")
    pd.add_argument("--json", action="store_true", help="output JSON report (progress logs move to stderr)")

    # ---- extract-dec
    pxd = sub.add_parser("extract-dec", help="extract decrypted dec/ containers into PNG/OGG/MP4/OBJ/Spine/JSON")
    pxd.add_argument("dec_dir", help="path to decrypted container directory (e.g. cdndownload/dec)")
    pxd.add_argument("out_dir", help="output directory for extracted assets")
    pxd.add_argument("--jobs", "-j", type=int, default=6, help="worker processes (default: 6)")
    pxd.add_argument("--only", default=None, help="filename substring filter")
    pxd.add_argument("--type", "-rt", nargs="*", default=None, choices=TYPE_CHOICES, help="select specific asset types (or 'all')")
    pxd.add_argument("--no-images", action="store_true")
    pxd.add_argument("--no-sprites", action="store_true")
    pxd.add_argument("--no-audio", action="store_true")
    pxd.add_argument("--no-video", action="store_true")
    pxd.add_argument("--no-text", action="store_true")
    pxd.add_argument("--no-meshes", action="store_true")
    pxd.add_argument("--no-mono", action="store_true")
    pxd.add_argument("--only-mono", action="store_true", help="only export MonoBehaviour JSONs")
    pxd.add_argument("--layout", "-L", choices=("type", "bundle"), default="type", help="type=by category; bundle=per container")
    pxd.add_argument("--export-spine", action="store_true", help="merge multi-page Spine .atlas files")
    pxd.add_argument("--json", action="store_true", help="output JSON stats")

    # ---- extract
    pe = sub.add_parser("extract", help="decrypt + extract all assets from an XAPK / APKM / APK")
    pe.add_argument("--xapk", "-x", required=True, help="path to .xapk, .apkm, .apks, .apk, or extracted dir")
    pe.add_argument("--out", "-o", default="Extracted", help="output directory")
    pe.add_argument("--work", "-w", default=None, help="working dir for temp unpacked APKs (default: <out>/_work)")
    pe.add_argument("--type", "-rt", nargs="*", default=["texture", "sprite", "text"], choices=TYPE_CHOICES,
                    help="Unity asset types to extract (default: texture sprite text; pass 'all' for everything)")
    pe.add_argument("--search", "-s", nargs="*", default=None, help="keyword filter (any-match)")
    pe.add_argument("--limit", "-l", type=int, default=None, help="process only first N records")
    pe.add_argument("--layout", "-L", choices=("type", "bundle"), default="type", help="type=by category; bundle=per container")
    pe.add_argument("--jobs", "-j", type=int, default=6, help="worker processes (default: 6)")
    pe.add_argument("--with-mono", action="store_true", help="also export MonoBehaviour JSONs")
    pe.add_argument("--save-raw", action="store_true", help="save encrypted container payloads")
    pe.add_argument("--save-dec", action="store_true", help="keep decrypted dec/ containers")
    pe.add_argument("--export-spine", action="store_true", help="merge multi-page Spine .atlas files")
    pe.add_argument("--json", action="store_true", help="output JSON")

    # ---- index
    pi = sub.add_parser("index", help="build searchable asset/cookie/localization index (from extracted/CDN dir or package)")
    pi.add_argument("--extract-dir", "-ed", "--out", "-o", dest="extract_dir", default="Extracted",
                    help="target directory containing extracted assets, dec/, or indexes (default: Extracted)")
    pi.add_argument("--xapk", "-x", default=None, help="optional .xapk/.apkm/.apk source (not required for CDN/extracted dirs)")
    pi.add_argument("--work", "-w", default=None, help="working dir if --xapk is given")
    pi.add_argument("--no-names", action="store_true", help="skip the UnityPy object-name pass (faster)")
    pi.add_argument("--no-localization", action="store_true", help="skip the localization string-table pass")
    pi.add_argument("--json", action="store_true", help="output JSON summary")

    # ---- search
    ps = sub.add_parser("search", help="search cookies, bundles, linker GUIDs, and localized strings")
    ps.add_argument("terms", nargs="+", help="search keywords (cookie name, cookieNNNN, bundle name, or text)")
    ps.add_argument("--index-dir", "-i", default=None, help="index dir (auto-checks Extracted/index and cdndownload/index)")
    ps.add_argument("--limit", "-l", type=int, default=40)
    ps.add_argument("--no-strings", action="store_true", help="skip localization hits")
    ps.add_argument("--json", action="store_true", help="output JSON")

    # ---- diff
    pdf = sub.add_parser("diff", help="compare two CDN manifest.json files and export an incremental --list JSON")
    pdf.add_argument("old_manifest", help="older manifest.json")
    pdf.add_argument("new_manifest", help="newer manifest.json")
    pdf.add_argument("--missing-only", action="store_true", help="write entries removed since old_manifest (for restoration)")
    pdf.add_argument("--show", type=int, default=0, help="print up to N added/removed/changed keys")
    pdf.add_argument("--out", "-o", default=None, help="write JSON list consumable by `download --list`")
    pdf.add_argument("--json", action="store_true", help="output JSON")

    # ---- spine
    psp = sub.add_parser("spine", help="merge multi-page Spine .atlas files for Spine Skeleton Viewer")
    psp.add_argument("dirs", nargs="+", help="directories containing .skel + .atlas files")
    psp.add_argument("--all", action="store_true", help="recursively process subdirectories containing *.skel")
    psp.add_argument("--json", action="store_true", help="output JSON")

    # ---- find-roots
    pfr = sub.add_parser("find-roots", help="discover historical DevPlay CDN roots via Wayback Machine CDX")
    pfr.add_argument("--verify", action="store_true", help="check liveness and read manifest sizes for unknown roots")
    pfr.add_argument("--out", "-o", default=None, help="write scan JSON to path")
    pfr.add_argument("--fail-on-new", action="store_true", help="exit 1 if a new live root is found")
    pfr.add_argument("--json", action="store_true", help="output JSON")

    # ---- probe-registry
    ppr = sub.add_parser("probe-registry", help="query DevPlay /v4/metadata registry for registered roots")
    ppr.add_argument("versions", nargs="*", help="specific versions; default scans built-in version grid")
    ppr.add_argument("--host", default="account.qa.devsisters.cloud", help="registry host (qa or prod)")
    ppr.add_argument("--threads", "-j", type=int, default=3)
    ppr.add_argument("--delay", type=float, default=0.3, help="per-worker delay seconds (default: 0.3)")
    ppr.add_argument("--verify", action="store_true", help="probe CDN liveness for hits")
    ppr.add_argument("--out", "-o", default=None, help="optional JSON output file")
    ppr.add_argument("--json", action="store_true", help="output JSON")

    # ---- sync
    psn = sub.add_parser("sync", help="CI entry point: fetch latest XAPK from APKPure + extract + index + diff")
    psn.add_argument("--out", "-o", default="CKMirror", help="mirror root directory")
    psn.add_argument("--xapk", "-x", default=None, help="use a local XAPK/APKM/APK instead of fetching from APKPure")
    psn.add_argument("--work", "-w", default=None)
    psn.add_argument("--type", "-rt", nargs="*", default=["text"], choices=TYPE_CHOICES,
                     help="Unity asset types (default: text)")
    psn.add_argument("--force-download", action="store_true", help="re-download even if cached")
    psn.add_argument("--keep-xapk", action="store_true", help="keep the fetched XAPK")
    psn.add_argument("--json", action="store_true", help="output JSON")

    # ---- ingest
    ping = sub.add_parser("ingest", help="ingest an adb-pulled device cache (no root needed)")
    ping.add_argument("--pulled-dir", "-pd", required=True, help="dir from `adb pull /sdcard/Android/data/com.devsisters.ck`")
    ping.add_argument("--out", "-o", default="Extracted")
    ping.add_argument("--type", "-rt", nargs="*", default=["texture", "sprite", "text"], choices=TYPE_CHOICES)
    ping.add_argument("--search", "-s", nargs="*", default=None)
    ping.add_argument("--limit", "-l", type=int, default=None)
    ping.add_argument("--layout", "-L", choices=("type", "bundle"), default="type")
    ping.add_argument("--jobs", "-j", type=int, default=6)
    ping.add_argument("--json", action="store_true", help="output JSON")

    # ---- ipa
    pip = sub.add_parser("ipa", help="extract from an iOS App Store IPA (~3.9 GB, full asset set)")
    pip.add_argument("--ipa-file", "-if", required=True, help="path to the downloaded .ipa")
    pip.add_argument("--out", "-o", default="Extracted")
    pip.add_argument("--type", "-rt", nargs="*", default=["texture", "sprite", "text"], choices=TYPE_CHOICES)
    pip.add_argument("--search", "-s", nargs="*", default=None)
    pip.add_argument("--limit", "-l", type=int, default=None)
    pip.add_argument("--layout", "-L", choices=("type", "bundle"), default="type")
    pip.add_argument("--jobs", "-j", type=int, default=6)
    pip.add_argument("--save-dec", action="store_true")
    pip.add_argument("--export-spine", action="store_true")
    pip.add_argument("--json", action="store_true", help="output JSON")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    json_mode = bool(getattr(args, "json", False))
    stream = _log_stream(json_mode)

    try:
        if args.cmd == "versions":
            from .application.catalog_ops import list_versions

            entries = [e.to_dict() for e in list_versions(era=args.era)]
            if json_mode:
                _dump_json(entries)
            else:
                print(f"{'VERSION':10s} {'ERA':11s} {'PLAT':7s} {'RESOURCE_HASH':18s} {'HOST':22s} ALIASES")
                for e in entries:
                    aliases = ",".join(e["aliases"])
                    print(
                        f"{e['version']:10s} {e['era']:11s} {e['platform']:7s} "
                        f"{e['resource_hash']:18s} {e['cdn_host']:22s} {aliases}"
                    )
            return 0

        if args.cmd == "resolve":
            from .application.catalog_ops import resolve_target

            res = resolve_target(
                version=args.version,
                from_apk=Path(args.from_apk) if args.from_apk else None,
                resource_hash=args.resource_hash,
                build_key=args.build_key,
                prefix=args.prefix,
                cdn_host=args.cdn_host,
                compat_key=args.compat_key,
                platform=args.platform,
                registry_host=args.registry_host,
                live=args.live,
                probe_manifest=args.probe,
            )
            if json_mode:
                _dump_json(res.to_dict())
            else:
                for k, v in res.to_dict().items():
                    if v not in (None, ""):
                        print(f"{k}: {v}")
            return 0

        if args.cmd == "buildkey":
            from .application.catalog_ops import inspect_package

            info = inspect_package(Path(args.path))
            if json_mode:
                _dump_json(info.to_dict())
            else:
                for k, v in info.to_dict().items():
                    if v is not None:
                        print(f"{k}: {v}")
            return 0 if (info.build_key or info.compat_key or info.version_name) else 1

        if args.cmd == "download":
            from .application.catalog_ops import resolve_target
            from .application.download import run_download

            target = resolve_target(
                version=args.version,
                from_apk=Path(args.from_apk) if args.from_apk else None,
                resource_hash=args.resource_hash,
                build_key=args.build_key,
                prefix=args.prefix,
                cdn_host=args.cdn_host,
                compat_key=args.compat_key,
                platform=args.platform,
            )
            if not json_mode and (args.version or args.from_apk):
                print(
                    f"[resolve] version={target.version or '?'} rh={target.resource_hash} "
                    f"host={target.cdn_host} source={target.source}",
                    file=stream,
                )
            report = run_download(
                target.resource_hash,
                Path(args.out),
                build_key=target.build_key,
                prefix=target.prefix,
                mk=args.mk,
                salt=args.salt,
                only=args.only,
                list_file=args.list,
                limit=args.limit,
                dry=args.dry,
                keep_raw=args.keep_raw,
                cdn_host=target.cdn_host,
                jobs=args.jobs,
                retries=args.retries,
                resume=not args.no_resume,
                force=args.force,
                extract=args.extract,
                extract_out=Path(args.extract_out) if args.extract_out else None,
                layout=args.layout,
                extract_jobs=args.extract_jobs,
                export_spine=args.export_spine,
                log_stream=stream,
            )
            if json_mode:
                _dump_json(report)
            else:
                print("\n==== DOWNLOAD RESULT ====")
                for k in (
                    "era",
                    "entries_total",
                    "entries_selected",
                    "planned_bytes",
                    "skipped",
                    "ok",
                    "failed",
                    "plaintext",
                    "text",
                    "protobuf",
                    "v2",
                    "legacy",
                    "hash_mismatch",
                    "bytes_in",
                    "bytes_out",
                    "elapsed_s",
                ):
                    print(f"{k}: {report[k]}")
            return 1 if report["failed"] > 0 else 0

        if args.cmd == "extract-dec":
            from .application.extract_dec import extract_dec_dir

            types = _expand_types(args.type) if args.type is not None else None
            stats = extract_dec_dir(
                Path(args.dec_dir),
                Path(args.out_dir),
                jobs=args.jobs,
                only=args.only,
                types=types,
                no_images=args.no_images,
                no_sprites=args.no_sprites,
                no_audio=args.no_audio,
                no_video=args.no_video,
                no_text=args.no_text,
                no_meshes=args.no_meshes,
                no_mono=args.no_mono,
                only_mono=args.only_mono,
                layout=args.layout,
                export_spine=args.export_spine,
                log_stream=stream,
            )
            if json_mode:
                _dump_json(stats)
            return 1 if stats.get("hard_fail", 0) > 0 else 0

        if args.cmd == "extract":
            from .application.extract import run_extract

            stats = run_extract(
                Path(args.xapk),
                out_dir=Path(args.out),
                work_dir=Path(args.work) if args.work else None,
                types=_expand_types(args.type),
                search=args.search,
                limit=args.limit,
                save_raw=args.save_raw,
                save_dec=args.save_dec,
                layout=args.layout,
                jobs=args.jobs,
                no_mono=not args.with_mono,
                export_spine=args.export_spine,
                log_stream=stream,
            )
            if json_mode:
                _dump_json(stats)
            else:
                print("\n==== RESULT ====")
                for k, v in stats.items():
                    if k != "extract":
                        print(f"{k}: {v}")
            return 1 if stats.get("extract", {}).get("hard_fail", 0) > 0 else 0

        if args.cmd == "index":
            from .application.indexer import build_index

            result = build_index(
                Path(args.extract_dir),
                xapk_path=Path(args.xapk) if args.xapk else None,
                work_dir=Path(args.work) if args.work else None,
                with_names=not args.no_names,
                with_localization=not args.no_localization,
                log_stream=stream,
            )
            summary = {
                "bundles": len(result["bundles"]),
                "labels": len(result["labels"]),
                "linker": len(result["linker"]),
                "cookies": len(result["cookies"]),
                "loc_files": len(result["localization"].get("files", {})),
                "loc_strings": len(result["localization"].get("strings", {})),
                "asset_bundles_with_names": len(result["assets"]),
                "index_path": str(Path(args.extract_dir) / "index" / "asset_index.json"),
            }
            if json_mode:
                _dump_json(summary)
            else:
                print(
                    f"bundles: {summary['bundles']}  labels: {summary['labels']}  "
                    f"linker: {summary['linker']}  cookies: {summary['cookies']}  "
                    f"loc-files: {summary['loc_files']}  loc-strings: {summary['loc_strings']}  "
                    f"asset-bundles-with-names: {summary['asset_bundles_with_names']}"
                )
            return 0

        if args.cmd == "search":
            from .application.indexer import search

            if args.index_dir:
                idx_dir = Path(args.index_dir)
            else:
                idx_dir = next(
                    (
                        cand
                        for cand in (Path("Extracted/index"), Path("cdndownload/index"))
                        if (cand / "asset_index.json").exists()
                    ),
                    Path("Extracted/index"),
                )
            hits = search(idx_dir, args.terms, args.limit, with_localization=not args.no_strings)
            if json_mode:
                _dump_json(hits)
            else:
                print(
                    f"matches: cookies={hits['counts']['cookies']} bundles={hits['counts']['bundles']} "
                    f"linker={hits['counts']['linker']} strings={hits['counts']['strings']}"
                )
                for c in hits["cookies"]:
                    nm = c["names"].get("en") or c["names"].get("zh-Hant") or next(iter(c["names"].values()), "")
                    print(f"  [cookie] {c['id']:12s} {nm:28s} bundles={len(c['bundles'])} {c['bundles'][:3]}")
                for b in hits["bundles"]:
                    print(f"  [bundle] {b['name']:40s} files={b['files']} labels={b['labels'][:3]}")
                for lk in hits["linker"]:
                    print(f"  [linker] {lk['guid']} -> {lk['name']}")
                for st in hits["strings"]:
                    sample_val = st["values"].get("en") or next(iter(st["values"].values()), "")
                    print(f"  [string] {st['key']} = {str(sample_val)[:100]!r}")
            return 0

        if args.cmd == "diff":
            from .application.diffing import diff_manifests

            res = diff_manifests(
                Path(args.old_manifest),
                Path(args.new_manifest),
                missing_only=args.missing_only,
                out_file=Path(args.out) if args.out else None,
            )
            if json_mode:
                _dump_json(res)
            else:
                print(f"old={res['old_total']} new={res['new_total']} common={res['common']}")
                print(f"  removed={len(res['only_old'])} ({res['bytes_removed'] / 2**20:.1f} MiB)")
                print(f"  added  ={len(res['only_new'])} ({res['bytes_added'] / 2**20:.1f} MiB)")
                print(f"  changed={len(res['changed'])} ({res['bytes_changed'] / 2**20:.1f} MiB)")
                if args.show:
                    for k in res["only_old"][: args.show]:
                        print("  -", k)
                    for k in res["only_new"][: args.show]:
                        print("  +", k)
                    for k in res["changed"][: args.show]:
                        print("  ~", k)
                if res["out_file"]:
                    print(f"written: {res['out_file']}")
            return 0

        if args.cmd == "spine":
            from .application.spine import export_spine_atlases

            res = export_spine_atlases([Path(d) for d in args.dirs], recursive=args.all)
            if json_mode:
                _dump_json(res)
            else:
                for it in res["items"]:
                    if it["status"] == "ok":
                        miss = f" (missing: {it['missing_pages']})" if it["missing_pages"] else ""
                        print(f"[ok] {it['out']} pages={len(it['pages'])}{miss}")
                    else:
                        print(f"[skip] {it['dir']}/{it['skel']}: {it.get('reason', '')}")
                print(f"done: dirs={res['dirs']} ok={res['ok']} skipped={res['skipped']}")
            return 0

        if args.cmd == "find-roots":
            from .application.roots import discover_roots

            res = discover_roots(verify=args.verify, out_file=Path(args.out) if args.out else None)
            if json_mode:
                _dump_json(res)
            else:
                print(f"captures={res['captures']} roots={res['roots_total']} known={res['known']} new_live={res['new_live']}")
                for r in res["roots"]:
                    tag = "known" if r["known"] else ("LIVE-NEW" if r.get("live") else "new")
                    extra = f" entries={r['entries']}" if r.get("entries") else ""
                    print(f"  {tag:9s} {r['root']:18s} {r['first'][:8]}..{r['last'][:8]} prefixes={len(r['prefixes'])}{extra}")
            return 1 if (args.fail_on_new and res["new_live"]) else 0

        if args.cmd == "probe-registry":
            from .application.catalog_ops import probe_registry

            rows = probe_registry(
                args.versions or None,
                host=args.host,
                threads=args.threads,
                delay_s=args.delay,
                verify=args.verify,
                log=(lambda m: print(m, file=stream, flush=True)),
            )
            if args.out:
                Path(args.out).write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
            hits = [r for r in rows if r["resource_hash"]]
            if json_mode:
                _dump_json({"host": args.host, "queries": len(rows), "hits": hits})
            else:
                print(f"done: {len(rows)} queries, {len(hits)} live root(s)")
                for r in hits:
                    print(f"  {r['version']:10s} {r['platform']:8s} {r['resource_hash']:18s} {r.get('endpoints')}")
            return 0

        if args.cmd == "sync":
            from .application.sync import run_sync

            result = run_sync(
                Path(args.out),
                xapk_path=Path(args.xapk) if args.xapk else None,
                work_dir=Path(args.work) if args.work else None,
                types=_expand_types(args.type),
                force_download=args.force_download,
                keep_xapk=args.keep_xapk,
            )
            if json_mode:
                _dump_json(result)
            else:
                print("\n==== SYNC RESULT ====")
                print(f"added:   {len(result['added'])} {result['added'][:5] if result['added'] else ''}")
                print(f"changed: {len(result['changed'])}")
                print(f"removed: {len(result['removed'])}")
            return 0

        if args.cmd == "ingest":
            from .application.ingest import run_ingest

            stats = run_ingest(
                Path(args.pulled_dir),
                Path(args.out),
                types=_expand_types(args.type),
                search=args.search,
                limit=args.limit,
                layout=args.layout,
                jobs=args.jobs,
                log_stream=stream,
            )
            if json_mode:
                _dump_json(stats)
            else:
                print("\n==== INGEST RESULT ====")
                for k, v in stats.items():
                    if k != "extract":
                        print(f"{k}: {v}")
            return 0

        if args.cmd == "ipa":
            from .application.ipa import run_ipa

            stats = run_ipa(
                Path(args.ipa_file),
                Path(args.out),
                types=_expand_types(args.type),
                search=args.search,
                limit=args.limit,
                save_dec=args.save_dec,
                layout=args.layout,
                jobs=args.jobs,
                export_spine=args.export_spine,
                log_stream=stream,
            )
            if json_mode:
                _dump_json(stats)
            else:
                print("\n==== IPA EXTRACT RESULT ====")
                for k, v in stats.items():
                    if k != "extract":
                        print(f"{k}: {v}")
            return 0
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

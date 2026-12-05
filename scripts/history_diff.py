#!/usr/bin/env python3
"""CRK CDN 歷史版本回溯：拉任意版本的 manifest 並比對差異。

CDN 保留歷史版本的完整端點：只要知道 (resource_hash, BuildKey) 就能拉出
該版本的 metadata.zip（完整清單），並下載任何當時存在過的檔案——包括
後來被移除的活動檔。

用法:
  # 拉某歷史版本的 manifest 存檔
  python3 history_diff.py fetch MVVauiRBMCNE0lJd --build-key de5c33f6-... --out m79.json

  # 比對兩版 manifest，產出「舊版有、新版沒有」的清單（可餵 cdn_pipeline --list）
  python3 history_diff.py diff m79.json cdn_manifest.json --missing-only --out restore_list.json
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import urllib.request
import zipfile

SRV_TPL = 'https://static.devscdn.com/ck/resource/{rh}'
ZIP_PW_SALT = '1u05t4Obdu+YxKapFTxDZA=='

# 已知版本（resource_hash ↔ 版本 ↔ BuildKey）
KNOWN = {
    'MVVauiRBMCNE0lJd': {'ver': '7.9', 'rk': 'patch-data-08c2f1-9d805f-bc2a61',
                         'bk': 'de5c33f6-3fa3-4f8a-aa2f-159017d7dc52'},
    'Ui8B1i7Wu3oJl2ro': {'ver': '7.11', 'rk': 'patch-data-dc6cec-23bd7b-39c076',
                         'bk': 'bda24e6c-a05c-4687-b82e-39d886b5d3fa'},
}


def sha1u(b: bytes) -> str:
    return hashlib.sha1(b).hexdigest().upper()


def http_get(url: str, timeout: int = 120) -> bytes:
    return urllib.request.urlopen(url, timeout=timeout).read()


def fetch_manifest(rh: str, build_key: str, rk: str | None = None) -> list[dict]:
    """拉歷史版本的 metadata.zip，解出 manifest files 清單。"""
    srv = SRV_TPL.format(rh=rh)
    if rk is None:
        rk = json.loads(http_get(f'{srv}/resourceKey.json').decode())
    prefix = '/' + sha1u((rk + build_key).encode())
    meta_url = f'{srv}/index{prefix}/metadata.zip'
    print(f'GET {meta_url}', file=sys.stderr)
    zbytes = http_get(meta_url, timeout=300)
    pw = sha1u((rk + ZIP_PW_SALT).encode())
    zz = zipfile.ZipFile(io.BytesIO(zbytes))
    meta = json.loads(zz.read(zz.namelist()[0], pwd=pw.encode()))
    return meta['files']


def cmd_fetch(a) -> int:
    files = fetch_manifest(a.resource_hash, a.build_key)
    ver = KNOWN.get(a.resource_hash, {}).get('ver', '?')
    out = {'resource_hash': a.resource_hash, 'ver': ver, 'files': files}
    with open(a.out, 'w') as f:
        json.dump(out, f, ensure_ascii=False)
    print(f'{a.out}: {len(files)} entries (ver={ver})')
    return 0


def cmd_diff(a) -> int:
    def as_files(m):
        if isinstance(m, dict):
            return m['files']
        if isinstance(m, list) and m and isinstance(m[0], dict) and 'key' in m[0]:
            return m  # 裸 list（cdn_manifest.json 舊格式）
        raise ValueError('無法辨識 manifest 格式')
    old = as_files(json.load(open(a.old_manifest)))
    new = as_files(json.load(open(a.new_manifest)))
    okeys = {e['key'] for e in old}
    nkeys = {e['key'] for e in new}
    only_old = sorted(okeys - nkeys)
    only_new = sorted(nkeys - okeys)
    both = okeys & nkeys
    # hash 不同的（內容更新過）
    omap = {e['key']: e['hash'] for e in old}
    nmap = {e['key']: e['hash'] for e in new}
    changed = sorted(k for k in both if omap[k] != nmap[k])
    only_old_set = set(only_old)
    size_old = sum(e.get('size', 0) for e in old if e['key'] in only_old_set)
    print(f'舊版 {len(okeys)} key / 新版 {len(nkeys)} key')
    print(f'  共同: {len(both)}（其中內容已更新 {len(changed)}）')
    print(f'  舊版獨有（已從 CDN 移除）: {len(only_old)}  合計 {size_old/1e9:.2f} GB')
    print(f'  新版新增: {len(only_new)}')
    if a.show:
        for k in only_old[:a.show]:
            print('    -', k)
        for k in only_new[:a.show]:
            print('    +', k)
    if a.out:
        if a.missing_only:
            oldmap = {e['key']: e for e in old}
            restore = [oldmap[k] for k in only_old]
        else:
            restore = sorted(only_old + only_new)
        with open(a.out, 'w') as f:
            json.dump(restore, f, ensure_ascii=False)
        print(f'{a.out}: {len(restore)} entries（餵 cdn_pipeline --list 用）')
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest='cmd', required=True)

    pf = sub.add_parser('fetch', help='拉歷史版本 manifest')
    pf.add_argument('resource_hash')
    pf.add_argument('--build-key', required=True, help='該版本的 BuildKey')
    pf.add_argument('--rk', default=None, help='resourceKey（預設從 resourceKey.json 現查）')
    pf.add_argument('--out', required=True)

    pd = sub.add_parser('diff', help='比對兩版 manifest')
    pd.add_argument('old_manifest')
    pd.add_argument('new_manifest')
    pd.add_argument('--missing-only', action='store_true',
                    help='輸出只含「舊版獨有」條目')
    pd.add_argument('--show', type=int, default=0, help='顯示前 N 條差異')
    pd.add_argument('--out', default=None)

    a = ap.parse_args()
    return cmd_fetch(a) if a.cmd == 'fetch' else cmd_diff(a)


if __name__ == '__main__':
    sys.exit(main())

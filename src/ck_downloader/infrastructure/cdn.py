"""DevPlay CDN download chain (fully reversed 2026-11-22, all steps verified 200).

Chain:
  1. ResourceKey  = GET {srv}/resourceKey.json            (bare JSON string)
  2. metadata.zip = GET {srv}/index/{SHA1upper(RK+BuildKey)}/metadata.zip
                    ZipCrypto password = SHA1upper(RK + ZIP_PW_SALT)
  3. bundle_pass  = v2 decrypt (secret=BuildKey, name='bundle_pass')
                    -> {"current": ..., "previous": ...}
  4. download URL = (srv + '/' + key).Replace('/files', '/files/' + SHA1upper(RK+BK))
  5. decrypt      = v2 (secrets=[current, previous, buildKey, '']) or legacy

{srv} = https://static.devscdn.com/ck/resource/{resource_hash}
"""
from __future__ import annotations

import hashlib
import io
import json
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from .crypto import ZIP_PASSWORD, MK_DEFAULT, EPOCH_SALT, decrypt_v2, decrypt_legacy, sniff_container, gpart_of

SRV_TPL = "https://{host}/ck/resource/{rh}"
CDN_HOST = "static.devscdn.com"
ZIP_PW_SALT = "1u05t4Obdu+YxKapFTxDZA=="
BUILDKEY_165 = "bda24e6c-a05c-4687-b82e-39d886b5d3fa"   # 1.6.5 / 7.11 family (per-VERSION)


def srv_for(resource_hash: str, host: str | None = None) -> str:
    """CDN base URL. Some pre-launch roots exist only on static-stg.devscdn.com."""
    return SRV_TPL.format(host=host or CDN_HOST, rh=resource_hash)


def http_get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "UnityWebRequest/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def quote_url(url: str) -> str:
    """Escape characters (spaces etc.) that http.client rejects but the CDN serves."""
    return urllib.parse.quote(url, safe="/:%?=&")


def sha1u(b: bytes) -> str:
    return hashlib.sha1(b).hexdigest().upper()


def resource_key(resource_hash: str, host: str | None = None) -> str:
    """ResourceKey; 2021 roots keep it one level down, at {srv}/index/resourceKey.json."""
    srv = srv_for(resource_hash, host)
    try:
        return json.loads(http_get(f"{srv}/resourceKey.json").decode())
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        return json.loads(http_get(f"{srv}/index/resourceKey.json").decode())


def fetch_manifest(resource_hash: str, build_key: str | None = BUILDKEY_165,
                   prefix: str | None = None, host: str | None = None) -> dict:
    """Fetch a version's file list, for all CDN eras.

    7.9+  : index/{prefix}/metadata.zip  (ZipCrypto, password = SHA1upper(RK+salt))
    <=7.8 : index/{prefix}/metadata.json (plaintext; BuildKey is a literal UUID)
    2021  : index/metadata.json          (plaintext; no BuildKey, no file token, era "2021")

    prefix: pre-computed index/files prefix (40 hex chars, with or without a
    leading slash). Pass it for historical roots whose BuildKey is unknown --
    e.g. recovered from an archived CDN URL. resourceKey.json is then not needed.
    A 2021 root (token-less layout) is recognised by its index/metadata.json and
    comes back with prefix "" and era "2021".

    host: CDN hostname override (default static.devscdn.com). Pre-launch roots
    found in the QA registry may exist only on static-stg.devscdn.com.

    Returns {"srv", "prefix", "resource_key", "files", "era", "source"}.
    """
    srv = srv_for(resource_hash, host)
    build_key = build_key or BUILDKEY_165
    if prefix is not None:
        p = prefix.strip("/")
        prefix = "/" + p if p else ""
        rk = ""
    else:
        rk = resource_key(resource_hash, host)
        prefix = "/" + sha1u((rk + build_key).encode())
    try:
        zbytes = http_get(f"{srv}/index{prefix}/metadata.zip")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        try:
            raw = http_get(f"{srv}/index{prefix}/metadata.json")
        except urllib.error.HTTPError as e2:
            # 2021 roots: no BuildKey and no token -- the list sits right under index/.
            if e2.code != 404:
                raise
            raw = http_get(f"{srv}/index/metadata.json")
            prefix = ""
        meta = json.loads(raw.decode())
        files = meta["files"] if isinstance(meta, dict) else meta   # 2021–2023 roots: bare list
        return {"srv": srv, "prefix": prefix, "resource_key": rk, "files": files,
                "era": "2021" if not prefix else "legacy-json", "source": "metadata.json"}
    pw = sha1u((rk + ZIP_PW_SALT).encode())
    zz = zipfile.ZipFile(io.BytesIO(zbytes))
    meta = json.loads(zz.read(zz.namelist()[0], pwd=pw.encode()))
    return {"srv": srv, "prefix": prefix, "resource_key": rk,
            "files": meta["files"], "era": "zip", "source": "metadata.zip"}


def fetch_metadata(resource_hash: str, build_key: str = BUILDKEY_165, host: str | None = None):
    """Return (srv, prefix, resource_key, files)."""
    m = fetch_manifest(resource_hash, build_key, host=host)
    return m["srv"], m["prefix"], m["resource_key"], m["files"]


def bundle_pass(srv: str, prefix: str, files: list, build_key: str = BUILDKEY_165,
                mk: bytes = MK_DEFAULT, salt: bytes = EPOCH_SALT):
    """Fetch + decrypt bundle_pass.zson -> (current, previous)."""
    bp = next(e for e in files if e["key"].endswith("/bundle_pass.zson"))
    data = http_get(quote_url((srv + "/" + bp["key"]).replace("/files", "/files" + prefix, 1)))
    pt = decrypt_v2(data, build_key, "bundle_pass", mk, salt)
    d = json.loads(pt)
    return d["current"], d.get("previous", "")


def download_entry(srv: str, prefix: str, entry: dict) -> bytes:
    url = (srv + "/" + entry["key"]).replace("/files", "/files" + prefix, 1)
    return http_get(quote_url(url))


def decrypt_resource(data: bytes, key: str, secrets: list,
                     mk: bytes = MK_DEFAULT, salt: bytes = EPOCH_SALT):
    """Try plaintext -> v2(each secret) -> legacy. Return (bytes, kind) or (None, None)."""
    stem = gpart_of(key)
    kind = sniff_container(data)
    if kind is not None:
        return data, kind
    for sec in secrets:
        cand = decrypt_v2(data, sec, stem, mk, salt)
        kind = sniff_container(cand)
        if kind:
            return cand, kind
    cand = decrypt_legacy(data, stem)
    kind = sniff_container(cand)
    if kind:
        return cand, kind
    return None, None


def extract_zeson(pt: bytes) -> dict:
    """zeson/zson zip -> {name: inner_bytes} (auto ZipCrypto)."""
    zz = zipfile.ZipFile(io.BytesIO(pt))
    out = {}
    for nm in zz.namelist():
        info = zz.getinfo(nm)
        inner = zz.read(nm, pwd=ZIP_PASSWORD) if info.flag_bits & 1 else zz.read(nm)
        out[nm] = inner
    return out
